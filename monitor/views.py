import ipaddress
from django.http import Http404
from django.contrib import messages
from django.db.models import Count, Max, Min, Q
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST
from .services import RefreshBusy, fetch_and_import
from datetime import date, datetime, time, timedelta
from .charts import bar_chart_svg
from .models import AccessLog, DetectionEvent, ImportBatch, OwnIP, Setting
from django.core.paginator import Paginator
from .stats import (
    JST,
    document_logs,
    daily_pv,
    hourly_distribution,
    path_ranking,
    referrer_ranking,
    resolve_period,
    status_distribution,
)


def dashboard(request):
    latest_success = (
        ImportBatch.objects.filter(state=ImportBatch.State.SUCCESS)
        .order_by('-finished_at')
        .first()
    )
    latest_attempt = ImportBatch.objects.order_by('-started_at').first()
    aggregate = AccessLog.objects.aggregate(
        range_from=Min('accessed_at'), range_to=Max('accessed_at')
    )
    today = datetime.now(JST).date()
    day_start = datetime.combine(today, time.min, tzinfo=JST)
    yesterday_start = day_start - timedelta(days=1)
    tomorrow = day_start + timedelta(days=1)
    today_qs = AccessLog.objects.filter(accessed_at__gte=day_start, accessed_at__lt=tomorrow)
    yesterday_qs = AccessLog.objects.filter(
        accessed_at__gte=yesterday_start, accessed_at__lt=day_start
    )
    week_start = day_start - timedelta(days=6)
    week_qs = AccessLog.objects.filter(accessed_at__gte=week_start, accessed_at__lt=tomorrow)
    daily_rows = {row['day']: row['count'] for row in daily_pv(week_qs)}
    days = []
    cursor = today - timedelta(days=6)
    while cursor <= today:
        days.append((cursor, daily_rows.get(cursor, 0)))
        cursor += timedelta(days=1)
    from .charts import bar_chart_svg
    from .models import DetectionEvent
    context = {
        'total_logs': AccessLog.objects.count(),
        'range_from': aggregate['range_from'],
        'range_to': aggregate['range_to'],
        'last_success_at': latest_success.finished_at if latest_success else None,
        'latest_attempt': latest_attempt,
        'pv_today': document_logs(today_qs).count(),
        'pv_yesterday': document_logs(yesterday_qs).count(),
        'unique_ips_today': today_qs.values('ip_address').distinct().count(),
        'untreated_detections': DetectionEvent.objects.filter(
            handling_status=DetectionEvent.HandlingStatus.UNTREATED
        ).count(),
        'week_svg': bar_chart_svg(
            [d.strftime('%m/%d') for d, _ in days], [c for _, c in days]
        ),
    }
    return render(request, 'monitor/dashboard.html', context)


@require_POST
def refresh_logs(request):
    try:
        batch = fetch_and_import()
    except RefreshBusy:
        messages.warning(request, '取り込みが実行中です。少し待ってから再度お試しください。')
        return redirect('dashboard')
    if batch.state == ImportBatch.State.SUCCESS:
        messages.success(
            request,
            f'最新化しました。新規 {batch.new_count} 件 / 重複 {batch.duplicate_count} 件 / 読み飛ばし {batch.skipped_count} 件',
        )
    else:
        messages.error(request, f'最新化に失敗しました: {batch.failure_reason}')
    return redirect('dashboard')

def analysis(request):
    start_date, end_date = resolve_period(request.GET)
    start_dt = datetime.combine(start_date, time.min, tzinfo=JST)
    end_dt = datetime.combine(end_date, time.min, tzinfo=JST)
    include_own = request.GET.get('include_own') == '1'
    qs = AccessLog.objects.filter(accessed_at__gte=start_dt, accessed_at__lt=end_dt)
    if not include_own:
        qs = qs.exclude(ip_address__in=OwnIP.objects.values('ip_address'))
    daily_rows = {row['day']: row['count'] for row in daily_pv(qs)}
    days = []
    cursor = start_date
    while cursor < end_date:
        days.append((cursor, daily_rows.get(cursor, 0)))
        cursor += timedelta(days=1)
    hourly_rows = {row['hour']: row['count'] for row in hourly_distribution(qs)}
    hours = [(h, hourly_rows.get(h, 0)) for h in range(24)]
    setting = Setting.load()
    context = {
        'period': request.GET.get('period', '7d'),
        'start_date': start_date,
        'end_date': end_date - timedelta(days=1),
        'include_own': include_own,
        'daily_svg': bar_chart_svg(
            [d.strftime('%m/%d') for d, _ in days], [c for _, c in days]
        ),
        'hourly_svg': bar_chart_svg(
            [f'{h}' for h, _ in hours], [c for _, c in hours]
        ),
        'path_ranking': path_ranking(qs),
        'referrer_ranking': referrer_ranking(qs, setting.site_host),
        'status_distribution': status_distribution(qs),
        'total_in_period': qs.count(),
    }
    return render(request, 'monitor/analysis.html', context)

def log_search(request):
    params = request.GET
    qs = AccessLog.objects.order_by('-accessed_at')
    if params.get('date_from'):
        try:
            from_date = date.fromisoformat(params['date_from'])
            qs = qs.filter(accessed_at__gte=datetime.combine(from_date, time.min, tzinfo=JST))
        except ValueError:
            pass
    if params.get('date_to'):
        try:
            to_date = date.fromisoformat(params['date_to']) + timedelta(days=1)
            qs = qs.filter(accessed_at__lt=datetime.combine(to_date, time.min, tzinfo=JST))
        except ValueError:
            pass
    if params.get('ip'):
        qs = qs.filter(ip_address__contains=params['ip'])
    if params.get('path'):
        qs = qs.filter(path_normalized__icontains=params['path'])
    if params.get('status'):
        qs = qs.filter(http_status=params['status'])
    if params.get('method'):
        qs = qs.filter(method=params['method'])
    paginator = Paginator(qs, 50)
    page_obj = paginator.get_page(params.get('page'))
    query = params.copy()
    query.pop('page', None)
    context = {
        'page_obj': page_obj,
        'total': paginator.count,
        'query_string': query.urlencode(),
        'values': params,
    }
    return render(request, 'monitor/logs.html', context)

def ip_list(request):
    own_ips = set(OwnIP.objects.values_list('ip_address', flat=True))
    qs = (
        AccessLog.objects.values('ip_address')
        .annotate(
            total=Count('id'),
            first_seen=Min('accessed_at'),
            last_seen=Max('accessed_at'),
            not_found=Count('id', filter=Q(http_status=404)),
        )
        .order_by('-total')
    )
    paginator = Paginator(qs, 20)
    page_obj = paginator.get_page(request.GET.get('page'))
    for row in page_obj:
        row['is_own'] = row['ip_address'] in own_ips
        row['detections'] = DetectionEvent.objects.filter(
            ip_address=row['ip_address']
        ).count()
    return render(request, 'monitor/ips.html', {'page_obj': page_obj})

def ip_detail(request, ip):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise Http404('IPアドレスの形式が正しくありません')
    qs = AccessLog.objects.filter(ip_address=ip)
    if not qs.exists():
        raise Http404('このIPのログはありません')
    is_own = OwnIP.objects.filter(ip_address=ip).exists()
    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'register_own':
            OwnIP.objects.get_or_create(ip_address=ip)
            messages.success(request, f'{ip} を自分のIPとして登録しました')
        elif action == 'unregister_own':
            OwnIP.objects.filter(ip_address=ip).delete()
            messages.success(request, f'{ip} の登録を外しました')
        return redirect('ip_detail', ip=ip)
    aggregate = qs.aggregate(
        total=Count('id'), first_seen=Min('accessed_at'), last_seen=Max('accessed_at')
    )
    context = {
        'ip': ip,
        'is_own': is_own,
        'total': aggregate['total'],
        'first_seen': aggregate['first_seen'],
        'last_seen': aggregate['last_seen'],
        'status_distribution': status_distribution(qs),
        'top_paths': (
            qs.values('path_normalized')
            .annotate(count=Count('id'))
            .order_by('-count', 'path_normalized')[:10]
        ),
        'detections': DetectionEvent.objects.filter(ip_address=ip).order_by('-last_seen_at'),
        'recent_logs': qs.order_by('-accessed_at')[:50],
    }
    return render(request, 'monitor/ip_detail.html', context)
