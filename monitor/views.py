from django.contrib import messages
from django.db.models import Max, Min
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from .models import AccessLog, ImportBatch
from .services import RefreshBusy, fetch_and_import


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
    context = {
        'total_logs': AccessLog.objects.count(),
        'range_from': aggregate['range_from'],
        'range_to': aggregate['range_to'],
        'last_success_at': latest_success.finished_at if latest_success else None,
        'latest_attempt': latest_attempt,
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