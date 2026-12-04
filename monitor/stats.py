from zoneinfo import ZoneInfo

from django.db.models import Count
from django.db.models.functions import ExtractHour, TruncDate
from datetime import date, timedelta
from urllib.parse import urlparse


JST = ZoneInfo('Asia/Tokyo')

ASSET_EXTENSIONS = (
    '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
    '.webp', '.avif', '.woff', '.woff2', '.ttf', '.eot', '.map',
    '.mp4', '.mp3',
)
ASSET_PREFIXES = ('/wp-content/', '/wp-includes/')


def is_document_path(path):
    if not path:
        return False
    lowered = path.lower()
    if lowered.startswith(ASSET_PREFIXES):
        return False
    return not lowered.endswith(ASSET_EXTENSIONS)


def document_logs(queryset):
    qs = queryset.exclude(path_normalized='')
    for prefix in ASSET_PREFIXES:
        qs = qs.exclude(path_normalized__istartswith=prefix)
    for ext in ASSET_EXTENSIONS:
        qs = qs.exclude(path_normalized__iendswith=ext)
    return qs


def daily_pv(queryset):
    return list(
        document_logs(queryset)
        .annotate(day=TruncDate('accessed_at', tzinfo=JST))
        .values('day')
        .annotate(count=Count('id'))
        .order_by('day')
    )


def hourly_distribution(queryset):
    return list(
        document_logs(queryset)
        .annotate(hour=ExtractHour('accessed_at', tzinfo=JST))
        .values('hour')
        .annotate(count=Count('id'))
        .order_by('hour')
    )

def resolve_period(params):
    today = date.today()
    kind = params.get('period', '7d')
    if kind == 'today':
        return today, today + timedelta(days=1)
    if kind == '30d':
        return today - timedelta(days=29), today + timedelta(days=1)
    if kind == 'custom':
        try:
            start = date.fromisoformat(params.get('start', ''))
            end = date.fromisoformat(params.get('end', '')) + timedelta(days=1)
            if start < end:
                return start, end
        except ValueError:
            pass
    return today - timedelta(days=6), today + timedelta(days=1)


def path_ranking(queryset, limit=20):
    return list(
        document_logs(queryset)
        .values('path_normalized')
        .annotate(count=Count('id'))
        .order_by('-count', 'path_normalized')[:limit]
    )


def referrer_ranking(queryset, site_host, limit=20):
    rows = (
        document_logs(queryset)
        .exclude(referer='')
        .values('referer')
        .annotate(count=Count('id'))
        .order_by('-count')
    )
    merged = {}
    for row in rows:
        host = urlparse(row['referer']).hostname or '(不明)'
        entry = merged.setdefault(
            host, {'host': host, 'count': 0, 'internal': host == site_host}
        )
        entry['count'] += row['count']
    ranking = sorted(merged.values(), key=lambda e: (-e['count'], e['host']))
    return ranking[:limit]


def status_distribution(queryset):
    return list(
        queryset.values('http_status')
        .annotate(count=Count('id'))
        .order_by('-count')
    )
