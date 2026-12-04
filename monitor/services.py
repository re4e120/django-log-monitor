from datetime import timedelta

from django.db.models import Max
from django.utils import timezone

from .fetcher import FetchError, fetch_logs
from .importer import import_lines
from .models import AccessLog, ImportBatch, Setting

STALE_MINUTES = 10


class RefreshBusy(Exception):
    pass


def current_cursor():
    latest = AccessLog.objects.aggregate(m=Max('accessed_at'))['m']
    if latest is None:
        return None
    return min(latest, timezone.now()) - timedelta(seconds=60)


def fetch_and_import():
    now = timezone.now()
    running = (
        ImportBatch.objects.filter(state=ImportBatch.State.RUNNING)
        .order_by('-started_at')
        .first()
    )
    if running is not None:
        if now - running.started_at < timedelta(minutes=STALE_MINUTES):
            raise RefreshBusy('取り込みが実行中です')
        running.state = ImportBatch.State.FAILED
        running.failure_reason = '実行中のまま中断したとみなして置き換えました'
        running.finished_at = now
        running.save()
    setting = Setting.load()
    since = current_cursor()
    try:
        lines = fetch_logs(setting, since)
    except FetchError as exc:
        return ImportBatch.objects.create(
            source=ImportBatch.Source.AUTO,
            state=ImportBatch.State.FAILED,
            failure_reason=str(exc),
            finished_at=timezone.now(),
        )
    return import_lines(lines, ImportBatch.Source.AUTO)