from collections import defaultdict

from django.db import transaction
from django.utils import timezone

from .logparser import ParsedLine, parse_line
from .models import AccessLog, ImportBatch
from .models import SkippedLogLine as SkippedLogLineModel


def import_lines(lines, source):
    batch = ImportBatch.objects.create(source=source, state=ImportBatch.State.RUNNING)
    try:
        with transaction.atomic():
            parsed = []
            skipped = []
            total = 0
            for raw in lines:
                result = parse_line(raw)
                if result is None:
                    continue
                total += 1
                if isinstance(result, ParsedLine):
                    parsed.append(result)
                else:
                    skipped.append(result)
            if total > 0 and not parsed:
                raise ValueError('アクセス行が1件も解析できませんでした')
            by_hash = defaultdict(list)
            for item in parsed:
                by_hash[item.line_hash].append(item)
            new_items = []
            duplicate_count = 0
            for line_hash, items in by_hash.items():
                existing = AccessLog.objects.filter(line_hash=line_hash).count()
                duplicate_count += min(existing, len(items))
                new_items.extend(items[existing:])
            AccessLog.objects.bulk_create(
                [
                    AccessLog(
                        batch=batch,
                        ip_address=item.ip_address,
                        accessed_at=item.accessed_at,
                        method=item.method,
                        path=item.path,
                        path_normalized=item.path_normalized,
                        protocol=item.protocol,
                        http_status=item.http_status,
                        size=item.size,
                        referer=item.referer,
                        user_agent=item.user_agent,
                        raw_line=item.raw_line,
                        line_hash=item.line_hash,
                    )
                    for item in new_items
                ],
                batch_size=500,
            )
            SkippedLogLineModel.objects.bulk_create(
                [
                    SkippedLogLineModel(
                        batch=batch,
                        raw_line=item.raw_line,
                        category=item.category,
                        reason=item.reason,
                    )
                    for item in skipped
                ]
            )
            batch.total_lines = total
            batch.new_count = len(new_items)
            batch.duplicate_count = duplicate_count
            batch.skipped_count = len(skipped)
            if parsed:
                batch.range_from = min(item.accessed_at for item in parsed)
                batch.range_to = max(item.accessed_at for item in parsed)
            batch.state = ImportBatch.State.SUCCESS
            batch.finished_at = timezone.now()
            batch.save()
    except Exception as exc:
        batch.state = ImportBatch.State.FAILED
        batch.failure_reason = str(exc)
        batch.finished_at = timezone.now()
        batch.save()
    if batch.state == ImportBatch.State.SUCCESS:
        try:
            from .detection import run_detection_for_batch

            run_detection_for_batch(batch)
        except Exception:
            import logging

            logging.getLogger(__name__).exception('検知の実行に失敗しました')
    return batch