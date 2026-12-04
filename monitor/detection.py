from collections import defaultdict
from datetime import timedelta

from .models import AccessLog, DetectionEvent, OwnIP, Setting
from .stats import is_document_path


def _bucket_start(dt):
    return dt.replace(minute=0, second=0, microsecond=0)


def _suspicious_patterns(setting):
    patterns = []
    for line in setting.suspicious_paths.splitlines():
        value = line.strip().lower()
        if not value:
            continue
        if not value.startswith('/'):
            value = '/' + value
        patterns.append(value)
    return patterns


def _window_evidence(logs, window_minutes, min_count, distinct_min=0):
    ordered = sorted(logs, key=lambda log: log.accessed_at)
    window = timedelta(minutes=window_minutes)
    evidence = set()
    max_distinct = 0
    for i in range(len(ordered)):
        j = i
        while j < len(ordered) and ordered[j].accessed_at - ordered[i].accessed_at < window:
            j += 1
        group = ordered[i:j]
        if len(group) >= min_count:
            distinct = len({log.path_normalized for log in group})
            if distinct >= distinct_min:
                evidence.update(group)
                max_distinct = max(max_distinct, distinct)
    return evidence, max_distinct


def _upsert_events(rule, ip, evidence, severity_of, sub_metric=0):
    by_bucket = defaultdict(list)
    for log in evidence:
        by_bucket[_bucket_start(log.accessed_at)].append(log)
    keys = set()
    for bucket, logs in by_bucket.items():
        event, _created = DetectionEvent.objects.get_or_create(
            rule=rule,
            ip_address=ip,
            bucket_start=bucket,
            defaults={
                'severity': severity_of(logs),
                'first_seen_at': min(log.accessed_at for log in logs),
                'last_seen_at': max(log.accessed_at for log in logs),
            },
        )
        event.count = len(logs)
        event.sub_metric = sub_metric
        event.severity = severity_of(logs)
        event.first_seen_at = min(log.accessed_at for log in logs)
        event.last_seen_at = max(log.accessed_at for log in logs)
        event.save()
        event.evidence_logs.set(logs)
        keys.add((rule, ip, bucket))
    return keys


def _evaluate_ip(ip, setting, patterns):
    logs = list(AccessLog.objects.filter(ip_address=ip).order_by('accessed_at'))
    if not logs:
        return set()
    touched = set()
    a_logs = [
        log for log in logs
        if any(log.path_normalized.lower().startswith(p) for p in patterns)
    ]
    touched |= _upsert_events(
        'A', ip, a_logs,
        lambda ls: 'high' if any(log.http_status == 200 for log in ls) else 'medium',
    )
    b_logs = [
        log for log in logs
        if log.path_normalized.lower().endswith('/wp-login.php')
    ]
    b_evidence, _ = _window_evidence(
        b_logs, setting.rule_b_window_minutes, setting.rule_b_count
    )
    touched |= _upsert_events('B', ip, b_evidence, lambda ls: 'high')
    c_logs = [log for log in logs if is_document_path(log.path_normalized)]
    c_evidence, _ = _window_evidence(
        c_logs, setting.rule_c_window_minutes, setting.rule_c_count
    )
    touched |= _upsert_events('C', ip, c_evidence, lambda ls: 'medium')
    d_logs = [log for log in logs if log.http_status == 404]
    d_evidence, d_distinct = _window_evidence(
        d_logs, setting.rule_d_window_minutes, setting.rule_d_count,
        setting.rule_d_distinct_paths,
    )
    touched |= _upsert_events('D', ip, d_evidence, lambda ls: 'medium', sub_metric=d_distinct)
    return touched


def run_detection_for_ips(ips):
    setting = Setting.load()
    patterns = _suspicious_patterns(setting)
    own = set(OwnIP.objects.values_list('ip_address', flat=True))
    total = 0
    for ip in ips:
        if ip in own:
            continue
        total += len(_evaluate_ip(ip, setting, patterns))
    return total


def run_detection_for_batch(batch):
    ips = batch.access_logs.values_list('ip_address', flat=True).distinct()
    return run_detection_for_ips(list(ips))

def recalculate_all():
    setting = Setting.load()
    patterns = _suspicious_patterns(setting)
    own = set(OwnIP.objects.values_list('ip_address', flat=True))
    ips = AccessLog.objects.values_list('ip_address', flat=True).distinct()
    touched = set()
    for ip in ips:
        if ip in own:
            continue
        touched |= _evaluate_ip(ip, setting, patterns)
    deleted = 0
    for event in list(DetectionEvent.objects.all()):
        key = (event.rule, event.ip_address, event.bucket_start)
        if key not in touched:
            if event.handling_status == 'untreated' and not event.handling_note:
                event.delete()
                deleted += 1
    return len(touched), deleted
