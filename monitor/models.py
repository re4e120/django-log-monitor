from django.db import models
from django.conf import settings


class ImportBatch(models.Model):
    class Source(models.TextChoices):
        AUTO = 'auto', '自動取得'
        MANUAL = 'manual', '手動ファイル'

    class State(models.TextChoices):
        RUNNING = 'running', '実行中'
        SUCCESS = 'success', '成功'
        FAILED = 'failed', '失敗'

    source = models.CharField(max_length=10, choices=Source.choices)
    state = models.CharField(max_length=10, choices=State.choices, default=State.RUNNING)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    range_from = models.DateTimeField(null=True, blank=True)
    range_to = models.DateTimeField(null=True, blank=True)
    total_lines = models.PositiveIntegerField(default=0)
    new_count = models.PositiveIntegerField(default=0)
    duplicate_count = models.PositiveIntegerField(default=0)
    skipped_count = models.PositiveIntegerField(default=0)
    failure_reason = models.TextField(blank=True)

    class Meta:
        ordering = ['-started_at']


class AccessLog(models.Model):
    batch = models.ForeignKey(ImportBatch, on_delete=models.PROTECT, related_name='access_logs')
    ip_address = models.GenericIPAddressField()
    accessed_at = models.DateTimeField()
    method = models.CharField(max_length=10, blank=True)
    path = models.TextField()
    path_normalized = models.TextField()
    protocol = models.CharField(max_length=20, blank=True)
    http_status = models.PositiveSmallIntegerField()
    size = models.PositiveIntegerField(null=True, blank=True)
    referer = models.TextField(blank=True)
    user_agent = models.TextField(blank=True)
    raw_line = models.TextField()
    line_hash = models.CharField(max_length=64)

    class Meta:
        ordering = ['-accessed_at']
        indexes = [
            models.Index(fields=['accessed_at']),
            models.Index(fields=['ip_address', 'accessed_at']),
            models.Index(fields=['http_status', 'accessed_at']),
            models.Index(fields=['path_normalized', 'accessed_at']),
            models.Index(fields=['line_hash', 'accessed_at']),
        ]

class SkippedLogLine(models.Model):
    class Category(models.TextChoices):
        SYSTEM = 'system', 'システム行'
        BROKEN = 'broken', '壊れた行'

    batch = models.ForeignKey(ImportBatch, on_delete=models.PROTECT, related_name='skipped_lines')
    raw_line = models.TextField()
    category = models.CharField(max_length=10, choices=Category.choices)
    reason = models.CharField(max_length=200, blank=True)


class DetectionEvent(models.Model):
    class Rule(models.TextChoices):
        A = 'A', '怪しいパス走査'
        B = 'B', 'ログインパス試行'
        C = 'C', '特定IP集中'
        D = 'D', '404集中'

    class Severity(models.TextChoices):
        LOW = 'low', '低'
        MEDIUM = 'medium', '中'
        HIGH = 'high', '高'

    class HandlingStatus(models.TextChoices):
        UNTREATED = 'untreated', '未対応'
        CONFIRMED = 'confirmed', '確認済み'
        HANDLED = 'handled', '対処済み'

    rule = models.CharField(max_length=1, choices=Rule.choices)
    ip_address = models.GenericIPAddressField()
    severity = models.CharField(max_length=10, choices=Severity.choices)
    bucket_start = models.DateTimeField()
    count = models.PositiveIntegerField(default=0)
    sub_metric = models.PositiveIntegerField(default=0)
    handling_status = models.CharField(max_length=10, choices=HandlingStatus.choices, default=HandlingStatus.UNTREATED)
    handling_note = models.TextField(blank=True)
    first_seen_at = models.DateTimeField()
    last_seen_at = models.DateTimeField()
    evidence_logs = models.ManyToManyField(AccessLog, related_name='detection_events')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-last_seen_at']
        constraints = [
            models.UniqueConstraint(fields=['rule', 'ip_address', 'bucket_start'], name='unique_rule_ip_bucket'),
        ]
        indexes = [
            models.Index(fields=['handling_status', 'severity', '-last_seen_at']),
        ]

class LoginHistory(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='login_histories')
    username_tried = models.CharField(max_length=150)
    succeeded = models.BooleanField()
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    occurred_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-occurred_at']
        indexes = [
            models.Index(fields=['occurred_at']),
            models.Index(fields=['succeeded', 'occurred_at']),
        ]


class OwnIP(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    note = models.CharField(max_length=200, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)


class Setting(models.Model):
    ec2_host = models.CharField(max_length=255, blank=True)
    ec2_user = models.CharField(max_length=100, blank=True)
    ssh_key_path = models.CharField(max_length=500, blank=True)
    compose_dir = models.CharField(max_length=500, blank=True)
    site_host = models.CharField(max_length=255, blank=True)
    rule_b_count = models.PositiveIntegerField(default=5)
    rule_b_window_minutes = models.PositiveIntegerField(default=10)
    rule_c_count = models.PositiveIntegerField(default=100)
    rule_c_window_minutes = models.PositiveIntegerField(default=60)
    rule_d_count = models.PositiveIntegerField(default=20)
    rule_d_window_minutes = models.PositiveIntegerField(default=10)
    rule_d_distinct_paths = models.PositiveIntegerField(default=10)
    rule_e_count = models.PositiveIntegerField(default=5)
    rule_e_window_minutes = models.PositiveIntegerField(default=10)
    suspicious_paths = models.TextField(default='/.env\n/.git/\n/xmlrpc.php\n/wp-config.php\n/phpmyadmin/')

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj