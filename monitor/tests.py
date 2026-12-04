import subprocess
import tempfile
from pathlib import Path
from .backup import create_backup
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from .fetcher import FetchError, build_remote_command, fetch_logs
from .services import RefreshBusy, current_cursor, fetch_and_import
from django.utils import timezone as dj_tz
from datetime import datetime, timezone
from django.test import SimpleTestCase
from .logparser import ParsedLine, SkippedLine, parse_line
from django.test import TestCase, TransactionTestCase
from .importer import import_lines
from .models import AccessLog, ImportBatch, SkippedLogLine, OwnIP, DetectionEvent, Setting, LoginHistory
from datetime import datetime, timezone as dt_tz
from .stats import daily_pv, hourly_distribution, is_document_path
from datetime import date
from .stats import path_ranking, referrer_ranking, resolve_period
from .detection import run_detection_for_ips
from django.contrib.auth import get_user_model


LINE_A = '203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"'
LINE_B = '203.0.113.11 - - [03/Dec/2026:01:03:03 +0000] "GET /about HTTP/1.1" 200 200 "-" "Mozilla/5.0"'
SYSTEM_LINE = 'AH00558: apache2: Could not reliably determine the server FQDN'
BROKEN_LINE = '203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" - 0 "-" "-"'
NORMAL = '203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET /wp-login.php?x=1 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'


class ParseLineTests(SimpleTestCase):
    def test_normal_line(self):
        r = parse_line(NORMAL)
        self.assertIsInstance(r, ParsedLine)
        self.assertEqual(r.ip_address, '203.0.113.10')
        self.assertEqual(r.accessed_at, datetime(2026, 12, 3, 1, 2, 3, tzinfo=timezone.utc))
        self.assertEqual(r.method, 'GET')
        self.assertEqual(r.path, '/wp-login.php?x=1')
        self.assertEqual(r.path_normalized, '/wp-login.php')
        self.assertEqual(r.http_status, 200)
        self.assertEqual(r.size, 1234)

    def test_empty_request_line(self):
        r = parse_line('198.51.100.5 - - [03/Dec/2026:01:02:03 +0000] "-" 408 0 "-" "-"')
        self.assertIsInstance(r, ParsedLine)
        self.assertEqual(r.method, '')
        self.assertEqual(r.path, '')
        self.assertEqual(r.http_status, 408)

    def test_ipv6(self):
        r = parse_line('2001:db8::1 - - [03/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" 200 10 "-" "-"')
        self.assertEqual(r.ip_address, '2001:db8::1')

    def test_escaped_user_agent(self):
        r = parse_line('203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" 200 10 "-" "Moz\\"illa"')
        self.assertEqual(r.user_agent, 'Moz"illa')

    def test_encoded_path_is_decoded_in_normalized(self):
        r = parse_line('203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET /%e3%83%86%e3%82%b9%e3%83%88 HTTP/1.1" 200 10 "-" "-"')
        self.assertEqual(r.path_normalized, '/テスト')

    def test_two_part_request(self):
        r = parse_line('203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET /index.html" 200 10 "-" "-"')
        self.assertEqual(r.method, 'GET')
        self.assertEqual(r.path, '/index.html')
        self.assertEqual(r.protocol, '')

    def test_prefix_is_stripped_and_hash_matches(self):
        with_prefix = parse_line('wordpress-1 | ' + NORMAL)
        without = parse_line(NORMAL)
        self.assertEqual(with_prefix.raw_line, without.raw_line)
        self.assertEqual(with_prefix.line_hash, without.line_hash)

    def test_non_utc_offset_is_converted(self):
        r = parse_line('203.0.113.10 - - [03/Dec/2026:10:02:03 +0900] "GET / HTTP/1.1" 200 10 "-" "-"')
        self.assertEqual(r.accessed_at, datetime(2026, 12, 3, 1, 2, 3, tzinfo=timezone.utc))

    def test_system_line_is_skipped(self):
        r = parse_line('AH00558: apache2: Could not reliably determine the server FQDN')
        self.assertIsInstance(r, SkippedLine)
        self.assertEqual(r.category, 'system')

    def test_dash_status_is_broken(self):
        r = parse_line('203.0.113.10 - - [03/Dec/2026:01:02:03 +0000] "GET / HTTP/1.1" - 0 "-" "-"')
        self.assertIsInstance(r, SkippedLine)
        self.assertEqual(r.category, 'broken')

    def test_blank_line_returns_none(self):
        self.assertIsNone(parse_line(''))
        self.assertIsNone(parse_line('   '))

class ImportLinesTests(TestCase):
    def test_basic_import_and_equation(self):
        batch = import_lines([LINE_A, LINE_B, SYSTEM_LINE], 'manual')
        self.assertEqual(batch.state, ImportBatch.State.SUCCESS)
        self.assertEqual(batch.total_lines, 3)
        self.assertEqual(batch.new_count, 2)
        self.assertEqual(batch.skipped_count, 1)
        self.assertEqual(
            batch.new_count + batch.duplicate_count + batch.skipped_count,
            batch.total_lines,
        )
        self.assertEqual(AccessLog.objects.count(), 2)

    def test_reimport_counts_duplicates(self):
        import_lines([LINE_A, LINE_B], 'manual')
        batch = import_lines([LINE_A, LINE_B], 'manual')
        self.assertEqual(batch.new_count, 0)
        self.assertEqual(batch.duplicate_count, 2)
        self.assertEqual(AccessLog.objects.count(), 2)

    def test_identical_lines_are_kept_by_count(self):
        batch = import_lines([LINE_A, LINE_A], 'manual')
        self.assertEqual(batch.new_count, 2)
        self.assertEqual(AccessLog.objects.count(), 2)
        batch2 = import_lines([LINE_A], 'manual')
        self.assertEqual(batch2.duplicate_count, 1)
        self.assertEqual(AccessLog.objects.count(), 2)

    def test_no_access_lines_fails_batch(self):
        batch = import_lines([SYSTEM_LINE], 'manual')
        self.assertEqual(batch.state, ImportBatch.State.FAILED)
        self.assertTrue(batch.failure_reason)
        self.assertEqual(AccessLog.objects.count(), 0)
        self.assertEqual(ImportBatch.objects.count(), 1)

    def test_empty_input_succeeds(self):
        batch = import_lines([], 'manual')
        self.assertEqual(batch.state, ImportBatch.State.SUCCESS)
        self.assertEqual(batch.total_lines, 0)

    def test_skipped_categories_are_stored(self):
        import_lines([LINE_A, SYSTEM_LINE, BROKEN_LINE], 'manual')
        categories = sorted(SkippedLogLine.objects.values_list('category', flat=True))
        self.assertEqual(categories, ['broken', 'system'])

def make_setting(**overrides):
    base = dict(
        ec2_host='example.com',
        ec2_user='ec2-user',
        ssh_key_path='/etc/hosts',
        compose_dir='/home/ec2-user/wp-easy',
    )
    base.update(overrides)
    return SimpleNamespace(**base)


class FetcherTests(SimpleTestCase):
    def test_remote_command_with_since(self):
        from datetime import datetime, timezone as dt_tz
        cmd = build_remote_command('/home/ec2-user/wp-easy', datetime(2026, 12, 3, tzinfo=dt_tz.utc))
        self.assertIn('--since 2026-12-03T00:00:00Z', cmd)
        self.assertTrue(cmd.endswith('wordpress'))

    def test_fetch_success(self):
        done = subprocess.CompletedProcess(args=[], returncode=0, stdout='line1\nline2\n', stderr='')
        with patch('monitor.fetcher.subprocess.run', return_value=done):
            self.assertEqual(fetch_logs(make_setting(), None), ['line1', 'line2'])

    def test_fetch_nonzero_raises(self):
        done = subprocess.CompletedProcess(args=[], returncode=1, stdout='', stderr='Permission denied')
        with patch('monitor.fetcher.subprocess.run', return_value=done):
            with self.assertRaises(FetchError):
                fetch_logs(make_setting(), None)

    def test_fetch_timeout_raises(self):
        with patch('monitor.fetcher.subprocess.run', side_effect=subprocess.TimeoutExpired(cmd='ssh', timeout=120)):
            with self.assertRaises(FetchError):
                fetch_logs(make_setting(), None)

    def test_fetch_rejects_bad_host(self):
        with self.assertRaises(FetchError):
            fetch_logs(make_setting(ec2_host='example.com; rm -rf /'), None)


class ServiceTests(TestCase):
    def make_log(self, accessed_at):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address='203.0.113.10', accessed_at=accessed_at,
            method='GET', path='/', path_normalized='/', protocol='HTTP/1.1',
            http_status=200, size=1, raw_line='x', line_hash='h' * 64,
        )

    def test_cursor_none_without_logs(self):
        self.assertIsNone(current_cursor())

    def test_cursor_is_60_seconds_before_latest(self):
        t = dj_tz.now() - timedelta(hours=1)
        self.make_log(t)
        self.assertEqual(current_cursor(), t - timedelta(seconds=60))

    def test_cursor_never_exceeds_now(self):
        self.make_log(dj_tz.now() + timedelta(days=1))
        self.assertLess(current_cursor(), dj_tz.now())

    def test_running_batch_blocks_refresh(self):
        ImportBatch.objects.create(source='auto', state='running')
        with self.assertRaises(RefreshBusy):
            fetch_and_import()

class BackupTests(TransactionTestCase):
    def test_backup_is_valid_and_counts_match(self):
        batch = ImportBatch.objects.create(source='manual', state='success')
        AccessLog.objects.create(
            batch=batch, ip_address='203.0.113.10',
            accessed_at=dj_tz.now(), method='GET', path='/',
            path_normalized='/', protocol='HTTP/1.1', http_status=200,
            size=1, raw_line='x', line_hash='h' * 64,
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = create_backup(Path(tmp) / 'backup.db')
        self.assertEqual(result['integrity'], 'ok')
        self.assertEqual(result['access_log_count'], AccessLog.objects.count())

class StatsTests(TestCase):
    def make_log(self, accessed_at, path='/'):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address='203.0.113.10', accessed_at=accessed_at,
            method='GET', path=path, path_normalized=path, protocol='HTTP/1.1',
            http_status=200, size=1, raw_line='x', line_hash='h' * 64,
        )

    def test_is_document_path(self):
        self.assertTrue(is_document_path('/about'))
        self.assertFalse(is_document_path('/style.css'))
        self.assertFalse(is_document_path('/wp-content/uploads/a.png'))
        self.assertFalse(is_document_path(''))

    def test_daily_pv_uses_jst_dates(self):
        self.make_log(datetime(2026, 12, 3, 15, 30, tzinfo=dt_tz.utc))
        rows = daily_pv(AccessLog.objects.all())
        self.assertEqual(len(rows), 1)
        self.assertEqual(str(rows[0]['day']), '2026-12-04')
        self.assertEqual(rows[0]['count'], 1)

    def test_hourly_distribution_uses_jst_hours(self):
        self.make_log(datetime(2026, 12, 3, 15, 30, tzinfo=dt_tz.utc))
        rows = hourly_distribution(AccessLog.objects.all())
        self.assertEqual(rows[0]['hour'], 0)

    def test_assets_are_excluded_from_pv(self):
        t = datetime(2026, 12, 3, 1, 0, tzinfo=dt_tz.utc)
        self.make_log(t, '/')
        self.make_log(t, '/app.js')
        rows = daily_pv(AccessLog.objects.all())
        self.assertEqual(rows[0]['count'], 1)

class RankingTests(TestCase):
    def make_log(self, path='/', referer=''):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address='203.0.113.10',
            accessed_at=dj_tz.now(), method='GET', path=path,
            path_normalized=path, protocol='HTTP/1.1', http_status=200,
            size=1, referer=referer, raw_line='x', line_hash='h' * 64,
        )

    def test_resolve_period_default_is_7_days(self):
        start, end = resolve_period({})
        self.assertEqual((end - start).days, 7)
        self.assertEqual(end - timedelta(days=1), date.today())

    def test_resolve_period_custom(self):
        start, end = resolve_period(
            {'period': 'custom', 'start': '2026-12-01', 'end': '2026-12-02'}
        )
        self.assertEqual(start, date(2026, 12, 1))
        self.assertEqual(end, date(2026, 12, 3))

    def test_path_ranking_orders_by_count(self):
        self.make_log('/a')
        self.make_log('/a')
        self.make_log('/b')
        rows = path_ranking(AccessLog.objects.all())
        self.assertEqual(rows[0]['path_normalized'], '/a')
        self.assertEqual(rows[0]['count'], 2)

    def test_referrer_ranking_groups_by_host_and_marks_internal(self):
        self.make_log('/', 'https://google.com/search?q=1')
        self.make_log('/', 'https://google.com/search?q=2')
        self.make_log('/', 'http://example.com/about')
        rows = referrer_ranking(AccessLog.objects.all(), 'example.com')
        self.assertEqual(rows[0]['host'], 'google.com')
        self.assertEqual(rows[0]['count'], 2)
        self.assertFalse(rows[0]['internal'])
        internal = [r for r in rows if r['host'] == 'example.com'][0]
        self.assertTrue(internal['internal'])

class ScreenTests(TestCase):
    def make_log(self, ip='203.0.113.10', path='/', status=200, when=None):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address=ip, accessed_at=when or dj_tz.now(),
            method='GET', path=path, path_normalized=path, protocol='HTTP/1.1',
            http_status=status, size=1, raw_line='x', line_hash='h' * 64,
        )

    def test_log_search_filters_by_status(self):
        self.make_log(status=200)
        self.make_log(status=404)
        response = self.client.get('/logs/', {'status': '404'})
        self.assertEqual(response.context['total'], 1)

    def test_log_search_filters_by_path(self):
        self.make_log(path='/wp-login.php')
        self.make_log(path='/about')
        response = self.client.get('/logs/', {'path': 'wp-login'})
        self.assertEqual(response.context['total'], 1)

    def test_log_search_pagination(self):
        for _ in range(51):
            self.make_log()
        response = self.client.get('/logs/', {'page': '2'})
        self.assertEqual(len(response.context['page_obj']), 1)

    def test_analysis_excludes_own_ip_by_default(self):
        OwnIP.objects.create(ip_address='203.0.113.10')
        self.make_log()
        response = self.client.get('/analysis/')
        self.assertEqual(response.context['total_in_period'], 0)
        response = self.client.get('/analysis/', {'include_own': '1'})
        self.assertEqual(response.context['total_in_period'], 1)

    def test_dashboard_shows_freshness(self):
        self.make_log()
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['total_logs'], 1)

    def setUp(self):
        viewer = get_user_model().objects.create_user(
            username='viewer', password='viewer-pass'
        )
        self.client.force_login(viewer)

class IpScreenTests(TestCase):
    def make_log(self, ip='203.0.113.10', status=200):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address=ip, accessed_at=dj_tz.now(),
            method='GET', path='/', path_normalized='/', protocol='HTTP/1.1',
            http_status=status, size=1, raw_line='x', line_hash='h' * 64,
        )

    def test_ip_list_aggregates(self):
        self.make_log()
        self.make_log()
        self.make_log(ip='203.0.113.11')
        response = self.client.get('/ips/')
        rows = {row['ip_address']: row for row in response.context['page_obj']}
        self.assertEqual(rows['203.0.113.10']['total'], 2)

    def test_ip_detail_unknown_ip_is_404(self):
        response = self.client.get('/ips/203.0.113.99/')
        self.assertEqual(response.status_code, 404)

    def test_ip_detail_invalid_ip_is_404(self):
        response = self.client.get('/ips/not-an-ip/')
        self.assertEqual(response.status_code, 404)

    def test_register_and_unregister_own_ip(self):
        self.make_log()
        self.client.post('/ips/203.0.113.10/', {'action': 'register_own'})
        self.assertTrue(OwnIP.objects.filter(ip_address='203.0.113.10').exists())
        self.client.post('/ips/203.0.113.10/', {'action': 'unregister_own'})
        self.assertFalse(OwnIP.objects.filter(ip_address='203.0.113.10').exists())

    def setUp(self):
        viewer = get_user_model().objects.create_user(
            username='viewer', password='viewer-pass'
        )
        self.client.force_login(viewer)

class DetectionTests(TestCase):
    BASE = datetime(2026, 12, 3, 1, 0, tzinfo=dt_tz.utc)

    def make_log(self, ip='198.51.100.7', path='/', status=200, when=None, minutes=0):
        batch = ImportBatch.objects.create(source='manual', state='success')
        return AccessLog.objects.create(
            batch=batch, ip_address=ip,
            accessed_at=(when or self.BASE) + timedelta(minutes=minutes),
            method='GET', path=path, path_normalized=path, protocol='HTTP/1.1',
            http_status=status, size=1, raw_line='x', line_hash='h' * 64,
        )

    def test_rule_a_single_hit(self):
        self.make_log(path='/.env', status=403)
        run_detection_for_ips(['198.51.100.7'])
        event = DetectionEvent.objects.get(rule='A')
        self.assertEqual(event.count, 1)
        self.assertEqual(event.severity, 'medium')

    def test_rule_a_200_is_high(self):
        self.make_log(path='/xmlrpc.php', status=200)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.get(rule='A').severity, 'high')

    def test_rule_a_own_ip_excluded(self):
        OwnIP.objects.create(ip_address='198.51.100.7')
        self.make_log(path='/.env', status=403)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.count(), 0)

    def test_rule_b_threshold(self):
        for i in range(4):
            self.make_log(path='/wp-login.php', status=200, minutes=i)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.filter(rule='B').count(), 0)
        self.make_log(path='/wp-login.php', status=200, minutes=5)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.filter(rule='B').count(), 1)

    def test_rule_c_counts_documents_only(self):
        for i in range(100):
            self.make_log(path='/style.css', status=200, minutes=i % 50)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.filter(rule='C').count(), 0)
        for i in range(100):
            self.make_log(path='/page', status=200, minutes=i % 50)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.filter(rule='C').count(), 1)

    def test_rule_d_needs_distinct_paths(self):
        for i in range(20):
            self.make_log(path='/same', status=404, minutes=i % 10)
        run_detection_for_ips(['198.51.100.7'])
        self.assertEqual(DetectionEvent.objects.filter(rule='D').count(), 0)
        for i in range(20):
            self.make_log(path=f'/p{i}', status=404, minutes=i % 10)
        run_detection_for_ips(['198.51.100.7'])
        event = DetectionEvent.objects.get(rule='D')
        self.assertGreaterEqual(event.sub_metric, 10)

    def test_bucket_aggregation_and_rerun_preserves_handling(self):
        self.make_log(path='/.env', status=403, minutes=15)
        self.make_log(path='/.env', status=403, minutes=45)
        run_detection_for_ips(['198.51.100.7'])
        event = DetectionEvent.objects.get(rule='A')
        self.assertEqual(event.count, 2)
        event.handling_status = 'handled'
        event.handling_note = '確認済み'
        event.save()
        self.make_log(path='/.env', status=403, minutes=50)
        run_detection_for_ips(['198.51.100.7'])
        event.refresh_from_db()
        self.assertEqual(event.count, 3)
        self.assertEqual(event.handling_status, 'handled')
        self.assertEqual(event.handling_note, '確認済み')

class DetectionScreenTests(TestCase):
    def make_event(self):
        return DetectionEvent.objects.create(
            rule='A', ip_address='198.51.100.7', severity='high',
            bucket_start=dj_tz.now(), count=2,
            first_seen_at=dj_tz.now(), last_seen_at=dj_tz.now(),
        )

    def test_detection_list_filter_by_rule(self):
        self.make_event()
        response = self.client.get('/detections/', {'rule': 'A'})
        self.assertEqual(response.context['page_obj'].paginator.count, 1)
        response = self.client.get('/detections/', {'rule': 'B'})
        self.assertEqual(response.context['page_obj'].paginator.count, 0)

    def test_detection_detail_saves_handling(self):
        event = self.make_event()
        self.client.post(
            f'/detections/{event.id}/',
            {'handling_status': 'confirmed', 'handling_note': '自分の確認済み'},
        )
        event.refresh_from_db()
        self.assertEqual(event.handling_status, 'confirmed')
        self.assertEqual(event.handling_note, '自分の確認済み')

    def test_settings_updates_threshold(self):
        self.client.post('/settings/', {
            'rule_b_count': '7', 'rule_b_window_minutes': '10',
            'rule_c_count': '100', 'rule_c_window_minutes': '60',
            'rule_d_count': '20', 'rule_d_window_minutes': '10',
            'rule_d_distinct_paths': '10', 'rule_e_count': '5',
            'rule_e_window_minutes': '10',
        })
        self.assertEqual(Setting.load().rule_b_count, 7)

    def test_settings_rejects_non_positive(self):
        self.client.post('/settings/', {
            'rule_b_count': '0', 'rule_b_window_minutes': '10',
            'rule_c_count': '100', 'rule_c_window_minutes': '60',
            'rule_d_count': '20', 'rule_d_window_minutes': '10',
            'rule_d_distinct_paths': '10', 'rule_e_count': '5',
            'rule_e_window_minutes': '10',
        })
        self.assertEqual(Setting.load().rule_b_count, 5)

    def setUp(self):
        viewer = get_user_model().objects.create_user(
            username='viewer', password='viewer-pass'
        )
        self.client.force_login(viewer)

class AuthAndLoginHistoryTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username='tester', password='test-pass-123'
        )

    def test_anonymous_is_redirected_to_login(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/accounts/login/', response.url)

    def test_successful_login_is_recorded(self):
        self.client.post(
            '/accounts/login/', {'username': 'tester', 'password': 'test-pass-123'}
        )
        self.assertTrue(
            LoginHistory.objects.filter(
                username_tried='tester', succeeded=True
            ).exists()
        )

    def test_failed_login_is_recorded(self):
        self.client.post(
            '/accounts/login/', {'username': 'tester', 'password': 'wrong'}
        )
        self.assertTrue(
            LoginHistory.objects.filter(
                username_tried='tester', succeeded=False
            ).exists()
        )

    def test_rule_e_warning_on_dashboard(self):
        setting = Setting.load()
        setting.rule_e_count = 2
        setting.save()
        for _ in range(2):
            LoginHistory.objects.create(
                username_tried='aaa', succeeded=False, ip_address='127.0.0.1'
            )
        self.client.force_login(self.user)
        response = self.client.get('/')
        self.assertTrue(response.context['login_warning'])
