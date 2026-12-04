from datetime import datetime, timezone

from django.test import SimpleTestCase

from .logparser import ParsedLine, SkippedLine, parse_line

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