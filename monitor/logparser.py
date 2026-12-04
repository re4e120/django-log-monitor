import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

LOG_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\S+) (\S+) '
    r'"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$'
)

MONTHS = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12,
}


@dataclass
class ParsedLine:
    ip_address: str
    accessed_at: datetime
    method: str
    path: str
    path_normalized: str
    protocol: str
    http_status: int
    size: int | None
    referer: str
    user_agent: str
    raw_line: str
    line_hash: str


@dataclass
class SkippedLine:
    category: str
    reason: str
    raw_line: str


def _unescape(value):
    return value.replace('\\"', '"').replace('\\\\', '\\')


def _parse_datetime(value):
    day = int(value[0:2])
    month = MONTHS[value[3:6]]
    year = int(value[7:11])
    hour = int(value[12:14])
    minute = int(value[15:17])
    second = int(value[18:20])
    sign = 1 if value[21] == '+' else -1
    offset = timedelta(hours=int(value[22:24]), minutes=int(value[24:26])) * sign
    dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone(offset))
    return dt.astimezone(timezone.utc)


def _normalize_path(path):
    if not path:
        return ''
    base = path.split('?', 1)[0].split('#', 1)[0]
    return unquote(base)


def parse_line(raw):
    if raw is None:
        return None
    line = raw.rstrip('\r\n')
    if not line.strip():
        return None
    canonical = line
    match = LOG_RE.match(canonical)
    if match is None and ' | ' in line:
        canonical = line.split(' | ', 1)[1]
        match = LOG_RE.match(canonical)
    if match is None:
        first = canonical.split(' ', 1)[0] if canonical else ''
        try:
            ipaddress.ip_address(first)
        except ValueError:
            return SkippedLine('system', 'IPで始まらない行', canonical)
        return SkippedLine('broken', '結合ログ形式に一致しない', canonical)
    ip_s, dt_s, req_s, status_s, size_s, ref_s, ua_s = match.groups()
    try:
        ipaddress.ip_address(ip_s)
    except ValueError:
        return SkippedLine('broken', 'IPを解釈できない', canonical)
    if status_s == '-' or not status_s.isdigit():
        return SkippedLine('broken', 'ステータスが数値でない', canonical)
    try:
        accessed_at = _parse_datetime(dt_s)
    except (ValueError, KeyError, IndexError):
        return SkippedLine('broken', '日時を解釈できない', canonical)
    parts = [p for p in _unescape(req_s).split(' ') if p != '']
    if len(parts) >= 3:
        method, protocol = parts[0], parts[-1]
        path = ' '.join(parts[1:-1])
    elif len(parts) == 2:
        method, path, protocol = parts[0], parts[1], ''
    else:
        method, path, protocol = '', '', ''
    if size_s == '-':
        size = None
    elif size_s.isdigit():
        size = int(size_s)
    else:
        return SkippedLine('broken', 'サイズが数値でない', canonical)
    referer = '' if ref_s == '-' else _unescape(ref_s)
    user_agent = '' if ua_s == '-' else _unescape(ua_s)
    return ParsedLine(
        ip_address=ip_s,
        accessed_at=accessed_at,
        method=method,
        path=path,
        path_normalized=_normalize_path(path),
        protocol=protocol,
        http_status=int(status_s),
        size=size,
        referer=referer,
        user_agent=user_agent,
        raw_line=canonical,
        line_hash=hashlib.sha256(canonical.encode('utf-8')).hexdigest(),
    )