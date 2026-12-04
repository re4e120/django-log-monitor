import sqlite3
from pathlib import Path

from django.db import connection


def create_backup(dest_path):
    dest_path = Path(dest_path)
    dest = sqlite3.connect(dest_path)
    try:
        connection.ensure_connection()
        connection.connection.backup(dest)
    finally:
        dest.close()
    check = sqlite3.connect(f'file:{dest_path}?mode=ro', uri=True)
    try:
        integrity = check.execute('PRAGMA integrity_check').fetchone()[0]
        count = check.execute('SELECT COUNT(*) FROM monitor_accesslog').fetchone()[0]
    finally:
        check.close()
    return {'path': dest_path, 'integrity': integrity, 'access_log_count': count}