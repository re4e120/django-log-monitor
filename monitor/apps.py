from django.apps import AppConfig
from django.db.backends.signals import connection_created


def _enable_wal(sender, connection, **kwargs):
    if connection.vendor == 'sqlite':
        connection.cursor().execute('PRAGMA journal_mode=WAL;')


class MonitorConfig(AppConfig):
    name = 'monitor'

    def ready(self):
        connection_created.connect(_enable_wal)
        from . import signals  # noqa: F401