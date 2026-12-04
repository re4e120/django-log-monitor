from datetime import date
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from monitor.backup import create_backup


class Command(BaseCommand):
    help = 'SQLite データベースのバックアップを作成し、検証する'

    def handle(self, *args, **options):
        db_path = Path(settings.DATABASES['default']['NAME'])
        backup_dir = db_path.parent / 'backups'
        backup_dir.mkdir(exist_ok=True)
        dest_path = backup_dir / f'db-backup-{date.today():%Y%m%d}.db'
        result = create_backup(dest_path)
        if result['integrity'] != 'ok':
            raise CommandError(f"バックアップの整合性チェックに失敗しました: {result['integrity']}")
        self.stdout.write(
            f"backup={result['path'].name} integrity={result['integrity']} "
            f"access_logs={result['access_log_count']}"
        )