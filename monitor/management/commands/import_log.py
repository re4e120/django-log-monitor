from django.core.management.base import BaseCommand, CommandError

from monitor.importer import import_lines
from monitor.models import ImportBatch


class Command(BaseCommand):
    help = 'Apache アクセスログのファイルを取り込む'

    def add_arguments(self, parser):
        parser.add_argument('file_path')

    def handle(self, *args, **options):
        with open(options['file_path'], encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
        batch = import_lines(lines, 'manual')
        if batch.state == ImportBatch.State.FAILED:
            raise CommandError(f'取り込みに失敗しました: {batch.failure_reason}')
        self.stdout.write(
            f'total={batch.total_lines} new={batch.new_count} '
            f'duplicate={batch.duplicate_count} skipped={batch.skipped_count}'
        )