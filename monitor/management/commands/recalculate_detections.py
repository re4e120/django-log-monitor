from django.core.management.base import BaseCommand

from monitor.detection import recalculate_all


class Command(BaseCommand):
    help = '全ログに対して検知を再計算する'

    def handle(self, *args, **options):
        touched, deleted = recalculate_all()
        self.stdout.write(f'events={touched} deleted={deleted}')