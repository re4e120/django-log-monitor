import logging

from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.dispatch import receiver

from .models import LoginHistory

logger = logging.getLogger(__name__)


def _client_ip(request):
    if request is None:
        return None
    return request.META.get('REMOTE_ADDR') or None


@receiver(user_logged_in)
def record_login_success(sender, request, user, **kwargs):
    try:
        LoginHistory.objects.create(
            user=user,
            username_tried=user.get_username(),
            succeeded=True,
            ip_address=_client_ip(request),
            user_agent=(request.META.get('HTTP_USER_AGENT', '') if request else ''),
        )
    except Exception:
        logger.exception('ログイン履歴の記録に失敗しました')


@receiver(user_login_failed)
def record_login_failure(sender, credentials, request, **kwargs):
    try:
        LoginHistory.objects.create(
            user=None,
            username_tried=credentials.get('username', ''),
            succeeded=False,
            ip_address=_client_ip(request),
            user_agent=(request.META.get('HTTP_USER_AGENT', '') if request else ''),
        )
    except Exception:
        logger.exception('ログイン履歴の記録に失敗しました')