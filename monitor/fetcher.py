import re
import subprocess
from pathlib import Path


class FetchError(Exception):
    pass


_SAFE_PATH = re.compile(r'^[A-Za-z0-9._\-/]+$')
_SAFE_HOST = re.compile(r'^[A-Za-z0-9.\-]+$')
_SAFE_USER = re.compile(r'^[A-Za-z0-9._\-]+$')


def _require(pattern, value, label):
    if not value or not pattern.match(value):
        raise FetchError(f'設定が不正です: {label}')


def build_remote_command(compose_dir, since):
    command = f'cd {compose_dir} && sudo -n docker compose logs --no-log-prefix --no-color'
    if since is not None:
        command += ' --since ' + since.strftime('%Y-%m-%dT%H:%M:%SZ')
    command += ' wordpress'
    return command


def fetch_logs(setting, since):
    _require(_SAFE_HOST, setting.ec2_host, '接続先ホスト')
    _require(_SAFE_USER, setting.ec2_user, 'ユーザー')
    _require(_SAFE_PATH, setting.compose_dir, 'Composeの場所')
    if not setting.ssh_key_path or not Path(setting.ssh_key_path).expanduser().exists():
        raise FetchError('設定が不正です: 鍵ファイルが存在しません')
    remote = build_remote_command(setting.compose_dir, since)
    args = [
        'ssh',
        '-i', str(Path(setting.ssh_key_path).expanduser()),
        '-o', 'BatchMode=yes',
        '-o', 'ConnectTimeout=10',
        '-o', 'StrictHostKeyChecking=yes',
        f'{setting.ec2_user}@{setting.ec2_host}',
        remote,
    ]
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=120)
    except subprocess.TimeoutExpired:
        raise FetchError('SSH取得がタイムアウトしました')
    except OSError as exc:
        raise FetchError(f'SSHを実行できませんでした: {exc}')
    if result.returncode != 0:
        detail = (result.stderr or '').strip().splitlines()
        summary = detail[0] if detail else f'終了コード {result.returncode}'
        raise FetchError(f'SSH取得に失敗しました: {summary}')
    return result.stdout.splitlines()