"""Install a trusted offline release as a Linux systemd service."""

import os
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path


ACCOUNT = 'bifrost-mcp'
UNIT = f'{ACCOUNT}.service'
SYSTEMCTL = '/usr/bin/systemctl'
RUNUSER = '/usr/sbin/runuser'
SYSTEM_PYTHON = '/usr/bin/python3'
COMMAND_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
               'HOME': '/root', 'PIP_CONFIG_FILE': '/dev/null'}


@dataclass(frozen=True)
class Paths:
    app: Path = Path('/opt/bifrost-mcp')
    unit: Path = Path('/etc/systemd/system/bifrost-mcp.service')
    config: Path = Path('/etc/bifrost-mcp')
    state: Path = Path('/var/lib/bifrost-mcp')


def release_version() -> str:
    return version('bifrost-mcp')


def run_command(*argv: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=check, env=COMMAND_ENV, cwd='/', umask=0o022,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)


def ensure_account(state: Path) -> tuple[int, int]:
    try:
        account = pwd.getpwnam(ACCOUNT)
    except KeyError:
        run_command('/usr/sbin/useradd', '--system', '--user-group', '--no-create-home',
                    '--home-dir', str(state), '--shell', '/usr/sbin/nologin', ACCOUNT)
        account = pwd.getpwnam(ACCOUNT)
    if not account.pw_uid or not account.pw_gid or account.pw_dir != str(state) or account.pw_shell not in (
            '/usr/sbin/nologin', '/sbin/nologin', '/bin/false'):
        raise ValueError('The existing bifrost-mcp account is not a dedicated service account.')
    return account.pw_uid, account.pw_gid


def ensure_state(state: Path, uid: int, gid: int) -> None:
    try:
        state.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chmod(state, 0o700)
        os.chown(state, uid, gid)
    info = state.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('The state directory must be owned by bifrost-mcp and have mode 0700.')


def stage_application(destination: Path, wheelhouse: Path, wheel_name: str) -> None:
    # Snapshot the explicitly trusted input into a private directory. pip must
    # never see the caller's config, index, source distributions or working dir.
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        wheels = Path(temporary)
        for entry in wheelhouse.glob('*.whl'):
            with os.fdopen(os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise ValueError('Wheelhouse entries must be regular wheel files.')
                with (wheels / entry.name).open('xb') as target:
                    shutil.copyfileobj(source, target)
        run_command(SYSTEM_PYTHON, '-I', '-m', 'venv', str(destination))
        release = wheels / wheel_name
        dependencies = sorted(str(wheel) for wheel in wheels.glob('*.whl') if wheel != release)
        python = str(destination / 'bin/python')
        run_command(python, '-I', '-m', 'pip', '--isolated', 'install',
                    '--disable-pip-version-check', '--no-cache-dir', '--no-index', '--no-deps',
                    str(release), *dependencies)
        run_command(python, '-I', '-m', 'pip', '--isolated', 'check')
        run_command(python, '-I', '-m', 'bifrost_mcp', '--help')


def get_token(config: Path) -> str:
    config.mkdir(mode=0o700, exist_ok=True)
    info = config.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('The service config directory must be root-owned with mode 0700.')
    path = config / 'service.env'
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding='ascii') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError('The service token file must be root-owned with mode 0600.')
            match = re.fullmatch(r'BIFROST_TOKEN=([A-Za-z0-9._~+/=-]+)\n?', stream.read(4096))
            if not match or stream.read(1):
                raise ValueError('The existing service token file has an invalid format.')
            return match[1]
    except FileNotFoundError:
        token = secrets.token_urlsafe(32)
        with tempfile.NamedTemporaryFile(mode='w', dir=config, encoding='ascii') as stream:
            stream.write(f'BIFROST_TOKEN={token}\n')
            stream.flush()
            os.fsync(stream.fileno())
            path.hardlink_to(stream.name)
        return token


def render_unit(paths: Paths) -> str:
    return f'''[Unit]
Description=Bifrost MCP
After=network.target

[Service]
Type=notify
User={ACCOUNT}
Group={ACCOUNT}
WorkingDirectory={paths.app}
EnvironmentFile={paths.config / 'service.env'}
ExecStart={paths.app / 'bin/python'} -I -m bifrost_mcp --state-dir {paths.state} serve --bind 127.0.0.1 --systemd-notify
TimeoutStartSec=30s
Restart=on-failure
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
'''


def publish(paths: Paths, application: Path) -> None:
    with tempfile.TemporaryDirectory(dir=paths.unit.parent) as temporary:
        pending_unit = Path(temporary) / UNIT
        pending_unit.write_text(render_unit(paths), encoding='utf-8')
        pending_unit.chmod(0o644)
        old_application = application.parent / 'previous'
        if os.path.lexists(paths.app):
            paths.app.rename(old_application)
        try:
            application.rename(paths.app)
            try:
                pending_unit.replace(paths.unit)
            except OSError:
                paths.app.rename(application)
                raise
        except OSError:
            if os.path.lexists(old_application):
                old_application.rename(paths.app)
            raise


def is_root() -> bool:
    return os.geteuid() == 0


def install_service(wheelhouse: Path, *, trust_release: bool, paths: Paths = Paths()) -> int:
    launcher = Path(sys.argv[0]).absolute()
    wheelhouse = wheelhouse.absolute()
    if not is_root():
        rerun = ['sudo', '--', str(launcher), 'mcp', 'install', '--trust-release',
                 '--wheelhouse', str(wheelhouse)]
        print('Root is required. After verifying the release and wheelhouse, run:\n'
              + shlex.join(rerun), file=sys.stderr)
        return 1
    if not trust_release:
        print('Verify the launcher and wheelhouse before rerunning with --trust-release.', file=sys.stderr)
        return 1

    try:
        replacing = os.path.lexists(paths.app) or os.path.lexists(paths.unit)
        running = run_command(SYSTEMCTL, 'is-active', '--quiet', UNIT, check=False).returncode == 0
        if replacing:
            if running:
                print('Replacing the running service will end open SSH sessions.', file=sys.stderr)
            print('We found that you might have a previous version or leftover artifacts from a '
                  'previous version. Do you want to replace those? [y/N] ', end='',
                  file=sys.stderr, flush=True)
            if sys.stdin.readline().strip().lower() not in ('y', 'yes'):
                print('Installation declined; nothing changed.', file=sys.stderr)
                return 1

        wheel_name = f'bifrost_mcp-{release_version()}-py3-none-any.whl'
        if not (wheelhouse / wheel_name).is_file():
            raise ValueError(f'The wheelhouse must contain {wheel_name}.')
        uid, gid = ensure_account(paths.state)
        ensure_state(paths.state, uid, gid)
        release_command = [str(Path(sys.executable).absolute()), '-I', '-m', 'bifrost_mcp',
                           '--state-dir', str(paths.state)]
        status = run_command(RUNUSER, '-u', ACCOUNT, '--', *release_command,
                             'check-registration', check=False).returncode
        if status == 3:
            register = ['sudo', '-u', ACCOUNT, '--', *release_command, 'register']
            print('Register credentials using the chosen release, then rerun the installer:\n'
                  + shlex.join(register) + ' REMOTE_USER --ssh-password --sudo-password', file=sys.stderr)
            return 1
        if status != 0:
            raise ValueError('Could not validate registration as bifrost-mcp; check state permissions '
                             'and make the release launcher environment readable by that account.')

        with tempfile.TemporaryDirectory(prefix='.bifrost-mcp-', dir=paths.app.parent) as temporary:
            application = Path(temporary) / 'app'
            application.mkdir(mode=0o755)
            application.chmod(0o755)
            stage_application(application, wheelhouse, wheel_name)
            token = get_token(paths.config)
            publish(paths, application)
        run_command(SYSTEMCTL, 'daemon-reload')
        run_command(SYSTEMCTL, 'enable', UNIT)
        run_command(SYSTEMCTL, 'restart' if running else 'start', UNIT)
        run_command(SYSTEMCTL, 'is-enabled', '--quiet', UNIT)
        if run_command(SYSTEMCTL, 'is-active', '--quiet', UNIT, check=False).returncode != 0:
            raise ValueError('The service is not running; check journalctl -u bifrost-mcp.service.')
    except subprocess.CalledProcessError as error:
        print(f'Installation failed: {Path(error.cmd[0]).name} exited with status {error.returncode}. '
              'Check the wheelhouse, system Python/venv support, or journalctl -u bifrost-mcp.service.',
              file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as error:
        print(f'Installation failed: {error}', file=sys.stderr)
        return 1

    print('Bifrost MCP is enabled and running. Keep the token on stdout private.', file=sys.stderr)
    print(token)
    return 0
