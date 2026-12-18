"""Exercise a built wheelhouse without invoking any privileged operations.

Run: python tests/package_smoke.py dist/wheelhouse
Use the same Python version as the wheelhouse build.
"""

import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def main(wheelhouse):
    wheel, = wheelhouse.glob('bifrost_mcp-*.whl')
    with tempfile.TemporaryDirectory(prefix='bifrost-smoke-') as temp:
        root = Path(temp)
        app = root / 'app'
        python = app / 'bin/python'
        subprocess.run([sys.executable, '-I', '-m', 'venv', app], check=True)
        subprocess.run([python, '-I', '-m', 'pip', '--isolated', 'install',
                        '--no-index', '--no-deps', *sorted(wheelhouse.glob('*.whl'))], check=True)
        subprocess.run([python, '-I', '-m', 'pip', 'check'], check=True)
        cli = app / 'bin/bifrost'
        subprocess.run([cli, 'mcp', 'install', '--help'], cwd=root, check=True)
        if os.geteuid() != 0:
            probe = subprocess.run([cli, 'mcp', 'install', '--wheelhouse', wheelhouse],
                                   cwd=root, capture_output=True, text=True)
            assert probe.returncode == 1 and not probe.stdout and 'sudo -- ' in probe.stderr
        command = [python, '-I', '-m', 'bifrost_mcp', '--state-dir', root / 'state']
        assert subprocess.run([*command, 'check-registration'], cwd=root).returncode == 3
        subprocess.run([*command, 'register', 'fixture-user'], cwd=root, check=True)
        subprocess.run([*command, 'check-registration'], cwd=root, check=True)
        # An abstract Unix socket avoids filesystem path-length limits.
        address = f'@bifrost-smoke-{os.getpid()}'
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
            listener.bind('\0' + address[1:])
            listener.settimeout(10)
            env = dict(os.environ, BIFROST_TOKEN='test-only-token', NOTIFY_SOCKET=address)
            with subprocess.Popen([*command, 'serve', '--port', '0', '--systemd-notify'],
                                  cwd=root, env=env) as service:
                try:
                    assert listener.recv(64) == b'READY=1'
                finally:
                    service.terminate()
                    service.wait(timeout=10)
        print(f'Package smoke passed: {wheel.name}')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
