"""Run the HTTP service or manage its private local state."""

import argparse
import getpass
import os
import re
import socket
from pathlib import Path

import uvicorn

from .local import Credentials, LocalStore
from .server import create_app
from .ssh import asyncssh, import_private_key


def _serve_token() -> str:
    if 'BIFROST_TOKEN' in os.environ:
        return os.environ['BIFROST_TOKEN']
    try:
        with Path('.env').open(encoding='utf-8') as config:
            for line in config:
                key, separator, value = line.partition('=')
                if separator and key.strip() == 'BIFROST_TOKEN':
                    return value.strip()
    except FileNotFoundError:
        pass
    return ''


def _serve(app, *, host: str, port: int, notify: bool) -> None:
    if not notify:
        uvicorn.run(app, host=host, port=port, ws='none', proxy_headers=False)
        return

    class SystemdServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            if self.started:
                address = os.environ['NOTIFY_SOCKET']
                if address.startswith('@'):
                    address = '\0' + address[1:]
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as connection:
                    connection.sendto(b'READY=1', address)

    SystemdServer(uvicorn.Config(app, host=host, port=port, ws='none', proxy_headers=False)).run()


def main() -> None:
    parser = argparse.ArgumentParser(prog='python -m bifrost_mcp')
    parser.add_argument('--state-dir', type=Path, default=Path.home() / '.bifrost')
    commands = parser.add_subparsers(dest='action', required=True)
    register = commands.add_parser('register', help='Register or replace local credentials')
    register.add_argument('username')
    ssh = register.add_mutually_exclusive_group()
    ssh.add_argument('--ssh-password', action='store_true', help='Prompt for an SSH password')
    ssh.add_argument('--key', type=Path, help='Import an unencrypted SSH private key')
    register.add_argument('--sudo-password', action='store_true', help='Prompt for a sudo password')
    forget = commands.add_parser('forget-host', help='Remove a host pin after verifying a key change')
    forget.add_argument('host')
    forget.add_argument('--port', type=int, default=22)
    commands.add_parser('check-registration', help='Check whether private credentials are registered')
    serve = commands.add_parser('serve')
    serve.add_argument('--systemd-notify', action='store_true', help=argparse.SUPPRESS)
    serve.add_argument('--bind', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=8765)
    args = parser.parse_args()

    try:
        store = LocalStore(args.state_dir)
        if args.action == 'register':
            if not re.fullmatch(r'[^\s\x00-\x1f\x7f]+', args.username):
                parser.error('Specify a valid SSH username.')
            key = args.key.read_text() if args.key else None
            if key is not None:
                import_private_key(key)
            password = getpass.getpass('SSH password: ') if args.ssh_password else None
            sudo_password = getpass.getpass('Sudo password: ') if args.sudo_password else None
            store.register(Credentials(args.username, password, key, sudo_password))
        elif args.action == 'forget-host':
            store.forget(args.host.lower(), args.port)
        elif args.action == 'check-registration':
            try:
                store.load()
            except FileNotFoundError:
                parser.exit(3)
        else:
            token = _serve_token()
            if not token or not token.isascii() or any(char.isspace() for char in token):
                parser.error('Set BIFROST_TOKEN in the environment or .env to a nonempty ASCII bearer token.')
            store.load()
            _serve(create_app(token, store=store, systemd=args.systemd_notify), host=args.bind, port=args.port,
                   notify=args.systemd_notify)
    except (OSError, ValueError, TypeError, asyncssh.Error, asyncssh.KeyImportError):
        parser.exit(1, 'Unable to access Bifrost state or import the SSH key. Check local permissions and configuration.\n')


if __name__ == '__main__':
    main()
