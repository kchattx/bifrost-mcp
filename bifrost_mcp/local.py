"""Private local credential storage and persistent SSH host pins."""

import hashlib
import ipaddress
import json
import os
import stat
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from .ssh import asyncssh


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str | None = None
    private_key: str | None = None
    sudo_password: str | None = None


class LocalStore:
    def __init__(self, directory: Path):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('The state directory must be owned by the service user and private (0700).')
        self.directory = directory

    def _read(self, path: Path) -> str:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding='utf-8') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError('State files must be owned by the service user and private (0600).')
            return stream.read()

    def _write(self, path: Path, value: str, *, replace: bool) -> None:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.directory,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
                if replace:
                    temporary.replace(path)
                else:
                    path.hardlink_to(temporary)
            finally:
                temporary.unlink(missing_ok=True)

    def load(self) -> Credentials:
        return Credentials(**json.loads(self._read(self.directory / 'credentials.json')))

    def register(self, credentials: Credentials) -> None:
        self._write(self.directory / 'credentials.json', json.dumps(asdict(credentials)), replace=True)

    def _host_path(self, host: str, port: int) -> Path:
        normalized = ipaddress.IPv6Address(host).compressed if ':' in host else host.lower()
        endpoint = hashlib.sha256(f'[{normalized}]:{port}'.encode()).hexdigest()
        return self.directory / f'host-{endpoint}.pub'

    def pin(self, host: str, port: int, key: asyncssh.SSHKey) -> bool:
        path = self._host_path(host, port)
        try:
            self._write(path, key.export_public_key().decode('ascii'), replace=False)
        except FileExistsError:
            pass
        return self.matches(host, port, key)

    def matches(self, host: str, port: int, key: asyncssh.SSHKey) -> bool:
        try:
            return self._read(self._host_path(host, port)) == key.export_public_key().decode('ascii')
        except FileNotFoundError:
            return True

    def forget(self, host: str, port: int) -> None:
        self._host_path(host, port).unlink(missing_ok=True)


class HostTrust(asyncssh.SSHClient):
    def __init__(self, store: LocalStore, host: str, port: int):
        self.store = store
        self.host = host
        self.port = port

    def validate_host_public_key(self, host, addr, port, key):
        return self.store.matches(self.host, self.port, key)
