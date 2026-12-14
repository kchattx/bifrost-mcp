"""Persistent SSH sessions exposed over MCP Streamable HTTP."""

import asyncio
import ipaddress
import re
import secrets
import shlex
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import asyncssh
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from pydantic import BaseModel
from starlette.responses import Response

from .local import Credentials, HostTrust, LocalStore


def new_marker() -> str:
    return '\x1e' + secrets.token_hex(16) + ':'


def prompt_hook(marker: str) -> str:
    return f"""builtin printf '\\036{marker[1:]}%d\\037' "$?" """


class Approval(BaseModel):
    pass


@dataclass
class Shell:
    connection: asyncssh.SSHClientConnection
    process: asyncssh.SSHClientProcess
    target: dict
    prompt_marker: str | None = None
    output: str = ''
    earliest: int = 0
    exit_code: int | None = None
    closed: bool = False
    active: asyncio.Task | None = None
    command_task: asyncio.Task[tuple[int | None, int]] | None = None
    reader: asyncio.Task[None] | None = None
    completion: asyncio.Future[tuple[int | None, int]] | None = None
    marker: str = ''
    previous_marker: str = ''
    start: int = field(default=0, init=False)

    @property
    def state(self):
        if self.closed:
            return 'closed'
        if self.connection.is_closed() or self.process.is_closing():
            return 'uncertain'
        return 'running' if self.active and not self.active.done() else 'ready'

    def append(self, text):
        self.output += text
        evicted = max(0, len(self.output) - 65536)
        self.output = self.output[evicted:]
        self.earliest += evicted

    def read(self, offset, *, end_offset=None):
        if offset < self.earliest:
            return {'status': 'expired', 'earliest_offset': self.earliest,
                    'session_status': self.state}
        end = self.earliest + len(self.output)
        if offset > end:
            return {'status': 'invalid_offset', 'next_offset': end}
        limit = min(offset + 8192, end_offset if end_offset is not None else end)
        text = self.output[offset - self.earliest:limit - self.earliest]
        return {'status': self.state, 'offset': offset, 'output': text,
                'next_offset': offset + len(text), 'exit_code': self.exit_code}

    async def drain_output(self) -> None:
        tail = ''
        # Match complete frames and retain only an incomplete frame at the stream boundary.
        frame = re.compile(r'(\x1e[0-9a-f]{32}:)([0-9]{1,3})\x1f')
        incomplete = re.compile(r'\x1e(?:[0-9a-f]{0,32}|[0-9a-f]{32}:[0-9]{0,3})$')
        try:
            while chunk := await self.process.stdout.read(4096):
                tail += chunk
                start = 0
                for match in frame.finditer(tail):
                    frame_marker = match[1]
                    if frame_marker not in (self.marker, self.previous_marker):
                        continue
                    self.append(tail[start:match.start()])
                    if (frame_marker == self.marker and self.completion
                            and not self.completion.done()):
                        self.exit_code = int(match[2])
                        self.completion.set_result((self.exit_code, self.earliest + len(self.output)))
                    start = match.end()
                tail = tail[start:]
                pending = incomplete.search(tail)
                if pending:
                    self.append(tail[:pending.start()])
                    tail = pending[0]
                else:
                    self.append(tail)
                    tail = ''
            # OpenSSH can send the exit status after stdout EOF.
            async with asyncio.timeout(1):
                await self.process.wait_closed()
        except (OSError, asyncssh.Error):
            pass
        finally:
            self.append(tail)
            status = self.process.exit_status
            if status is not None and status >= 0:
                self.closed = True
            self.connection.close()
            if self.completion and not self.completion.done():
                self.exit_code = status if status is not None and status >= 0 else None
                self.completion.set_result((self.exit_code, self.earliest + len(self.output)))

    async def collect(self, command: str | None) -> tuple[int | None, int]:
        self.previous_marker = self.marker
        self.marker = self.prompt_marker if command is None and self.prompt_marker else new_marker()
        completion: asyncio.Future[tuple[int | None, int]] = asyncio.get_running_loop().create_future()
        self.completion = completion
        if self.reader is None:
            self.reader = asyncio.create_task(self.drain_output())
        try:
            if command is not None:
                if self.prompt_marker:
                    # Escape terminal control characters and shell quoting before writing the line.
                    quoted = ''.join(f'\\{byte:03o}' for byte in command.encode())
                    hook = shlex.quote(prompt_hook(self.marker))
                    self.process.stdin.write(
                        f"PROMPT_COMMAND={hook}; builtin eval -- $'{quoted}' </dev/null\n"
                    )
                else:
                    self.process.stdin.write(
                        f"eval -- {shlex.quote(command)}\n{prompt_hook(self.marker)}\n"
                    )
        except (OSError, asyncssh.Error):
            self.connection.close()
        return await asyncio.shield(completion)

    def launch(self, command: str | None) -> asyncio.Task[tuple[int | None, int]]:
        self.start = self.earliest + len(self.output)
        self.exit_code = None
        self.command_task = asyncio.create_task(self.collect(command))
        self.active = self.command_task
        return self.command_task

    async def close(self):
        self.closed = True
        self.connection.close()
        tasks = [task for task in (self.active, self.reader) if task is not None]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await self.connection.wait_closed()


def create_app(token: str, username: str = '', password: str = '', *,
               known_hosts: bytes | None = None, store: LocalStore | None = None):
    if not token or (store is None and (not username or not known_hosts)):
        raise ValueError('A token and credential configuration are required.')

    def credentials():
        return store.load() if store else Credentials(username, password)

    async def approved(ctx: Context, message: str) -> bool:
        try:
            async with asyncio.timeout(60):
                answer = await ctx.elicit(message, Approval)
        except Exception:
            return False
        return answer.action == 'accept' and answer.data is not None

    sessions: dict[str, Shell] = {}

    @asynccontextmanager
    async def lifespan(server):
        try:
            yield
        finally:
            await asyncio.gather(*(shell.close() for shell in sessions.values()))

    mcp = MCPServer('Bifrost', lifespan=lifespan)

    @mcp.tool(structured_output=True)
    async def create_ssh_session(host: str, ctx: Context, port: int = 22,
                                 username_override: str | None = None) -> dict[str, object]:
        if not 1 <= port <= 65535:
            return {'status': 'invalid_target'}
        if ':' in host:
            try:
                host = ipaddress.IPv6Address(host).compressed
            except ValueError:
                return {'status': 'invalid_target'}
        elif re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
            host = host.lower()
        else:
            return {'status': 'invalid_target'}
        try:
            registered = credentials()
        except (OSError, ValueError, TypeError):
            return {'status': 'credentials_unavailable'}
        login = registered.username
        if username_override not in (None, login):
            return {'status': 'username_conflict', 'message': 'Omit the override or use the registered username.'}
        if not await approved(ctx, f'Open SSH to [{host}]:{port} as {login}?'):
            return {'status': 'not_approved'}
        target = {'host': host, 'port': port, 'protocol': 'ssh', 'username': login}
        conn = None
        try:
            if registered != credentials():
                return {'status': 'credentials_changed', 'message': 'Retry to request fresh approval.'}
            trust = HostTrust(store, host, port) if store else None
            key = asyncssh.import_private_key(registered.private_key) if registered.private_key else None
            async with asyncio.timeout(10):
                conn = await asyncssh.connect(
                    host, port, config=None, username=login, agent_path=None,
                    known_hosts=b'# Bifrost host pins\n' if trust else known_hosts,
                    client_factory=(lambda: trust) if trust else None,
                    password=None if key else (registered.password or ''),
                    client_keys=[key] if key else [],
                    preferred_auth='publickey' if key else 'password',
                    keepalive_interval=15, keepalive_count_max=3,
                )
                if store:
                    host_key = conn.get_server_host_key()
                    if host_key is None or not store.pin(host, port, host_key):
                        raise asyncssh.HostKeyNotVerifiable('Host key changed during enrollment')
                    marker = new_marker()
                    hook = prompt_hook(marker)
                    launch = (
                        'stty -echo -echonl -onlcr -icanon; '
                        'exec env HISTFILE=/dev/null PS1= PS2= TERM=dumb '
                        f'PROMPT_COMMAND={shlex.quote(hook)} '
                        'bash --noprofile --norc --noediting -i'
                    )
                    proc = await conn.create_process(launch, term_type='dumb',
                                                     stderr=asyncssh.STDOUT, errors='replace')
                    shell = Shell(conn, proc, target, marker)
                    await shell.launch(None)
                else:
                    proc = await conn.create_process('bash --noprofile --norc',
                                                     stderr=asyncssh.STDOUT, errors='replace')
                    shell = Shell(conn, proc, target)
                    await shell.launch(':')
                if shell.state != 'ready' or shell.exit_code != 0:
                    return {'status': 'shell_not_ready'}
            sid = secrets.token_hex(16)
            sessions[sid] = shell
            conn = None  # ownership transferred to the service
            return {'status': 'ready', 'session_id': sid}
        except asyncssh.HostKeyNotVerifiable:
            return {'status': 'untrusted_host_key', 'message': 'Verify the key change locally, then use forget-host before retrying.'}
        except (TimeoutError, OSError, ValueError, TypeError, asyncssh.Error, asyncssh.KeyImportError):
            return {'status': 'connection_failed'}
        finally:
            if conn is not None:
                conn.close()

    @mcp.tool(structured_output=True)
    async def list_sessions() -> dict[str, object]:
        return {'sessions': [{'session_id': sid, 'target': shell.target, 'status': shell.state}
                             for sid, shell in sessions.items()]}

    @mcp.tool(structured_output=True)
    async def run_command(session_id: str, command: str, wait: float = 15) -> dict[str, object]:
        shell = sessions.get(session_id)
        if shell is None:
            return {'status': 'not_found'}
        if shell.state != 'ready':
            return {'status': 'busy' if shell.state == 'running' else shell.state}
        if not 0 <= wait <= 300 or '\x00' in command:
            return {'status': 'invalid_command_or_wait'}
        task = shell.launch(command)
        offset = shell.start
        if wait:
            await asyncio.wait({task}, timeout=wait)
        if task.done():
            code, end = task.result()
            return shell.read(offset, end_offset=end) | {'exit_code': code}
        return shell.read(offset)

    @mcp.tool(structured_output=True)
    async def interrupt_session(session_id: str) -> dict[str, object]:
        shell = sessions.get(session_id)
        if shell is None:
            return {'status': 'not_found'}
        if shell.state != 'running':
            return {'status': shell.state}
        task = shell.active
        assert task is not None
        if shell.prompt_marker is None or task is not shell.command_task:
            return {'status': 'busy'}
        try:
            # Yield to a newly scheduled invocation before writing the terminal interrupt.
            await asyncio.sleep(0)
            if not task.done():
                shell.process.stdin.write('\x03')
                await asyncio.wait({task}, timeout=5)
        except (OSError, asyncssh.Error):
            shell.connection.close()
        if not task.done():
            shell.connection.close()
        return {'status': shell.state, 'exit_code': shell.exit_code}

    @mcp.tool(structured_output=True)
    async def warm_sudo(session_id: str, ctx: Context) -> dict[str, object]:
        shell = sessions.get(session_id)
        if shell is None:
            return {'status': 'not_found'}
        target = shell.target
        endpoint = f"[{target['host']}]:{target['port']}"
        if not await approved(ctx, f"Warm the sudo cache on SSH {endpoint} as {target['username']}?"):
            return {'status': 'not_approved'}
        if shell.state != 'ready':
            return {'status': 'busy' if shell.state == 'running' else shell.state}
        try:
            registered = credentials()
        except (OSError, ValueError, TypeError):
            return {'status': 'credentials_unavailable'}
        if registered.username != target['username']:
            return {'status': 'credentials_changed'}

        async def validate():
            try:
                async with asyncio.timeout(10):
                    if registered.sudo_password is not None:
                        # Keep the password outside the agent's persistent Bash process.
                        result = await shell.connection.run(
                            '/usr/bin/sudo -S -p "" -v', input=registered.sudo_password + '\n',
                            stdout=asyncssh.DEVNULL, stderr=asyncssh.DEVNULL,
                        )
                        if result.exit_status != 0:
                            return {'status': 'sudo_failed', 'message': 'Check local sudo credentials and remote policy.'}
                    code, _ = await shell.collect('/usr/bin/sudo -n -v >/dev/null 2>&1')
                    if code == 0:
                        return {'status': 'ready'}
                    if shell.state in ('closed', 'uncertain'):
                        return {'status': shell.state}
            except (TimeoutError, OSError, asyncssh.Error):
                shell.connection.close()
                return {'status': shell.state}
            return {'status': 'sudo_failed', 'message': 'Check whether remote sudo policy permits noninteractive validation in this shell.'}

        shell.exit_code = None
        shell.active = asyncio.create_task(validate())
        return await asyncio.shield(shell.active)

    @mcp.tool(structured_output=True)
    async def read_output(session_id: str, offset: int) -> dict[str, object]:
        shell = sessions.get(session_id)
        return shell.read(offset) if shell else {'status': 'not_found'}

    @mcp.tool(structured_output=True)
    async def close_session(session_id: str) -> dict[str, object]:
        shell = sessions.pop(session_id, None)
        if shell is None:
            return {'status': 'not_found'}
        await shell.close()
        return {'status': 'closed'}

    app = mcp.streamable_http_app()
    expected = b'Bearer ' + token.encode()

    async def authenticated(scope, receive, send):
        if scope['type'] == 'http':
            values = [value for name, value in scope['headers'] if name == b'authorization']
            if len(values) != 1 or not secrets.compare_digest(values[0], expected):
                await Response(status_code=401, headers={'WWW-Authenticate': 'Bearer'})(scope, receive, send)
                return
        await app(scope, receive, send)

    return authenticated
