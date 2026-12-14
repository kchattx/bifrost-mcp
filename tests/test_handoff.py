import asyncio
import socket
import unittest
from contextlib import asynccontextmanager

import asyncssh
import httpx2
import uvicorn
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def client(url, action='accept', token='test-token'):
    async def approve(context, params):
        assert 'tester' in params.message and '127.0.0.1' in params.message
        if action == 'accept':
            return types.ElicitResult(action='accept', content={})
        return types.ElicitResult(action='decline')

    async with httpx2.AsyncClient(headers={'Authorization': f'Bearer {token}'}) as http:
        async with streamable_http_client(url, http_client=http) as (rx, tx):
            async with ClientSession(rx, tx, elicitation_callback=approve) as session:
                await session.initialize()
                yield session


class Handoff(unittest.IsolatedAsyncioTestCase):
    async def test_denial_and_handoff(self):
        try:
            from bifrost_mcp.restart import create_app
        except ModuleNotFoundError as exc:
            self.fail(f'Restart service missing: {exc}')

        connections = []

        class Endpoint(asyncssh.SSHServer):
            def connection_made(self, conn):
                connections.append(conn)

            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return (username, password) == ('tester', 'test-password')

        async def bash(channel):
            proc = await asyncio.create_subprocess_exec(
                '/bin/bash', '--noprofile', '--norc', stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )

            assert proc.stdin is not None and proc.stdout is not None
            stdin, stdout = proc.stdin, proc.stdout

            async def input_loop():
                while data := await channel.stdin.read(4096):
                    stdin.write(data)
                    await stdin.drain()
                stdin.close()

            task = asyncio.create_task(input_loop())
            try:
                while data := await stdout.read(4096):
                    channel.stdout.write(data)
                channel.exit(await proc.wait())
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()

        key = asyncssh.generate_private_key('ssh-ed25519')
        endpoint = await asyncssh.create_server(
            Endpoint, '127.0.0.1', 0, server_host_keys=[key],
            process_factory=bash, encoding=None,
        )
        port = endpoint.get_port()
        known_hosts = b'[127.0.0.1]:' + str(port).encode() + b' ' + key.export_public_key()
        app = create_app('test-token', 'tester', 'test-password', known_hosts=known_hosts)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            url = f'http://127.0.0.1:{sock.getsockname()[1]}/mcp'
            server = uvicorn.Server(uvicorn.Config(app, log_level='warning', ws='none'))
            service = asyncio.create_task(server.serve(sockets=[sock]))
            try:
                async with asyncio.timeout(15):
                    while not server.started:
                        if service.done():
                            await service
                            self.fail('HTTP service did not start')
                        await asyncio.sleep(0.01)
                    await self.exercise(url, port, connections)
            finally:
                server.should_exit = True
                await service
                endpoint.close()
                await endpoint.wait_closed()

    async def exercise(self, url, port, connections):
        async def call(session, name, **arguments):
            result = await session.call_tool(name, arguments)
            self.assertFalse(result.is_error, result.content)
            return result.structured_content

        async with httpx2.AsyncClient() as http:
            self.assertEqual((await http.post(url)).status_code, 401)
        target = {'host': '127.0.0.1', 'port': port}
        async with client(url, 'decline') as a:
            self.assertEqual((await call(a, 'create_ssh_session', **target))['status'], 'not_approved')
        self.assertEqual(connections, [])
        async with client(url) as a:
            sid = (await call(a, 'create_ssh_session', **target))['session_id']
            setup = await call(a, 'run_command', session_id=sid, command='cd /tmp; value=kept')
            self.assertEqual(setup['exit_code'], 0)
            started = await call(a, 'run_command', session_id=sid,
                                 command="printf 'first🌉'; sleep 1; printf 'second'; false", wait=0)
            self.assertEqual(started['status'], 'running')
        async with client(url) as b:
            self.assertEqual((await call(b, 'list_sessions'))['sessions'][0]['session_id'], sid)
            while True:
                result = await call(b, 'read_output', session_id=sid, offset=started['offset'])
                if result['status'] != 'running':
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(result['output'], 'first🌉second')
            self.assertEqual(result['exit_code'], 1)
            self.assertEqual(result, await call(b, 'read_output', session_id=sid, offset=started['offset']))
            follow = await call(b, 'run_command', session_id=sid, command='printf "%s:%s" "$PWD" "$value"')
            self.assertEqual(follow['output'], '/tmp:kept')
            self.assertEqual((await call(b, 'close_session', session_id=sid))['status'], 'closed')
        self.assertEqual(len(connections), 1)
