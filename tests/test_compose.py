import asyncio
import os
import uuid
import unittest

from handoff_agent import agent_a, agent_b, call, client


@unittest.skipUnless(os.environ.get('BIFROST_TEST_URL'), 'Requires the Compose SSH endpoint')
class ComposeIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_handoff(self):
        url = os.environ['BIFROST_TEST_URL']
        async with client(url, 'decline') as session:
            self.assertEqual(await agent_a(session, 'ssh', 22), {'status': 'not_approved'})
        async with client(url) as session:
            created = await agent_a(session, 'ssh', 22)
            self.assertIn('session_id', created, created)
        async with client(url) as session:
            self.assertEqual(await agent_b(session),
                             {'status': 'closed'})

    async def test_close_during_sudo_approval(self):
        url = os.environ['BIFROST_TEST_URL']
        received, release = asyncio.Event(), asyncio.Event()
        async with client(url, approval_received=received, approval_release=release) as approver:
            async with client(url) as owner:
                sid = (await call(owner, 'create_ssh_session', host='ssh'))['session_id']
                pending = asyncio.create_task(call(approver, 'warm_sudo', session_id=sid))
                try:
                    await asyncio.wait_for(received.wait(), timeout=5)
                    command = await call(owner, 'run_command', session_id=sid,
                                         command='sleep 60', wait=0)
                    self.assertEqual(command['status'], 'running')
                    results = await asyncio.gather(
                        call(owner, 'close_session', session_id=sid),
                        call(owner, 'close_session', session_id=sid),
                    )
                    self.assertCountEqual([result['status'] for result in results],
                                          ['closed', 'not_found'])
                finally:
                    release.set()
                    result = await asyncio.wait_for(pending, timeout=5)
                self.assertEqual(result['status'], 'closed', result)

    async def test_commands_and_sudo(self):
        url = os.environ['BIFROST_TEST_URL']
        async with client(url) as session:
            created = await call(session, 'create_ssh_session', host='ssh')
            self.assertEqual(created['status'], 'ready', created)
            sid = created['session_id']

            async def run(command, wait=15):
                return await call(session, 'run_command', session_id=sid, command=command, wait=wait)

            try:
                initial = await run("printf '🌉'; sleep 60", 0)
                self.assertEqual(initial['status'], 'running')
                self.assertEqual((await run('false', 0))['status'], 'busy')
                self.assertEqual((await call(session, 'warm_sudo', session_id=sid))['status'], 'busy')
                other = await call(session, 'create_ssh_session', host='ssh')
                self.assertEqual(other['status'], 'ready', other)
                other_id = other['session_id']
                try:
                    independent = await call(session, 'run_command', session_id=other_id,
                                             command="printf independent")
                    self.assertEqual(independent['output'], 'independent')
                finally:
                    await call(session, 'close_session', session_id=other_id)
                async with asyncio.timeout(5):
                    while True:
                        partial = await call(session, 'read_output', session_id=sid, offset=initial['offset'])
                        if partial['output'] == '🌉':
                            break
                        await asyncio.sleep(0.02)
                interrupted = await call(session, 'interrupt_session', session_id=sid)
                self.assertEqual(interrupted['status'], 'ready', interrupted)
                self.assertEqual((await run('false'))['exit_code'], 1)
                background = await run('(sleep 0.1; printf delayed) &')
                async with asyncio.timeout(5):
                    while True:
                        delayed = await call(session, 'read_output', session_id=sid,
                                             offset=background['next_offset'])
                        if 'delayed' in delayed['output']:
                            break
                        await asyncio.sleep(0.02)
                evicted = await run("printf '%070000d' 0")
                self.assertEqual(evicted['status'], 'expired', evicted)
                self.assertEqual((await call(session, 'read_output', session_id=sid,
                                             offset=initial['offset']))['status'], 'expired')
                self.assertEqual((await run('sudo -k'))['exit_code'], 0)
                async with client(url, 'decline') as declined:
                    self.assertEqual((await call(declined, 'warm_sudo', session_id=sid))['status'],
                                     'not_approved')
                self.assertNotEqual((await run('sudo -n /usr/bin/id -u'))['exit_code'], 0)
                self.assertEqual((await call(session, 'warm_sudo', session_id=sid))['status'], 'ready')
                privileged = await run('sudo -n /usr/bin/id -u')
                self.assertEqual(privileged['output'], '0\n')
                record = f'/tmp/bifrost-{uuid.uuid4().hex}'
                lost = await run(f'printf once >> {record}; printf before-loss; kill -KILL "$$"')
                self.assertEqual(lost['status'], 'uncertain', lost)
                self.assertIsNone(lost['exit_code'])
                self.assertEqual(lost['output'], 'before-loss')
                self.assertEqual((await run('true'))['status'], 'uncertain')
                observer = await call(session, 'create_ssh_session', host='ssh')
                observer_id = observer['session_id']
                try:
                    recorded = await call(session, 'run_command', session_id=observer_id,
                                          command=f'cat {record}; rm {record}')
                    self.assertEqual(recorded['output'], 'once')
                    normal_exit = await call(session, 'run_command', session_id=observer_id,
                                             command='exit 7')
                    self.assertEqual(normal_exit['exit_code'], 7, normal_exit)
                    self.assertEqual(normal_exit['status'], 'closed', normal_exit)
                finally:
                    await call(session, 'close_session', session_id=observer_id)
            finally:
                await call(session, 'close_session', session_id=sid)


@unittest.skipUnless(os.environ.get('BIFROST_TEST_STAGE'), 'Requires Compose fixture rotation')
class ComposeFixtureStages(unittest.IsolatedAsyncioTestCase):
    async def test_fixture_stage(self):
        expected = os.environ['BIFROST_TEST_STAGE']
        async with client(os.environ['BIFROST_TEST_URL']) as session:
            created = await call(session, 'create_ssh_session', host='ssh')
            if expected not in ('no-sudo-password', 'passwordless-policy'):
                self.assertEqual(created['status'], expected, created)
                return
            self.assertEqual(created['status'], 'ready', created)
            sid = created['session_id']
            try:
                await call(session, 'run_command', session_id=sid, command='sudo -k')
                result = await call(session, 'warm_sudo', session_id=sid)
                status = 'ready' if expected == 'passwordless-policy' else 'sudo_failed'
                self.assertEqual(result['status'], status, result)
            finally:
                await call(session, 'close_session', session_id=sid)
