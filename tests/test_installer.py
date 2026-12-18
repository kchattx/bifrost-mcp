import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from bifrost_mcp import installer


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.paths = installer.Paths(root / 'app', root / 'unit', root / 'config', root / 'state')
        self.wheels = root / 'wheels'
        self.wheels.mkdir()
        (self.wheels / 'bifrost_mcp-2.0.0-py3-none-any.whl').touch()
        self.creds = False
        self.active = False
        self.start_fails = False
        self.calls = []

    def run_command(self, *argv, check=True):
        self.calls.append(argv)
        if argv[0] == '/usr/sbin/runuser':
            status = 0 if self.creds else 3
        elif argv[1] == 'is-active':
            status = 0 if self.active else 3
        elif argv[1] in ('start', 'restart'):
            self.active = not self.start_fails
            status = 0
        else:
            status = 0
        return subprocess.CompletedProcess(argv, status)

    def invoke(self, uid=0, answer='y', trust=True):
        output, error = io.StringIO(), io.StringIO()
        with (patch.object(installer, 'is_root', return_value=(uid == 0)),
              patch.object(installer, 'run_command', side_effect=self.run_command),
              patch.object(installer, 'release_version', return_value='2.0.0'),
              patch.object(installer, 'stage_application'),
              patch.object(installer, 'ensure_account', return_value=(os.getuid(), os.getgid())),
              patch('sys.stdin', io.StringIO(answer + '\n')),
              redirect_stdout(output), redirect_stderr(error)):
            status = installer.install_service(self.wheels, trust_release=trust, paths=self.paths)
        return status, output.getvalue(), error.getvalue()

    def test_non_root_and_missing_trust_do_not_touch_host(self):
        status, out, err = self.invoke(uid=1000, trust=False)
        self.assertNotEqual(status, 0)
        self.assertIn('sudo -- ', err)
        self.assertIn('--trust-release', err)
        self.assertNotEqual(self.invoke(trust=False)[0], 0)
        self.assertFalse(self.calls)
        self.assertFalse(self.paths.state.exists())

    def test_register_then_rerun(self):
        status, out, err = self.invoke()
        self.assertNotEqual(status, 0)
        self.assertIn('sudo -u bifrost-mcp -- ', err)
        self.assertIn(f'--state-dir {self.paths.state} register', err)
        self.assertFalse(self.paths.app.exists())
        self.assertFalse(self.paths.unit.exists())
        self.assertFalse(self.paths.config.exists())
        self.assertEqual(self.paths.state.stat().st_mode & 0o777, 0o700)
        self.creds = True
        status, out, err = self.invoke()
        self.assertEqual(status, 0, err)
        self.assertIn('User=bifrost-mcp', self.paths.unit.read_text())
        self.assertIn('Type=notify', self.paths.unit.read_text())
        self.assertIn('--bind 127.0.0.1', self.paths.unit.read_text())
        self.assertIn(('/usr/bin/systemctl', 'enable', 'bifrost-mcp.service'), self.calls)
        self.assertIn(('/usr/bin/systemctl', 'start', 'bifrost-mcp.service'), self.calls)
        token = self.paths.config / 'service.env'
        self.assertIn(f'BIFROST_TOKEN={out.strip()}\n', token.read_text())
        self.assertEqual(token.stat().st_mode & 0o777, 0o600)

    def test_partial_and_complete_replacements(self):
        for app, unit in ((True, False), (False, True), (True, True)):
            with self.subTest(app=app, unit=unit), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.paths = installer.Paths(root / 'app', root / 'unit', root / 'config', root / 'state')
                self.paths.state.mkdir(mode=0o700)
                credentials = self.paths.state / 'credentials.json'
                credentials.write_text('fixture credentials')
                pin = self.paths.state / 'host-fixture.pub'
                pin.write_text('fixture host pin')
                self.paths.config.mkdir(mode=0o700)
                token = self.paths.config / 'service.env'
                token.write_text('BIFROST_TOKEN=fixture-token\n')
                token.chmod(0o600)
                if app:
                    self.paths.app.mkdir()
                    (self.paths.app / 'old').touch()
                if unit:
                    self.paths.unit.write_text('old unit')
                self.creds = self.active = True
                status, out, err = self.invoke(answer='')
                self.assertNotEqual(status, 0)
                self.assertEqual(err.count('Do you want to replace those?'), 1)
                self.assertIn('open SSH sessions', err)
                self.assertEqual(self.paths.app.exists(), app)
                self.assertEqual(self.paths.unit.exists(), unit)
                self.creds = False
                self.assertNotEqual(self.invoke()[0], 0)
                self.assertEqual(self.paths.app.exists(), app)
                self.assertEqual(self.paths.unit.exists(), unit)
                self.creds = True
                status, out, err = self.invoke()
                self.assertEqual(status, 0, err)
                self.assertEqual(err.count('Do you want to replace those?'), 1)
                self.assertEqual(out, 'fixture-token\n')
                self.assertEqual(credentials.read_text(), 'fixture credentials')
                self.assertEqual(pin.read_text(), 'fixture host pin')
                self.assertEqual(token.read_text(), 'BIFROST_TOKEN=fixture-token\n')
                self.assertFalse((self.paths.app / 'old').exists())
                self.assertTrue(self.paths.unit.is_file())
                self.assertIn(('/usr/bin/systemctl', 'restart', 'bifrost-mcp.service'), self.calls)

    def test_inactive_after_start_does_not_print_token(self):
        self.creds = self.start_fails = True
        status, out, err = self.invoke()
        self.assertNotEqual(status, 0)
        self.assertEqual(out, '')
        self.assertIn('not running', err)
