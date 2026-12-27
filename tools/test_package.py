import json
import os
import plistlib
import stat
import tempfile
import unittest
from pathlib import Path
from package import main, require_stdio, select_bins, smoke_env, stage


class Layout(unittest.TestCase):
    def test_portable(self):
        for system in ('Windows', 'Linux', 'Darwin'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                suffix = '.exe' if system == 'Windows' else ''
                desktop = root / ('dotway-desktop' + suffix)
                cli = root / ('dotway-cli' + suffix)
                for binary in (desktop, cli):
                    binary.write_bytes(b'fixture')
                    binary.chmod(0o644)
                bundle = root / 'stage'
                app = stage(system, bundle, (b for b in (desktop, cli)))
                self.assertEqual(app.read_bytes(), b'fixture')
                self.assertTrue((app.parent / cli.name).is_file())
                if system != 'Windows' and os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(app.stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE((app.parent / cli.name).stat().st_mode), 0o755)
                if system == 'Darwin':
                    info = plistlib.loads((app.parent.parent / 'Info.plist').read_bytes())
                    self.assertEqual(info['CFBundleExecutable'], app.name)
                    self.assertEqual(info['CFBundleIdentifier'], 'app.dotbridge.desktop')
                    self.assertEqual(info['CFBundleDisplayName'], 'Dot Way')
                    self.assertEqual(info['CFBundleInfoDictionaryVersion'], '6.0')
                else:
                    self.assertEqual(app, bundle / ('Dot Way' + suffix))

    def test_missing_host(self):
        with self.assertRaises(ValueError):
            stage('Linux', Path('unused'), [])

    def test_duplicate_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / 'a'
            b = root / 'b'
            a.mkdir()
            b.mkdir()
            first = a / 'dotway-desktop'
            second = b / 'dotway-desktop'
            for path in (first, second):
                path.write_bytes(b'fixture')
            with self.assertRaises(ValueError):
                stage('Linux', root / 'stage', [first, second])

    def test_unsupported_system(self):
        with tempfile.TemporaryDirectory() as tmp:
            desktop = Path(tmp) / 'dotway-desktop'
            desktop.write_bytes(b'fixture')
            with self.assertRaises(ValueError):
                stage('FreeBSD', Path(tmp) / 'stage', [desktop])

    def test_missing_binary_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                stage('Linux', Path(tmp) / 'stage', [Path(tmp) / 'dotway-desktop'])

    def test_destination_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desktop = root / 'dotway-desktop'
            collide = root / 'Dot Way'
            for path in (desktop, collide):
                path.write_bytes(b'fixture')
            with self.assertRaises(ValueError):
                stage('Linux', root / 'stage', [desktop, collide])

    def test_select_bins_and_stdio_required(self):
        records = [
            json.dumps({'reason': 'build-script-executed'}).encode(),
            json.dumps({
                'reason': 'compiler-artifact',
                'executable': '/tmp/out/libdotway.rlib',
                'target': {'kind': ['lib']},
            }).encode(),
            json.dumps({
                'reason': 'compiler-artifact',
                'executable': '/tmp/out/dotway-stdio',
                'target': {'kind': ['bin']},
            }).encode(),
            json.dumps({
                'reason': 'compiler-artifact',
                'executable': '/tmp/out/dotway-desktop',
                'target': {'kind': ['bin']},
            }).encode(),
            json.dumps({
                'reason': 'compiler-artifact',
                'executable': '/tmp/out/dotway-desktop',
                'target': {'kind': ['bin']},
            }).encode(),
        ]
        bins = select_bins(records)
        self.assertEqual(bins, [Path('/tmp/out/dotway-desktop'), Path('/tmp/out/dotway-stdio')])
        require_stdio(bins)
        with self.assertRaises(ValueError):
            require_stdio([Path('/tmp/out/dotway-desktop')])

    def test_smoke_env_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / 'smoke'
            profile.mkdir()
            env = smoke_env(profile, {'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/real', 'PATH': '/usr/bin'})
            for key in (
                'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
                'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME',
                'XDG_STATE_HOME', 'XDG_RUNTIME_DIR',
            ):
                self.assertTrue(Path(env[key]).is_relative_to(profile), key)
            self.assertNotIn('DBUS_SESSION_BUS_ADDRESS', env)
            self.assertEqual(env['PATH'], '/usr/bin')
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(Path(env['XDG_RUNTIME_DIR']).stat().st_mode), 0o700)

    def test_smoke_requires_debug(self):
        with self.assertRaises(SystemExit) as ctx:
            main(['--smoke'])
        self.assertEqual(ctx.exception.code, 2)
