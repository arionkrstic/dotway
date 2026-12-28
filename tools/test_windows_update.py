"""Exercise the real Inno handoff with only disposable files and processes."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == 'nt', 'Windows Inno Setup')
class SilentUpdate(unittest.TestCase):
    def test_restart(self):
        with tempfile.TemporaryDirectory(prefix='Dot Way test ') as scratch:
            root = Path(scratch)
            app = root / 'Dot Way'
            app.mkdir()
            payload = root / 'payload'
            payload.mkdir()
            # No uninstall registry, shortcuts, startup entries or production profile.
            script = (ROOT / 'tools/setup.iss').read_text(encoding='utf8')
            self.assertIn('[Code]', script)
            before, code = script.split('[Code]')
            before = before.split('[Icons]')[0].replace('Uninstallable=yes',
                'Uninstallable=no\nCreateUninstallRegKey=no\nUsePreviousAppDir=no')
            fixture = (before + '[Code]' + code).replace('app.dotbridge.desktop', 'dotway.test.fixture').replace(
                r'{localappdata}\Programs\Dot Way', str(app))
            (root / 'fixture.iss').write_text(fixture, encoding='utf-8-sig')
            shutil.copy(ROOT / 'tools/dotway.ico', root)
            src = root / 'fixture.rs'
            src.write_text('''#![windows_subsystem="windows"]
fn main() {
    if std::env::args().len() > 1 {
        std::thread::sleep(std::time::Duration::from_secs(90));
    } else {
        std::fs::OpenOptions::new().create(true).append(true).open("started")
            .map(|mut f| std::io::Write::write_all(&mut f,b"new").unwrap()).unwrap();
    }
}''')
            exe = app / 'Dot Way.exe'
            bridge = app / 'dotway-stdio.exe'
            subprocess.run(['rustc', src, '-o', exe], check=True)
            shutil.copy(exe, bridge)
            shutil.copy(exe, payload)
            with (payload / exe.name).open('ab') as out:
                out.write(b'new version')
            for name in ('dotway-stdio.exe', 'README.md', 'LICENSE'):
                (payload / name).write_bytes(b'updated')
            compiler = os.getenv('ISCC') or shutil.which('iscc') or r'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
            subprocess.run([compiler, '/Q', f'/DPayload={payload}', '/DAppVersion=9.9.9',
                            f'/O{root}', '/Fsetup', root / 'fixture.iss'], check=True)
            # A stale process id must never fall through to installation.
            flags = [root / 'setup.exe', '/VERYSILENT', '/SUPPRESSMSGBOXES',
                     '/NOCLOSEAPPLICATIONS', '/NORESTARTAPPLICATIONS', '/NORESTART', f'/DIR={app}']
            rejected = subprocess.run([*flags, '/DOTWAYPID=0'], timeout=30)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse((root / 'ready').exists())
            self.assertFalse((app / 'started').exists())
            self.assertEqual(exe.read_bytes(), bridge.read_bytes())
            parent = subprocess.Popen([exe, 'wait'], cwd=app)
            adapter = subprocess.Popen([bridge, 'wait'], cwd=app)
            try:
                setup = subprocess.Popen([*flags, f'/DOTWAYPID={parent.pid}',
                                          f'/LOG={root / "update.log"}'])
                ready = root / 'ready'
                for _ in range(300):
                    if ready.exists() or setup.poll() is not None:
                        break
                    time.sleep(.05)
                self.assertTrue(ready.exists(), (root / 'update.log').read_text(errors='replace')[-1200:])
                self.assertFalse((app / 'started').exists())
                (root / 'approved').touch()
                time.sleep(.3)
                self.assertIsNone(setup.poll())
                self.assertEqual(exe.read_bytes(), bridge.read_bytes())
                parent.terminate()
                parent.wait(5)
                self.assertEqual(setup.wait(45), 0, (root / 'update.log').read_text(errors='replace')[-1400:])
                for _ in range(100):
                    if (app / 'started').exists():
                        break
                    time.sleep(.05)
                self.assertEqual((app / 'started').read_bytes(), b'new')
                self.assertEqual(exe.read_bytes(), (payload / exe.name).read_bytes())
                self.assertEqual(bridge.read_bytes(), b'updated')
                self.assertIsNone(adapter.poll())
            finally:
                for p in [parent, adapter]:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(5)


if __name__ == '__main__':
    unittest.main()
