import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

import package


class Installers(unittest.TestCase):
    def test_missing_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for system in package.SUPPORTED_SYSTEMS:
                with self.assertRaisesRegex(ValueError, 'dotway-stdio'):
                    package.installer(system, root, root, 'fixture')

    def test_native_package(self):
        system = platform.system()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'Dot Way'
            suffix = '.exe' if system == 'Windows' else ''
            binaries = [root / (name + suffix) for name in ('dotway-desktop', 'dotway-stdio')]
            for binary in binaries:
                binary.write_bytes(b'fixture' if suffix else Path('/bin/echo').read_bytes())
            package.stage(system, folder, binaries)
            (folder / 'README.md').write_text('fixture')
            (folder / 'LICENSE').write_text('fixture')
            output = package.installer(system, folder, root, 'fixture')
            self.assertGreater(output.stat().st_size, 1000)
            if system == 'Windows':
                self.assertEqual(output.read_bytes()[:2], b'MZ')
                script = (package.ROOT / 'tools/setup.iss').read_text()
                for place in ('userprograms', 'userdesktop'):
                    link = next(line for line in script.splitlines() if '{' + place + '}' in line)
                    self.assertIn(r'Filename: "{app}\Dot Way.exe"', link)
                    self.assertIn('WorkingDir: "{app}"', link)
            elif system == 'Linux':
                listing = subprocess.check_output(['dpkg-deb', '-c', output], text=True)
                for path in ('opt/dotway/LICENSE', 'opt/dotway/Dot Way', 'opt/dotway/dotway-stdio', 'applications/dotway.desktop'):
                    self.assertIn(path, listing)
            else:
                self.assertEqual(output.suffix, '.dmg')
