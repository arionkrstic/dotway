"""Build a native Debian package from the staged Linux directory."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def build(folder, output, version):
    folder = Path(folder).resolve()
    output = Path(output).resolve()
    if not (folder / 'Dot Way').is_file():
        raise ValueError('Missing staged Dot Way executable')
    if output.suffix != '.deb':
        raise ValueError('Expected a .deb output path')
    arch = subprocess.check_output(
        ['dpkg', '--print-architecture'], text=True
    ).strip()
    if arch not in ('amd64', 'arm64'):
        raise ValueError(f'Unsupported Debian architecture: {arch}')
    subprocess.run(['dpkg', '--validate-version', version], check=True)

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        debian = work / 'debian'
        root = debian / 'dotway'
        app = root / 'opt' / 'dotway'
        app.mkdir(parents=True)
        for item in ('Dot Way', 'dotway-stdio', 'README.md', 'LICENSE'):
            shutil.copy2(folder / item, app / item)
        desktop = root / 'usr' / 'share' / 'applications' / 'dotway.desktop'
        desktop.parent.mkdir(parents=True)
        desktop.write_text(
            '[Desktop Entry]\n'
            'Type=Application\n'
            'Name=Dot Way\n'
            'Exec="/opt/dotway/Dot Way"\n'
            'Terminal=false\n'
            'Categories=Utility;\n', encoding='utf-8'
        )

        binaries = []
        for path in sorted(app.iterdir()):
            if path.is_file() and os.access(path, os.X_OK):
                with path.open('rb') as stream:
                    header = stream.read(20)
                if header[:4] == b'\x7fELF':
                    machine = int.from_bytes(header[18:20], 'little')
                    if header[4:6] != b'\x02\x01' or machine != {'amd64': 62, 'arm64': 183}[arch]:
                        raise ValueError(f'Wrong ELF architecture: {path.name}')
                    binaries.append(str(path.relative_to(work)))
        if len(binaries) != 2:
            raise ValueError('Expected two native ELF executables')

        maintainer = 'Dot Way Maintainers'
        (debian / 'control').write_text(
            'Source: dotway\n'
            'Section: utils\n'
            'Priority: optional\n'
            f'Maintainer: {maintainer}\n\n'
            'Package: dotway\n'
            'Architecture: amd64 arm64\n'
            'Depends: ${shlibs:Depends}\n'
            'Description: Dot Way desktop application\n', encoding='utf-8'
        )
        result = subprocess.check_output(
            ['dpkg-shlibdeps', '-O', *binaries], cwd=work, text=True
        )
        depends = next((line.partition('=')[2] for line in result.splitlines()
                        if line.startswith('shlibs:Depends=')), '')
        control = root / 'DEBIAN' / 'control'
        control.parent.mkdir(mode=0o755)
        control.write_text(
            'Package: dotway\n'
            f'Version: {version}\n'
            f'Architecture: {arch}\n'
            'Section: utils\n'
            'Priority: optional\n'
            f'Maintainer: {maintainer}\n'
            + (f'Depends: {depends}\n' if depends else '')
            + 'Description: Dot Way desktop application\n', encoding='utf-8'
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ['dpkg-deb', '--root-owner-group', '--build', str(root), str(output)],
            check=True,
        )
    return output
