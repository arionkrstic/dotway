"""Create a locally ad hoc signed macOS drag-install disk image."""
import shutil
import subprocess
import tempfile
from pathlib import Path


def build(folder, output, version):
    folder = Path(folder)
    output = Path(output).resolve()
    if output.suffix.lower() != '.dmg':
        raise ValueError('Expected a .dmg output path')
    source = folder / 'Dot Way.app'
    if not (source / 'Contents/MacOS/dotway-stdio').is_file():
        raise ValueError('Missing staged dotway-stdio executable')

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        root = Path(temp)
        payload = root / 'payload'
        payload.mkdir()
        app = payload / source.name
        shutil.copytree(source, app, symlinks=True)
        (payload / 'Applications').symlink_to('/Applications', target_is_directory=True)

        resources = app / 'Contents/Resources'
        resources.mkdir(exist_ok=True)
        shutil.copy2(folder / 'LICENSE', resources / 'LICENSE')
        helper = app / 'Contents/MacOS/dotway-stdio'
        for target in (helper, app):
            subprocess.run(['codesign', '--force', '--sign', '-', target], check=True)
        subprocess.run(['codesign', '--verify', '--deep', '--strict', app], check=True)

        image = root / 'Dot Way.dmg'
        subprocess.run([
            'hdiutil', 'create', '-volname', f'Dot Way {version}',
            '-srcfolder', payload, '-format', 'UDZO', image,
        ], check=True)
        subprocess.run(['hdiutil', 'verify', image], check=True)
        image.replace(output)
    return output
