"""Build on the target OS. Never ship local settings, logs or Cargo artifacts."""
import argparse
import json
import os
import platform
import plistlib
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / 'crates/desktop/Cargo.toml').read_text(encoding='utf8'))['package']['version']
SUPPORTED_SYSTEMS = ('Windows', 'Linux', 'Darwin')
BUNDLE_ID = 'app.dotbridge.desktop'


def select_bins(records):
    bins = set()
    for line in records:
        record = json.loads(line)
        if (
            record.get('reason') == 'compiler-artifact'
            and record.get('executable')
            and 'bin' in record.get('target', {}).get('kind', ())
        ):
            bins.add(Path(record['executable']))
    return sorted(bins)


def require_stdio(binaries):
    helpers = [p for p in binaries if p.stem == 'dotway-stdio']
    if len(helpers) != 1:
        raise ValueError('Expected one dotway-stdio executable')


def smoke_env(profile, base_env=None):
    env = dict(os.environ if base_env is None else base_env)
    cache = profile / 'cache'
    state = profile / 'state'
    runtime = profile / 'run'
    for path, mode in ((cache, 0o700), (state, 0o700), (runtime, 0o700)):
        path.mkdir(exist_ok=True)
        if os.name == 'posix':
            path.chmod(mode)
    for key in ('HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME'):
        env[key] = str(profile)
    env['XDG_CACHE_HOME'] = str(cache)
    env['XDG_STATE_HOME'] = str(state)
    env['XDG_RUNTIME_DIR'] = str(runtime)
    env.pop('DBUS_SESSION_BUS_ADDRESS', None)
    return env


def stage(system, folder, binaries):
    if system not in SUPPORTED_SYSTEMS:
        raise ValueError(f'Unsupported system: {system}')
    binaries = list(binaries)
    for binary in binaries:
        if not binary.is_file():
            raise ValueError(f'Missing binary: {binary}')
    hosts = [p for p in binaries if p.stem == 'dotway-desktop']
    if len(hosts) != 1:
        raise ValueError('Expected one desktop executable')
    location = folder
    if system == 'Darwin':
        location /= 'Dot Way.app/Contents/MacOS'
    app = location / ('Dot Way.exe' if system == 'Windows' else 'Dot Way')
    plan = []
    seen = set()
    for binary in binaries:
        dest = app if binary == hosts[0] else location / binary.name
        key = dest.name.lower() if system in ('Windows', 'Darwin') else dest.name
        if key in seen:
            raise ValueError(f'Duplicate staged binary: {dest.name}')
        seen.add(key)
        plan.append((binary, dest))
    location.mkdir(parents=True, exist_ok=True)
    for binary, dest in plan:
        shutil.copy2(binary, dest)
        if system != 'Windows' and os.name == 'posix':
            dest.chmod(0o755)
    if system == 'Darwin':
        (location.parent / 'Info.plist').write_bytes(plistlib.dumps({
            'CFBundleExecutable': app.name, 'CFBundleName': 'Dot Way',
            'CFBundleDisplayName': 'Dot Way',
            'CFBundleInfoDictionaryVersion': '6.0',
            'CFBundlePackageType': 'APPL', 'CFBundleIdentifier': BUNDLE_ID,
            'CFBundleShortVersionString': VERSION, 'CFBundleVersion': '1',
            'NSHighResolutionCapable': True,
        }))
    return app


def installer(system, folder, dist, name):
    location = folder / 'Dot Way.app/Contents/MacOS' if system == 'Darwin' else folder
    suffix = '.exe' if system == 'Windows' else ''
    for binary in ('dotway-stdio', 'Dot Way'):
        if not (location / (binary + suffix)).is_file():
            raise ValueError(f'Missing staged {binary} executable')
    if system == 'Linux':
        from deb import build
        return build(folder, dist / f'{name}.deb', VERSION)
    if system == 'Darwin':
        from dmg import build
        return build(folder, dist / f'{name}.dmg', VERSION)
    if system != 'Windows' or platform.machine().lower() not in ('amd64', 'x86_64'):
        raise ValueError('Expected a Windows x64 build')
    default = Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / 'Inno Setup 6/ISCC.exe'
    compiler = os.environ.get('ISCC') or shutil.which('ISCC.exe') or default
    windows_version = '0.2.2b' if VERSION == '0.2.2+b' else VERSION
    subprocess.run([compiler, '/Q', f'/DPayload={folder}', f'/DAppVersion={windows_version}',
                    f'/O{dist}', f'/F{name}-Setup', ROOT / 'tools/setup.iss'], check=True)
    return dist / f'{name}-Setup.exe'


def main(argv=None):
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('--debug', action='store_true')
    args.add_argument('--smoke', action='store_true', help='Render a setup frame in isolated storage (requires --debug)')
    args.add_argument('--installer', action='store_true', help='Also build the native installer')
    opt = args.parse_args(argv)
    if opt.smoke and not opt.debug:
        args.error('--smoke requires --debug because release builds disable Rune headless tooling')
    cmd = ['cargo', 'build', '--workspace', '--locked', '--bins', '--message-format=json-render-diagnostics']
    if not opt.debug:
        cmd.append('--release')
    records = subprocess.check_output(cmd, cwd=ROOT).splitlines()
    bins = select_bins(records)
    require_stdio(bins)
    system = platform.system()
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    name = f'DotWay-{system}-{platform.machine()}' + ('-debug' if opt.debug else '')
    with tempfile.TemporaryDirectory(dir=dist) as temp:
        base = Path(temp)
        app = stage(system, base / 'Dot Way', bins)
        for doc in ('README.md', 'LICENSE'):
            shutil.copy2(ROOT / doc, base / 'Dot Way' / doc)
        if opt.smoke:
            profile = base / 'smoke'
            profile.mkdir()
            env = smoke_env(profile)
            subprocess.run([str(app), '--snap', 'setup.png', '--tree', 'setup.json', '--at', '1', '--settle'],
                           check=True, cwd=profile, env=env, timeout=90)
            if (profile / 'setup.png').stat().st_size < 1000 or 'Pair Dot Way' not in (profile / 'setup.json').read_text(encoding='utf8'):
                raise RuntimeError('Packaged onboarding did not render')
        if opt.installer:
            print(installer(system, base / 'Dot Way', dist, name))
        print(shutil.make_archive(str(dist / name), 'zip' if system == 'Windows' else 'gztar', base, 'Dot Way'))


if __name__ == '__main__':
    main()