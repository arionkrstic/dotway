"""Offline Ed25519 signing CLI for tools/package.py native release installers.

No production keys, defaults, network access, or user config files are used.
Signed bytes are exact UTF-8 with LF line endings:
    dotway-native-v1\n{repo}\n{version}\n{name}\n{size}\n{sha256}\n
"""
import argparse
import csv
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SIGNATURE_DOMAIN = 'dotway-native-v1'
MAX_INSTALLER_BYTES = 256 * 1024 * 1024
MAX_KEY_FILE_BYTES = 16 * 1024
MAX_PASSPHRASE_BYTES = 4096
HASH_CHUNK_BYTES = 64 * 1024

REPO_SEGMENT_RE = re.compile(r'\A[A-Za-z0-9._-]+\Z', re.ASCII)
SEMVER_RE = re.compile(
    r'\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
    r'(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
    r'(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?'
    r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z',
    re.ASCII,
)
NATIVE_INSTALLER_RE = re.compile(
    r'\A(?:'
    r'DotWay-Windows-(?:AMD64|amd64|x86_64)-Setup\.exe'
    r'|DotWay-Linux-(?:x86_64|aarch64|amd64|arm64)\.(?:deb|tar\.gz)'
    r'|DotWay-Darwin-(?:arm64|x86_64)\.dmg'
    r')\Z',
    re.ASCII,
)
SID_RE = re.compile(r'\AS-1-[0-9]+(?:-[0-9]+)+\Z', re.ASCII)
LOWER_HEX_CHARS = frozenset('0123456789abcdef')
REPARSE_POINT_ATTR = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)


def validate_repo(repo: str) -> str:
    if not isinstance(repo, str) or not repo:
        raise ValueError('Repository must be owner/name')
    parts = repo.split('/')
    if len(parts) != 2:
        raise ValueError('Repository must be owner/name')
    owner, name = parts
    for segment in (owner, name):
        if segment in ('.', '..') or not REPO_SEGMENT_RE.fullmatch(segment):
            raise ValueError('Repository must be owner/name with safe ASCII segments')
    if name.endswith('.git'):
        raise ValueError('Repository name must not end with .git')
    return repo


def validate_version(version: str) -> str:
    if not isinstance(version, str) or not version:
        raise ValueError('Version must be a semver string without leading v')
    if version[0] in ('v', 'V'):
        raise ValueError('Version must not start with v')
    if not SEMVER_RE.fullmatch(version):
        raise ValueError('Version must be valid semver without leading v')
    return version


def validate_installer_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in ('.', '..')
        or any(ch in name for ch in ('/', '\\', ':', '\0'))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
    ):
        raise ValueError('Unsafe installer filename')
    if not NATIVE_INSTALLER_RE.fullmatch(name):
        raise ValueError(
            'Filename does not match a release native installer from tools/package.py'
        )
    return name


def validate_lower_hex(value: str, byte_len: int, label: str) -> str:
    expected = byte_len * 2
    if (
        not isinstance(value, str)
        or len(value) != expected
        or not all(ch in LOWER_HEX_CHARS for ch in value)
    ):
        raise ValueError(f'{label} must be {expected} lowercase hexadecimal characters')
    return value


def signature_payload(
    repo: str,
    version: str,
    name: str,
    size: int,
    sha256: str,
) -> bytes:
    validate_repo(repo)
    validate_version(version)
    validate_installer_name(name)
    if type(size) is not int or size <= 0 or size > MAX_INSTALLER_BYTES:
        raise ValueError(f'Installer size must be between 1 and {MAX_INSTALLER_BYTES} bytes')
    validate_lower_hex(sha256, 32, 'SHA-256 digest')
    text = f'{SIGNATURE_DOMAIN}\n{repo}\n{version}\n{name}\n{size}\n{sha256}\n'
    return text.encode('utf-8')


def _strip_win_extended_prefix(path_str: str) -> str:
    if os.name != 'nt':
        return path_str
    if path_str.startswith('\\\\?\\UNC\\'):
        return '\\\\' + path_str[8:]
    if path_str.startswith('\\\\?\\'):
        return path_str[4:]
    return path_str


def _normalize_for_compare(path_str: str) -> str:
    stripped = _strip_win_extended_prefix(path_str)
    return os.path.normcase(os.path.normpath(stripped))


def _is_within(candidate: str, root: str) -> bool:
    norm_candidate = _normalize_for_compare(candidate)
    norm_root = _normalize_for_compare(root)
    try:
        return os.path.commonpath([norm_candidate, norm_root]) == norm_root
    except ValueError:
        return False


def _stat_is_link_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == 'nt':
        attrs = getattr(st, 'st_file_attributes', 0)
        if attrs & REPARSE_POINT_ATTR:
            return True
    return False


def _validate_raw_path(path: Path | str, label: str) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or '\0' in raw:
        raise ValueError(f'{label} must be a non-empty valid path')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(f'{label} must not contain control characters')
    if raw.endswith(('/', '\\')):
        raise ValueError(f'{label} must refer to a file, not a directory')
    return Path(raw)


def ensure_outside_repo(
    path: Path | str,
    repo_root: Path = REPO_ROOT,
    label: str = 'Private key path',
) -> Path:
    raw_path = _validate_raw_path(path, label)
    raw_str = os.fspath(raw_path)
    if os.path.lexists(raw_str):
        lst = os.lstat(raw_str)
        if _stat_is_link_or_reparse(lst):
            raise ValueError(f'{label} must not be a symlink or reparse point')
    root_str = os.fspath(repo_root)
    abs_candidate = os.path.abspath(raw_str)
    real_candidate = os.path.realpath(raw_str)
    abs_root = os.path.abspath(root_str)
    real_root = os.path.realpath(root_str)
    if (
        _is_within(abs_candidate, abs_root)
        or _is_within(abs_candidate, real_root)
        or _is_within(real_candidate, abs_root)
        or _is_within(real_candidate, real_root)
    ):
        raise ValueError(f'{label} must be outside the repository')
    return Path(real_candidate)


def _open_regular_readonly(path: Path) -> tuple[int, os.stat_result]:
    raw_path = _validate_raw_path(path, 'File path')
    raw_str = os.fspath(raw_path)
    lst = os.lstat(raw_str)
    if _stat_is_link_or_reparse(lst):
        raise ValueError(f'Refusing symlink or reparse point: {raw_path}')
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f'Expected regular file: {raw_path}')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    fd = os.open(raw_str, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f'Expected regular file: {raw_path}')
        if not os.path.samestat(lst, fst):
            raise ValueError(f'File changed while opening: {raw_path}')
        return fd, fst
    except BaseException:
        os.close(fd)
        raise


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError('Short write while saving file')
        written += count


def _system32_exe(name: str) -> str:
    sys_root = os.environ.get('SYSTEMROOT') or r'C:\Windows'
    candidate = Path(sys_root) / 'System32' / name
    if candidate.is_file():
        return os.fspath(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise OSError(f'Required Windows utility not found: {name}')


def _windows_current_user_sid() -> str:
    whoami = _system32_exe('whoami.exe')
    result = subprocess.run(
        [whoami, '/user', '/fo', 'csv', '/nh'],
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        shell=False,
        check=False,
    )
    if result.returncode != 0:
        raise OSError(f'whoami /user failed with exit code {result.returncode}')
    rows = [row for row in csv.reader(io.StringIO(result.stdout)) if row]
    if len(rows) != 1 or len(rows[0]) < 2:
        raise OSError('Unexpected output from whoami /user')
    sid = rows[0][1].strip()
    if not SID_RE.fullmatch(sid):
        raise OSError(f'Invalid Windows SID returned by whoami: {sid!r}')
    return sid


def _restrict_windows_acl(path: Path) -> None:
    sid = _windows_current_user_sid()
    icacls = _system32_exe('icacls.exe')
    target = _strip_win_extended_prefix(os.path.abspath(os.fspath(path)))
    result = subprocess.run(
        [icacls, target, '/inheritance:r', '/grant:r', f'*{sid}:(F)'],
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        shell=False,
        check=False,
    )
    if result.returncode != 0:
        raise OSError(f'icacls failed with exit code {result.returncode}')


def _validate_exclusive_output(path: Path | str) -> Path:
    raw = _validate_raw_path(path, 'Output path')
    parent = raw.parent
    if not parent.exists():
        raise FileNotFoundError(f'Parent directory does not exist: {parent}')
    if not parent.is_dir():
        raise NotADirectoryError(f'Parent path is not a directory: {parent}')
    raw_str = os.fspath(raw)
    if os.path.lexists(raw_str):
        lst = os.lstat(raw_str)
        if _stat_is_link_or_reparse(lst):
            raise ValueError(f'Output path must not be a symlink or reparse point: {raw}')
        raise FileExistsError(f'Refusing to overwrite existing output: {raw}')
    return raw


def _write_exclusive_file(
    path: Path | str,
    data: bytes,
    *,
    mode: int,
    protect: bool,
) -> Path:
    raw = _validate_exclusive_output(path)
    raw_str = os.fspath(raw)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, 'O_NOFOLLOW', 0)
        | getattr(os, 'O_BINARY', 0)
    )
    fd = os.open(raw_str, flags, mode)
    try:
        if protect:
            if os.name == 'posix':
                if hasattr(os, 'fchmod'):
                    os.fchmod(fd, 0o600)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or (stat.S_IMODE(fst.st_mode) & 0o077) != 0:
                    raise OSError('Failed to enforce 0600 permissions on private key file')
            elif os.name == 'nt':
                _restrict_windows_acl(raw)
                lst = os.lstat(raw_str)
                if _stat_is_link_or_reparse(lst) or not stat.S_ISREG(lst.st_mode):
                    raise OSError('Output path is not a regular file')
                if not os.path.samestat(os.fstat(fd), lst):
                    raise OSError('Output file changed while applying permissions')
            else:
                raise OSError(f'Unsupported OS for protected key output: {os.name}')
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(raw_str)
        except OSError:
            pass
        raise
    return raw


def write_exclusive_protected(path: Path | str, data: bytes) -> Path:
    return _write_exclusive_file(path, data, mode=0o600, protect=True)


def hash_installer_file(path: Path | str) -> tuple[int, str]:
    raw_path = _validate_raw_path(path, 'Installer path')
    fd, initial_stat = _open_regular_readonly(raw_path)
    try:
        if initial_stat.st_size <= 0 or initial_stat.st_size > MAX_INSTALLER_BYTES:
            raise ValueError(
                f'Installer size must be between 1 and {MAX_INSTALLER_BYTES} bytes'
            )
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_INSTALLER_BYTES:
                raise ValueError(f'Installer exceeds maximum size of {MAX_INSTALLER_BYTES} bytes')
            hasher.update(chunk)
        final_stat = os.fstat(fd)
        if total <= 0 or total != initial_stat.st_size or total != final_stat.st_size:
            raise ValueError('Installer size changed while hashing')
        return total, hasher.hexdigest()
    finally:
        os.close(fd)


def _load_cryptography():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise RuntimeError(
            "Python 'cryptography' package is required for Ed25519 operations"
        ) from exc
    return serialization, Ed25519PrivateKey


def _validate_passphrase_bytes(passphrase: bytes | None) -> bytes | None:
    if passphrase is None:
        return None
    if not isinstance(passphrase, bytes) or not passphrase:
        raise ValueError('Passphrase must not be empty')
    if len(passphrase) > MAX_PASSPHRASE_BYTES:
        raise ValueError(f'Passphrase exceeds maximum length of {MAX_PASSPHRASE_BYTES} bytes')
    return passphrase


def _read_passphrase(
    passphrase_env: str | None = None,
    passphrase_stdin: bool = False,
) -> bytes | None:
    if passphrase_env is not None and passphrase_stdin:
        raise ValueError('Pass only one of --passphrase-env or --passphrase-stdin')
    if passphrase_env is not None:
        if not passphrase_env:
            raise ValueError('Passphrase environment variable name must not be empty')
        if passphrase_env not in os.environ:
            raise ValueError(f'Passphrase environment variable is not set: {passphrase_env}')
        raw = os.environ[passphrase_env]
        if not raw:
            raise ValueError('Passphrase must not be empty')
        return _validate_passphrase_bytes(raw.encode('utf-8'))
    if passphrase_stdin:
        line = sys.stdin.readline(MAX_PASSPHRASE_BYTES + 3)
        if line.endswith('\r\n'):
            line = line[:-2]
        elif line.endswith('\n'):
            line = line[:-1]
        if not line:
            raise ValueError('Passphrase must not be empty')
        return _validate_passphrase_bytes(line.encode('utf-8'))
    return None


def generate_keypair(
    out_path: Path | str,
    *,
    passphrase: bytes | None = None,
    repo_root: Path = REPO_ROOT,
) -> str:
    raw_out = _validate_raw_path(out_path, 'Private key path')
    ensure_outside_repo(raw_out, repo_root=repo_root, label='Private key path')
    _validate_exclusive_output(raw_out)
    secret = _validate_passphrase_bytes(passphrase)
    serialization, Ed25519PrivateKey = _load_cryptography()

    private_key = Ed25519PrivateKey.generate()
    encryption = (
        serialization.BestAvailableEncryption(secret)
        if secret is not None
        else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_hex = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    validate_lower_hex(public_hex, 32, 'Ed25519 public key')
    write_exclusive_protected(raw_out, pem)
    return public_hex


def load_private_key(
    key_path: Path | str,
    *,
    passphrase: bytes | None = None,
    repo_root: Path = REPO_ROOT,
):
    raw_key = _validate_raw_path(key_path, 'Private key path')
    ensure_outside_repo(raw_key, repo_root=repo_root, label='Private key path')
    secret = _validate_passphrase_bytes(passphrase)
    serialization, Ed25519PrivateKey = _load_cryptography()

    fd, fst = _open_regular_readonly(raw_key)
    try:
        if os.name == 'posix' and (stat.S_IMODE(fst.st_mode) & 0o077) != 0:
            sys.stderr.write(
                'warning: private key file is accessible to group or others; '
                'restrict permissions to 0600\n'
            )
        if fst.st_size <= 0 or fst.st_size > MAX_KEY_FILE_BYTES:
            raise ValueError('Private key file size is invalid')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_KEY_FILE_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_KEY_FILE_BYTES:
                raise ValueError('Private key file exceeds maximum size')
        pem = b''.join(chunks)
    finally:
        os.close(fd)

    if not pem:
        raise ValueError('Private key file is empty')
    try:
        key = serialization.load_pem_private_key(pem, password=secret)
    except TypeError as exc:
        if secret is None:
            raise ValueError(
                'Private key PEM is encrypted; supply --passphrase-env or --passphrase-stdin'
            ) from exc
        raise ValueError(
            'Private key PEM is not encrypted; omit passphrase options'
        ) from exc
    except ValueError as exc:
        raise ValueError('Failed to decrypt or parse Ed25519 private key PEM') from exc

    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Private key must be an Ed25519 key')
    return key


def sign_file(
    key_path: Path | str,
    repo: str,
    version: str,
    installer_path: Path | str,
    *,
    passphrase: bytes | None = None,
    repo_root: Path = REPO_ROOT,
) -> str:
    validate_repo(repo)
    validate_version(version)
    raw_installer = _validate_raw_path(installer_path, 'Installer path')
    validate_installer_name(raw_installer.name)
    raw_key = _validate_raw_path(key_path, 'Private key path')
    ensure_outside_repo(raw_key, repo_root=repo_root, label='Private key path')
    secret = _validate_passphrase_bytes(passphrase)

    key = load_private_key(raw_key, passphrase=secret, repo_root=repo_root)
    size, sha256_hex = hash_installer_file(raw_installer)
    payload = signature_payload(repo, version, raw_installer.name, size, sha256_hex)
    sig_bytes = key.sign(payload)
    if len(sig_bytes) != 64:
        raise ValueError('Unexpected Ed25519 signature length')
    key.public_key().verify(sig_bytes, payload)
    sig_hex = sig_bytes.hex()
    return validate_lower_hex(sig_hex, 64, 'Ed25519 signature')


def _write_stdout_line(text: str) -> None:
    line = text + '\n'
    buf = getattr(sys.stdout, 'buffer', None)
    if buf is not None:
        buf.write(line.encode('ascii'))
        buf.flush()
    else:
        sys.stdout.write(line)
        sys.stdout.flush()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)

    keygen_cmd = sub.add_parser(
        'keygen',
        help='Generate an Ed25519 key pair (PEM outside repo; prints raw public key hex)',
    )
    keygen_cmd.add_argument('--out', required=True, type=Path, help='New PEM path outside repo')
    keygen_pw = keygen_cmd.add_mutually_exclusive_group()
    keygen_pw.add_argument('--passphrase-env', help='Env var containing PEM encryption passphrase')
    keygen_pw.add_argument(
        '--passphrase-stdin',
        action='store_true',
        help='Read PEM encryption passphrase from one stdin line',
    )

    sign_cmd = sub.add_parser(
        'sign',
        help='Sign a tools/package.py native installer with detached lowercase hex Ed25519 signature',
    )
    sign_cmd.add_argument('--key', required=True, type=Path, help='Private key PEM path outside repo')
    sign_cmd.add_argument('--repo', required=True, help='Repository slug (owner/name)')
    sign_cmd.add_argument('--version', required=True, help='Release version without leading v')
    sign_cmd.add_argument('--file', required=True, type=Path, help='Native installer file path')
    sign_cmd.add_argument('--out', type=Path, help='Optional new output path for detached signature')
    sign_pw = sign_cmd.add_mutually_exclusive_group()
    sign_pw.add_argument('--passphrase-env', help='Env var containing PEM decryption passphrase')
    sign_pw.add_argument(
        '--passphrase-stdin',
        action='store_true',
        help='Read PEM decryption passphrase from one stdin line',
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == 'keygen':
            raw_out = _validate_raw_path(args.out, 'Private key path')
            ensure_outside_repo(raw_out, label='Private key path')
            _validate_exclusive_output(raw_out)
            passphrase = _read_passphrase(args.passphrase_env, args.passphrase_stdin)
            public_hex = generate_keypair(raw_out, passphrase=passphrase)
            if passphrase is None:
                sys.stderr.write(
                    'warning: private key PEM is unencrypted; '
                    'pass --passphrase-env or --passphrase-stdin to encrypt\n'
                )
            _write_stdout_line(public_hex)
            return 0

        if args.command == 'sign':
            validate_repo(args.repo)
            validate_version(args.version)
            raw_installer = _validate_raw_path(args.file, 'Installer path')
            validate_installer_name(raw_installer.name)
            raw_key = _validate_raw_path(args.key, 'Private key path')
            ensure_outside_repo(raw_key, label='Private key path')
            raw_out = None
            if args.out is not None:
                raw_out = _validate_exclusive_output(args.out)
            passphrase = _read_passphrase(args.passphrase_env, args.passphrase_stdin)
            sig_hex = sign_file(
                raw_key,
                args.repo,
                args.version,
                raw_installer,
                passphrase=passphrase,
            )
            if raw_out is not None:
                _write_exclusive_file(
                    raw_out,
                    (sig_hex + '\n').encode('ascii'),
                    mode=0o644,
                    protect=False,
                )
            else:
                _write_stdout_line(sig_hex)
            return 0

        raise ValueError(f'Unknown command: {args.command}')
    except (ValueError, OSError, RuntimeError) as exc:
        sys.stderr.write(f'error: {exc}\n')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())