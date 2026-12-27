import contextlib
import hashlib
import io
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sign_update

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def _capture_main(argv, stdin_text=''):
    stdout = io.BytesIO()
    stderr = io.StringIO()
    stdout_wrapper = io.TextIOWrapper(stdout, encoding='utf-8', newline='\n')
    stdin_wrapper = io.StringIO(stdin_text)
    with (
        contextlib.redirect_stdout(stdout_wrapper),
        contextlib.redirect_stderr(stderr),
        mock.patch('sys.stdin', stdin_wrapper),
    ):
        code = sign_update.main(argv)
    stdout_wrapper.flush()
    out_bytes = stdout.getvalue()
    stdout_wrapper.detach()
    return code, out_bytes, stderr.getvalue()


def _try_symlink(link_path, target_path):
    try:
        os.symlink(target_path, link_path)
    except (NotImplementedError, OSError):
        return False
    return True


class ValidationAndPayloadTests(unittest.TestCase):
    def test_payload_exact_utf8_lf_bytes(self):
        digest = 'a' * 64
        payload = sign_update.signature_payload(
            'acme/dotway',
            '0.1.0',
            'DotWay-Windows-AMD64-Setup.exe',
            1234,
            digest,
        )
        expected = (
            b'dotway-native-v1\n'
            b'acme/dotway\n'
            b'0.1.0\n'
            b'DotWay-Windows-AMD64-Setup.exe\n'
            b'1234\n'
            + (b'a' * 64)
            + b'\n'
        )
        self.assertEqual(payload, expected)
        self.assertNotIn(b'\r', payload)
        self.assertTrue(payload.endswith(b'\n'))

    def test_validate_repo_accepts_and_rejects(self):
        for valid in ('acme/dotway', 'Acme-Org/Dot.Way_2', 'a/b'):
            with self.subTest(valid=valid):
                self.assertEqual(sign_update.validate_repo(valid), valid)
        for invalid in (
            '',
            'acme',
            'https://github.com/acme/dotway',
            'acme/dotway.git',
            'acme/dotway/',
            '/acme/dotway',
            'acme/dotway/extra',
            './dotway',
            'acme/..',
            'acme/dot way',
            'acme/dotway\n',
            'acme/dotway\r',
            'acme\\dotway',
            'acme/',
            '/dotway',
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    sign_update.validate_repo(invalid)

    def test_validate_version_accepts_and_rejects(self):
        for valid in (
            '0.1.0',
            '1.2.3',
            '1.2.3-alpha.1',
            '1.2.3-0.3.7',
            '1.2.3-rc.1+build.5',
            '1.0.0-0A',
        ):
            with self.subTest(valid=valid):
                self.assertEqual(sign_update.validate_version(valid), valid)
        for invalid in (
            '',
            'v0.1.0',
            'V1.0.0',
            '01.2.3',
            '1.02.3',
            '1.2.03',
            '1.2',
            '1.2.3-01',
            '1.2.3-',
            '1.2.3+',
            '1.2.3\n',
            ' 1.2.3',
            '1.2.3 ',
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    sign_update.validate_version(invalid)

    def test_validate_installer_names(self):
        for valid in (
            'DotWay-Windows-AMD64-Setup.exe',
            'DotWay-Windows-amd64-Setup.exe',
            'DotWay-Windows-x86_64-Setup.exe',
            'DotWay-Linux-x86_64.deb',
            'DotWay-Linux-aarch64.deb',
            'DotWay-Linux-amd64.deb',
            'DotWay-Linux-arm64.deb',
            'DotWay-Linux-x86_64.tar.gz',
            'DotWay-Linux-aarch64.tar.gz',
            'DotWay-Darwin-arm64.dmg',
            'DotWay-Darwin-x86_64.dmg',
        ):
            with self.subTest(valid=valid):
                self.assertEqual(sign_update.validate_installer_name(valid), valid)
        for invalid in (
            '',
            '.',
            '..',
            'DotWay-Windows-AMD64-debug-Setup.exe',
            'DotWay-Linux-x86_64-debug.deb',
            'DotWay-Darwin-arm64-debug.dmg',
            'DotWay-Windows-AMD64.zip',
            'DotWay-Linux-x86_64-debug.tar.gz',
            'DotWay-Darwin-arm64.tar.gz',
            'DotWay-0.1.0-full.nupkg',
            'DotWay-0.1.0-Setup.exe',
            'DotWay-Windows-AMD64-Setup.exe.sig',
            'DotWay-Windows-AMD64-Setup.EXE',
            'DotWay-Linux-x86_64.DEB',
            'DotWay-Darwin-arm64.DMG',
            'DotWay-Windows-ARM64-Setup.exe',
            'DotWay-Linux-i386.deb',
            'DotWay-Darwin-universal.dmg',
            '../DotWay-Linux-x86_64.deb',
            'dist/DotWay-Linux-x86_64.deb',
            'DotWay-Linux-x86_64.deb\n',
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    sign_update.validate_installer_name(invalid)

    def test_payload_rejects_bad_size_and_sha256(self):
        good_digest = '0123456789abcdef' * 4
        for bad_size in (0, -1, True, sign_update.MAX_INSTALLER_BYTES + 1):
            with self.subTest(bad_size=bad_size):
                with self.assertRaises(ValueError):
                    sign_update.signature_payload(
                        'acme/dotway',
                        '0.1.0',
                        'DotWay-Linux-x86_64.deb',
                        bad_size,
                        good_digest,
                    )
        for bad_digest in ('', 'A' * 64, 'a' * 63, 'a' * 65, 'g' * 64, 'a' * 64 + '\n'):
            with self.subTest(bad_digest=bad_digest):
                with self.assertRaises(ValueError):
                    sign_update.signature_payload(
                        'acme/dotway',
                        '0.1.0',
                        'DotWay-Linux-x86_64.deb',
                        10,
                        bad_digest,
                    )


class BoundaryAndFileProtectionTests(unittest.TestCase):
    def test_ensure_outside_repo_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_repo = base / 'repo'
            fake_repo.mkdir()
            sibling = base / 'repo-keys'
            sibling.mkdir()

            with self.assertRaises(ValueError):
                sign_update.ensure_outside_repo(fake_repo, repo_root=fake_repo)
            with self.assertRaises(ValueError):
                sign_update.ensure_outside_repo(fake_repo / 'key.pem', repo_root=fake_repo)
            with self.assertRaises(ValueError):
                sign_update.ensure_outside_repo(
                    fake_repo / 'sub' / 'key.pem', repo_root=fake_repo
                )
            with self.assertRaises(ValueError):
                sign_update.ensure_outside_repo(
                    sibling / '..' / 'repo' / 'key.pem', repo_root=fake_repo
                )
            with self.assertRaises(ValueError):
                sign_update.ensure_outside_repo(
                    sign_update.REPO_ROOT / 'forbidden-key.pem'
                )

            allowed = sign_update.ensure_outside_repo(
                sibling / 'key.pem', repo_root=fake_repo
            )
            self.assertEqual(allowed, (sibling / 'key.pem').resolve(strict=False))

            link_dir = base / 'link-to-repo'
            if _try_symlink(link_dir, fake_repo):
                with self.assertRaises(ValueError):
                    sign_update.ensure_outside_repo(
                        link_dir / 'key.pem', repo_root=fake_repo
                    )

    def test_write_exclusive_protected_no_overwrite_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'key.pem'
            sign_update.write_exclusive_protected(target, b'secret-1')
            self.assertEqual(target.read_bytes(), b'secret-1')

            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            elif os.name == 'nt':
                icacls = Path(os.environ.get('SYSTEMROOT', r'C:\Windows')) / 'System32' / 'icacls.exe'
                res = subprocess.run(
                    [str(icacls), str(target)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn('(F)', res.stdout)
                self.assertNotIn('(I)', res.stdout)
                self.assertNotIn('Everyone', res.stdout)
                self.assertNotIn('BUILTIN\\Users', res.stdout)
                self.assertNotIn('Authenticated Users', res.stdout)

            with self.assertRaises(FileExistsError):
                sign_update.write_exclusive_protected(target, b'secret-2')
            self.assertEqual(target.read_bytes(), b'secret-1')

            missing_parent = root / 'missing' / 'key.pem'
            with self.assertRaises(FileNotFoundError):
                sign_update.write_exclusive_protected(missing_parent, b'secret-3')
            self.assertFalse(missing_parent.exists())

    def test_cli_keygen_requires_explicit_out(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            sign_update.main(['keygen'])
        self.assertEqual(ctx.exception.code, 2)

    def test_cli_keygen_rejects_inside_repo(self):
        forbidden = sign_update.REPO_ROOT / 'forbidden-test-key.pem'
        code, stdout, stderr = _capture_main(['keygen', '--out', str(forbidden)])
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout, b'')
        self.assertTrue(stderr)
        self.assertFalse(forbidden.exists())

    def test_missing_cryptography_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / 'key.pem'
            installer_path = root / 'DotWay-Linux-x86_64.deb'
            installer_path.write_bytes(b'fixture')
            with mock.patch.object(
                sign_update,
                '_load_cryptography',
                side_effect=RuntimeError("Python 'cryptography' package is required"),
            ):
                code, stdout, stderr = _capture_main(['keygen', '--out', str(key_path)])
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, b'')
                self.assertIn('cryptography', stderr)
                self.assertFalse(key_path.exists())


@unittest.skipUnless(HAS_CRYPTOGRAPHY, 'cryptography package is required for Ed25519 tests')
class CryptoCliTests(unittest.TestCase):
    def test_keygen_prints_raw_public_hex_and_writes_protected_pem(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / 'release-key.pem'
            code, stdout, stderr = _capture_main(['keygen', '--out', str(key_path)])
            self.assertEqual(code, 0, stderr)
            self.assertTrue(stdout.endswith(b'\n'))
            self.assertNotIn(b'\r', stdout)
            pub_hex = stdout[:-1].decode('ascii')
            self.assertEqual(len(pub_hex), 64)
            self.assertTrue(all(ch in '0123456789abcdef' for ch in pub_hex))
            self.assertNotIn('PRIVATE KEY', stdout.decode('utf-8'))
            self.assertNotIn('PRIVATE KEY', stderr)

            pem = key_path.read_bytes()
            priv = serialization.load_pem_private_key(pem, password=None)
            self.assertIsInstance(priv, Ed25519PrivateKey)
            raw_pub = priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            self.assertEqual(raw_pub.hex(), pub_hex)

            code2, stdout2, _ = _capture_main(['keygen', '--out', str(key_path)])
            self.assertNotEqual(code2, 0)
            self.assertEqual(stdout2, b'')
            self.assertEqual(key_path.read_bytes(), pem)

    def test_keygen_and_sign_with_passphrase_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / 'encrypted.pem'
            installer = root / 'DotWay-Darwin-arm64.dmg'
            installer.write_bytes(b'fake dmg payload')
            passphrase = 'correct horse battery staple'
            env_name = 'DOTWAY_TEST_SIGN_PASSPHRASE'

            with mock.patch.dict(os.environ, {env_name: passphrase}, clear=False):
                code, stdout, stderr = _capture_main(
                    ['keygen', '--out', str(key_path), '--passphrase-env', env_name]
                )
            self.assertEqual(code, 0, stderr)
            self.assertNotIn(passphrase, stderr)
            pub_hex = stdout[:-1].decode('ascii')

            pem = key_path.read_bytes()
            with self.assertRaises(TypeError):
                serialization.load_pem_private_key(pem, password=None)

            code_no_pw, _, _ = _capture_main([
                'sign',
                '--key', str(key_path),
                '--repo', 'acme/dotway',
                '--version', '0.1.0',
                '--file', str(installer),
            ])
            self.assertNotEqual(code_no_pw, 0)

            with mock.patch.dict(os.environ, {env_name: 'wrong-passphrase'}, clear=False):
                code_bad_pw, _, _ = _capture_main([
                    'sign',
                    '--key', str(key_path),
                    '--repo', 'acme/dotway',
                    '--version', '0.1.0',
                    '--file', str(installer),
                    '--passphrase-env', env_name,
                ])
            self.assertNotEqual(code_bad_pw, 0)

            with mock.patch.dict(os.environ, {env_name: passphrase}, clear=False):
                code_ok, sig_out, stderr_ok = _capture_main([
                    'sign',
                    '--key', str(key_path),
                    '--repo', 'acme/dotway',
                    '--version', '0.1.0',
                    '--file', str(installer),
                    '--passphrase-env', env_name,
                ])
            self.assertEqual(code_ok, 0, stderr_ok)
            self.assertNotIn(passphrase, stderr_ok)
            sig_hex = sig_out[:-1].decode('ascii')
            digest = hashlib.sha256(installer.read_bytes()).hexdigest()
            payload = (
                f'dotway-native-v1\nacme/dotway\n0.1.0\n{installer.name}\n'
                f'{installer.stat().st_size}\n{digest}\n'
            ).encode('utf-8')
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(sig_hex), payload
            )

    def test_keygen_and_sign_with_passphrase_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / 'stdin-enc.pem'
            installer = root / 'DotWay-Linux-x86_64.deb'
            installer.write_bytes(b'fake deb payload')
            passphrase = ' leading and trailing space '

            code, stdout, stderr = _capture_main(
                ['keygen', '--out', str(key_path), '--passphrase-stdin'],
                stdin_text=passphrase + '\r\n',
            )
            self.assertEqual(code, 0, stderr)
            pub_hex = stdout[:-1].decode('ascii')

            code_s, sig_out, stderr_s = _capture_main(
                [
                    'sign',
                    '--key', str(key_path),
                    '--repo', 'acme/dotway',
                    '--version', '1.2.3-rc.1',
                    '--file', str(installer),
                    '--passphrase-stdin',
                ],
                stdin_text=passphrase + '\n',
            )
            self.assertEqual(code_s, 0, stderr_s)
            sig_hex = sig_out[:-1].decode('ascii')
            digest = hashlib.sha256(installer.read_bytes()).hexdigest()
            payload = (
                f'dotway-native-v1\nacme/dotway\n1.2.3-rc.1\n{installer.name}\n'
                f'{installer.stat().st_size}\n{digest}\n'
            ).encode('utf-8')
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(sig_hex), payload
            )

    def test_sign_stdout_and_out_file_verify_against_exact_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / 'key.pem'
            code, pub_out, stderr = _capture_main(['keygen', '--out', str(key_path)])
            self.assertEqual(code, 0, stderr)
            pub_hex = pub_out[:-1].decode('ascii')
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))

            for name in (
                'DotWay-Windows-AMD64-Setup.exe',
                'DotWay-Linux-x86_64.deb',
                'DotWay-Darwin-arm64.dmg',
            ):
                with self.subTest(name=name):
                    installer = root / name
                    data = f'payload for {name}'.encode('utf-8')
                    installer.write_bytes(data)
                    sig_path = root / f'{name}.sig'

                    code_s, sig_out, stderr_s = _capture_main([
                        'sign',
                        '--key', str(key_path),
                        '--repo', 'Acme/DotWay',
                        '--version', '0.1.0',
                        '--file', str(installer),
                    ])
                    self.assertEqual(code_s, 0, stderr_s)
                    self.assertTrue(sig_out.endswith(b'\n'))
                    self.assertNotIn(b'\r', sig_out)
                    sig_hex = sig_out[:-1].decode('ascii')
                    self.assertEqual(len(sig_hex), 128)
                    self.assertTrue(all(ch in '0123456789abcdef' for ch in sig_hex))

                    code_f, f_out, stderr_f = _capture_main([
                        'sign',
                        '--key', str(key_path),
                        '--repo', 'Acme/DotWay',
                        '--version', '0.1.0',
                        '--file', str(installer),
                        '--out', str(sig_path),
                    ])
                    self.assertEqual(code_f, 0, stderr_f)
                    self.assertEqual(f_out, b'')
                    self.assertEqual(sig_path.read_bytes(), sig_out)

                    code_dup, _, _ = _capture_main([
                        'sign',
                        '--key', str(key_path),
                        '--repo', 'Acme/DotWay',
                        '--version', '0.1.0',
                        '--file', str(installer),
                        '--out', str(sig_path),
                    ])
                    self.assertNotEqual(code_dup, 0)
                    self.assertEqual(sig_path.read_bytes(), sig_out)

                    digest = hashlib.sha256(data).hexdigest()
                    expected_payload = (
                        f'dotway-native-v1\nAcme/DotWay\n0.1.0\n{name}\n'
                        f'{len(data)}\n{digest}\n'
                    ).encode('utf-8')
                    sig_bytes = bytes.fromhex(sig_hex)
                    pub.verify(sig_bytes, expected_payload)

                    for tampered in (
                        expected_payload.replace(b'Acme/DotWay', b'Other/DotWay'),
                        expected_payload.replace(b'0.1.0', b'v0.1.0'),
                        expected_payload.replace(b'0.1.0', b'0.1.1'),
                        expected_payload.replace(name.encode('ascii'), b'other.exe'),
                        expected_payload.replace(str(len(data)).encode('ascii'), b'999'),
                        expected_payload.replace(digest.encode('ascii'), b'0' * 64),
                        expected_payload.replace(b'\n', b'\r\n'),
                        expected_payload[:-1],
                    ):
                        with self.assertRaises(InvalidSignature):
                            pub.verify(sig_bytes, tampered)

    def test_sign_rejects_wrong_key_type_inside_repo_key_and_bad_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_repo = root / 'repo'
            fake_repo.mkdir()
            ec_key = ec.generate_private_key(ec.SECP256R1())
            ec_path = root / 'ec.pem'
            ec_path.write_bytes(
                ec_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            installer = root / 'DotWay-Windows-AMD64-Setup.exe'
            installer.write_bytes(b'installer')
            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    ec_path, 'acme/dotway', '0.1.0', installer, repo_root=fake_repo
                )

            repo_key = fake_repo / 'key.pem'
            sign_update.generate_keypair(repo_key, repo_root=root / 'other-repo')
            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    repo_key, 'acme/dotway', '0.1.0', installer, repo_root=fake_repo
                )

            good_key = root / 'good.pem'
            sign_update.generate_keypair(good_key, repo_root=fake_repo)
            empty_installer = root / 'DotWay-Linux-x86_64.deb'
            empty_installer.write_bytes(b'')
            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    good_key,
                    'acme/dotway',
                    '0.1.0',
                    empty_installer,
                    repo_root=fake_repo,
                )

            bad_name = root / 'DotWay-Linux-x86_64-debug.deb'
            bad_name.write_bytes(b'data')
            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    good_key, 'acme/dotway', '0.1.0', bad_name, repo_root=fake_repo
                )

            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    good_key, 'acme/dotway', 'v0.1.0', installer, repo_root=fake_repo
                )
            with self.assertRaises(ValueError):
                sign_update.sign_file(
                    good_key,
                    'https://github.com/acme/dotway',
                    '0.1.0',
                    installer,
                    repo_root=fake_repo,
                )

    def test_sign_rejects_symlink_key_and_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / 'key.pem'
            installer = root / 'DotWay-Linux-x86_64.deb'
            installer.write_bytes(b'payload')
            sign_update.generate_keypair(key_path)

            key_link = root / 'key-link.pem'
            inst_link = root / 'DotWay-Darwin-arm64.dmg'
            out_link = root / 'out.sig'
            target_out = root / 'target.sig'
            target_out.write_bytes(b'keep')
            if not _try_symlink(key_link, key_path):
                self.skipTest('Symlinks are unavailable in this environment')
            self.assertTrue(_try_symlink(inst_link, installer))
            self.assertTrue(_try_symlink(out_link, target_out))

            code_k, _, _ = _capture_main([
                'sign',
                '--key', str(key_link),
                '--repo', 'acme/dotway',
                '--version', '0.1.0',
                '--file', str(installer),
            ])
            self.assertNotEqual(code_k, 0)

            code_i, _, _ = _capture_main([
                'sign',
                '--key', str(key_path),
                '--repo', 'acme/dotway',
                '--version', '0.1.0',
                '--file', str(inst_link),
            ])
            self.assertNotEqual(code_i, 0)

            code_o, _, _ = _capture_main([
                'sign',
                '--key', str(key_path),
                '--repo', 'acme/dotway',
                '--version', '0.1.0',
                '--file', str(installer),
                '--out', str(out_link),
            ])
            self.assertNotEqual(code_o, 0)
            self.assertEqual(target_out.read_bytes(), b'keep')

    def test_passphrase_env_missing_or_empty_fails_before_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / 'never.pem'
            env_name = 'DOTWAY_TEST_MISSING_PASS'
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(env_name, None)
                code, _, _ = _capture_main(
                    ['keygen', '--out', str(key_path), '--passphrase-env', env_name]
                )
            self.assertNotEqual(code, 0)
            self.assertFalse(key_path.exists())

            with mock.patch.dict(os.environ, {env_name: ''}, clear=False):
                code2, _, _ = _capture_main(
                    ['keygen', '--out', str(key_path), '--passphrase-env', env_name]
                )
            self.assertNotEqual(code2, 0)
            self.assertFalse(key_path.exists())


if __name__ == '__main__':
    unittest.main()