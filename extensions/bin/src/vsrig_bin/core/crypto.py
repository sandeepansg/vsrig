# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.5+20261211
"""VSE1 authenticated encryption (scrypt + AES-256-CTR via fd: + HMAC-SHA256) and VSK1 key files."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import shutil
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from vsrig_bin.core.models import BinError

_ENV_MAGIC = b"VSE1"
_KEY_SPEC = "VSK1"
_SALT_LEN = 16
_MAC_LEN = 32
_DK_LEN = 64
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_PBKDF2_ITER = "100000"
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


@dataclass(frozen=True)
class KeyMaterial:
    """Derived key material (never stores plaintext passphrase)."""

    salt: bytes
    derived_key: bytes
    fingerprint_sha256: str
    payload_sha256: str = ""


def generate_passphrase(groups: int = 5, group_len: int = 5) -> str:
    """Generate a high-entropy FOSS passphrase using OS CSPRNG (~124 bits)."""
    parts = ["".join(secrets.choice(_ALPHABET) for _ in range(group_len)) for _ in range(groups)]
    return "-".join(parts)


def _assert_private_file(path: Path, label: str) -> None:
    if not path.is_file():
        raise BinError(f"{label} not found: {path}", exit_code=1)
    st = path.stat()
    if (st.st_mode & (stat.S_IRWXG | stat.S_IRWXO)) != 0:
        raise BinError(f"{label} {path} has unsafe permissions (must be mode 0600).", exit_code=1)


def resolve_passphrase(
    *,
    passphrase_file: str = "",
    passphrase_env: str = "",
    explicit_passphrase: str | None = None,
) -> bytes | None:
    """Resolve passphrase bytes from explicit input, mode-0600 file, or env var."""
    if explicit_passphrase is not None:
        raw = explicit_passphrase.encode("utf-8")
        if not raw:
            raise BinError("Passphrase cannot be empty.", exit_code=2)
        return raw

    if passphrase_file:
        pf = Path(passphrase_file).expanduser()
        _assert_private_file(pf, "Passphrase file")
        txt = pf.read_text(encoding="utf-8").rstrip("\r\n")
        if not txt:
            raise BinError(f"Passphrase file is empty: {pf}", exit_code=1)
        return txt.encode("utf-8")

    if passphrase_env:
        val = os.environ.get(passphrase_env, "")
        if val:
            return val.encode("utf-8")

    return None


def _derive_dk(passphrase: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(
        passphrase,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_DK_LEN,
    )


def _split_dk(dk: bytes) -> tuple[bytes, bytes]:
    if len(dk) != _DK_LEN:
        raise BinError("Invalid derived key length.", exit_code=1)
    enc_token = (dk[:32].hex() + "\n").encode("ascii")
    mac_key = dk[32:]
    return (enc_token, mac_key)


def _run_openssl_ctr(data: bytes, enc_token: bytes, *, decrypt: bool) -> bytes:
    openssl = shutil.which("openssl")
    if not openssl:
        raise BinError("openssl binary is required for encrypted payloads.", exit_code=1)

    rfd, wfd = os.pipe()
    try:
        os.write(wfd, enc_token)
        os.close(wfd)
        wfd = -1
        argv = [
            openssl,
            "enc",
            "-aes-256-ctr",
            "-pbkdf2",
            "-iter",
            _PBKDF2_ITER,
            "-salt",
            "-pass",
            f"fd:{rfd}",
        ]
        if decrypt:
            argv.insert(2, "-d")
        proc = subprocess.run(
            argv,
            input=data,
            capture_output=True,
            pass_fds=(rfd,),
            timeout=60,
            check=False,
        )
    finally:
        if wfd >= 0:
            os.close(wfd)
        os.close(rfd)

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="ignore").strip()
        raise BinError(f"OpenSSL AES-256-CTR failed: {err}", exit_code=1)
    return proc.stdout


def encrypt_bytes(plaintext: bytes, passphrase: bytes) -> tuple[bytes, KeyMaterial]:
    """Encrypt with passphrase via scrypt + AES-256-CTR + HMAC-SHA256; return (envelope, KeyMaterial)."""
    if not passphrase:
        raise BinError("Encryption requires a non-empty passphrase.", exit_code=2)
    salt = os.urandom(_SALT_LEN)
    dk = _derive_dk(passphrase, salt)
    enc_token, mac_key = _split_dk(dk)
    ciphertext = _run_openssl_ctr(plaintext, enc_token, decrypt=False)
    tag = hmac.new(mac_key, _ENV_MAGIC + salt + ciphertext, hashlib.sha256).digest()
    fp = hashlib.sha256(dk).hexdigest().lower()
    return (_ENV_MAGIC + salt + tag + ciphertext, KeyMaterial(salt=salt, derived_key=dk, fingerprint_sha256=fp))


def write_key_file(
    dest: Path,
    km: KeyMaterial,
    *,
    payload_sha256: str = "",
    copyright_notice: str = "",
) -> Path:
    """Write VSK1 derived key file atomically with strict mode 0600 (never stores passphrase)."""
    target = dest.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    lines = [
        "# SPDX-License-Identifier: MIT",
        f"# {copyright_notice}" if copyright_notice else "# Derived decryption key (mode 0600)",
        f'spec = "{_KEY_SPEC}"',
        'kdf = "scrypt"',
        'cipher = "aes-256-ctr"',
        'mac = "hmac-sha256"',
        f'salt_hex = "{km.salt.hex()}"',
        f'derived_key_hex = "{km.derived_key.hex()}"',
        f'fingerprint_sha256 = "{km.fingerprint_sha256}"',
        f'payload_sha256 = "{payload_sha256}"',
        "",
    ]
    raw = ("\n".join(lines)).encode("ascii")
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    return target


def load_key_file(path: Path) -> KeyMaterial:
    """Load and validate a mode-0600 VSK1 key file."""
    target = path.expanduser()
    _assert_private_file(target, "Key file")
    try:
        doc = tomllib.loads(target.read_text(encoding="ascii"))
    except Exception as exc:
        raise BinError(f"Invalid VSK1 key file {target}: {exc}", exit_code=1) from exc
    if str(doc.get("spec") or "") != _KEY_SPEC:
        raise BinError(f"Unsupported key file spec in {target} (expected {_KEY_SPEC}).", exit_code=1)
    try:
        salt = bytes.fromhex(str(doc.get("salt_hex") or ""))
        dk = bytes.fromhex(str(doc.get("derived_key_hex") or ""))
    except ValueError as exc:
        raise BinError(f"Corrupt hex key material in {target}.", exit_code=1) from exc
    if len(salt) != _SALT_LEN or len(dk) != _DK_LEN:
        raise BinError(f"Invalid key or salt length in {target}.", exit_code=1)
    fp = hashlib.sha256(dk).hexdigest().lower()
    psha = str(doc.get("payload_sha256") or "").strip().lower()
    return KeyMaterial(salt=salt, derived_key=dk, fingerprint_sha256=fp, payload_sha256=psha)


def decrypt_bytes(
    envelope: bytes,
    *,
    passphrase: bytes | None = None,
    key_material: KeyMaterial | None = None,
) -> tuple[bytes, str]:
    """Verify HMAC-SHA256 then decrypt AES-256-CTR via key_material OR passphrase."""
    min_len = len(_ENV_MAGIC) + _SALT_LEN + _MAC_LEN + 1
    if len(envelope) < min_len or envelope[:4] != _ENV_MAGIC:
        raise BinError("Invalid encrypted payload envelope.", exit_code=1)
    salt = envelope[4 : 4 + _SALT_LEN]
    expected_tag = envelope[4 + _SALT_LEN : 4 + _SALT_LEN + _MAC_LEN]
    ciphertext = envelope[4 + _SALT_LEN + _MAC_LEN :]

    if key_material is not None:
        if not hmac.compare_digest(key_material.salt, salt):
            raise BinError("Decryption failed: key file does not match this encrypted payload.", exit_code=1)
        dk = key_material.derived_key
        auth_method = "key-file"
    elif passphrase is not None:
        dk = _derive_dk(passphrase, salt)
        auth_method = "passphrase"
    else:
        raise BinError(
            "Encrypted payload requires --key-file or passphrase (--prompt-passphrase / --passphrase-env / --passphrase-file).",
            exit_code=2,
        )

    enc_token, mac_key = _split_dk(dk)
    actual_tag = hmac.new(mac_key, _ENV_MAGIC + salt + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise BinError(f"Decryption failed ({auth_method}): invalid credential or tampered payload.", exit_code=1)
    return (_run_openssl_ctr(ciphertext, enc_token, decrypt=True), auth_method)
