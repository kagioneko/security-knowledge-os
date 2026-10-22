"""Publisher-side tooling (Update Pack spec sections 19-20): build a pack ZIP
from a source directory, sign it, and issue license files.

The ZIP is reproducible: entries are sorted, timestamps and permissions are
fixed, and the manifest is written canonically - the same source and key
always give the same bytes. Private keys are passed in by the caller (read
from Vault via stdin); nothing here stores one.

Source directory layout (everything else is refused):

    manifest.json        without `files` (it is generated)
    rules/*.yaml
    changelog.md, LICENSE.txt, README.md   (optional)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import re
import tempfile
import zipfile
from datetime import date
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.packs.manifest import (
    CHECKSUMS_FILE,
    MANIFEST_FILE,
    PACK_ID_PATTERN,
    SIGNATURE_FILE,
    UNHASHED_FILES,
    allowed_pack_path,
    checksums_text,
)
from app.packs.signing import LICENSE_DOMAIN, MANIFEST_DOMAIN, signature_file_bytes
from app.packs.verify import PackVerifyError, parse_manifest

_FIXED_TIME = (1980, 1, 1, 0, 0, 0)


class BuildError(ValueError):
    pass


def _check_pack_id(pack: str) -> str:
    """Reject a pack id that is not a bare slug before it is ever placed in a
    path. `build_pack()` gets its id from an already-validated manifest, but
    `issue_license()` takes a raw CLI `--pack`; without this, `--pack ../x`
    escaped the output directory (Codex 2026-10-22, finding 1)."""
    if not re.fullmatch(PACK_ID_PATTERN, pack):
        raise BuildError(f"invalid pack id {pack!r}: must match {PACK_ID_PATTERN}")
    return pack


def _atomic_write_new(path: Path, data: bytes) -> None:
    """Write `data` to `path` by creating a fresh temp file in the same
    directory and `os.replace`-ing it into place. `Path.write_bytes()` opens
    and truncates through a pre-existing symlink, so another account that owns
    a shared, non-sticky output directory could preplant the target name as a
    symlink to a service-owned file and have the build clobber it. `os.replace`
    swaps the directory entry itself and never follows a symlink sitting at
    `path` (Codex 2026-10-22, finding 1; same idiom as cli._write_private)."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def private_key_from_b64(text: str) -> Ed25519PrivateKey:
    try:
        seed = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise BuildError("private key is not valid base64") from None
    if len(seed) != 32:
        raise BuildError("an Ed25519 private key seed is 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def _source_files(src: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in sorted(filenames):
            if name.startswith("."):
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(src).as_posix()
            if full.is_symlink():
                raise BuildError(f"symlink in pack source: {rel}")
            if rel in UNHASHED_FILES - {MANIFEST_FILE}:
                continue  # generated
            if not allowed_pack_path(rel):
                raise BuildError(f"{rel}: not allowed in a pack (data files only)")
            files[rel] = full.read_bytes()
    if MANIFEST_FILE not in files:
        raise BuildError("manifest.json is missing from the pack source")
    return files


def build_pack(
    src: Path,
    out_dir: Path,
    *,
    version: str | None = None,
    key: Ed25519PrivateKey | None = None,
    key_id: str | None = None,
) -> Path:
    """Write ``<out_dir>/<pack_id>-<version>.zip`` and return its path."""
    files = _source_files(src)
    try:
        manifest = json.loads(files.pop(MANIFEST_FILE).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BuildError("manifest.json is not valid UTF-8 JSON") from None
    if not isinstance(manifest, dict):
        raise BuildError("manifest.json must be an object")
    if version is not None:
        manifest["version"] = version
    manifest["files"] = {
        rel: hashlib.sha256(data).hexdigest() for rel, data in sorted(files.items())
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    entries = dict(files)
    entries[MANIFEST_FILE] = manifest_bytes
    entries[CHECKSUMS_FILE] = checksums_text(manifest["files"]).encode("utf-8")
    if key is not None:
        if not key_id:
            raise BuildError("a key id is required to sign")
        signature = key.sign(MANIFEST_DOMAIN + manifest_bytes)
        entries[SIGNATURE_FILE] = signature_file_bytes(key_id, signature)
    try:
        parsed, _ = parse_manifest(entries)
    except PackVerifyError as exc:
        raise BuildError(str(exc)) from None

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in sorted(entries):
            info = zipfile.ZipInfo(rel, date_time=_FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, entries[rel])
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{_check_pack_id(parsed.pack_id)}-{parsed.version}.zip"
    _atomic_write_new(out, buf.getvalue())
    return out


def issue_license(
    out_dir: Path,
    *,
    pack: str,
    license_id: str,
    licensee: str,
    issued: date,
    expires: date,
    key: Ed25519PrivateKey,
    key_id: str,
) -> Path:
    _check_pack_id(pack)
    body = (
        json.dumps(
            {
                "license_id": license_id,
                "licensee": licensee,
                "packs": [pack],
                "issued": issued.isoformat(),
                "expires": expires.isoformat(),
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    out_dir.mkdir(parents=True, exist_ok=True)
    lic = out_dir / f"{pack}.lic"
    _atomic_write_new(lic, body)
    _atomic_write_new(
        out_dir / f"{pack}.lic.sig",
        signature_file_bytes(key_id, key.sign(LICENSE_DOMAIN + body)),
    )
    return lic
