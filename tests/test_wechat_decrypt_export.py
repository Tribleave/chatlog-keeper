from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
import struct
import sys

import pytest

from chatlog_keeper.wechat_decrypt_export import export_keys


pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="wechat-decrypt compatibility export is Linux-only",
)


def _encrypted_page1(master: bytes, salt: bytes) -> tuple[bytes, bytes]:
    page_key = hashlib.pbkdf2_hmac("sha512", master, salt, 256000, dklen=32)
    mac_salt = bytes(value ^ 0x3A for value in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", page_key, mac_salt, 2, dklen=32)
    page = bytearray(4096)
    page[:16] = salt
    page[16:4032] = bytes(range(256)) * 16
    digest = hmac.new(mac_key, page[16:4032], hashlib.sha512)
    digest.update(struct.pack("<I", 1))
    page[4032:] = digest.digest()
    return bytes(page), page_key


def test_exports_derived_page_key_in_wechat_decrypt_format(tmp_path: Path) -> None:
    db_dir = tmp_path / "db_storage"
    db_path = db_dir / "message" / "message_0.db"
    db_path.parent.mkdir(parents=True)
    master = bytes(range(32))
    salt = bytes(range(16, 32))
    page1, page_key = _encrypted_page1(master, salt)
    db_path.write_bytes(page1)

    output = tmp_path / "all_keys.json"
    payload = export_keys(db_dir, output, master_key=master)

    assert payload["message\\message_0.db"]["enc_key"] == page_key.hex()
    assert payload["message\\message_0.db"]["salt"] == salt.hex()
    assert payload["_db_dir"] == str(db_dir.resolve())
    assert output.stat().st_mode & 0o777 == 0o600


def test_export_rejects_unverified_master_key(tmp_path: Path) -> None:
    db_dir = tmp_path / "db_storage"
    db_path = db_dir / "session" / "session.db"
    db_path.parent.mkdir(parents=True)
    page1, _ = _encrypted_page1(bytes(range(32)), bytes(range(16, 32)))
    db_path.write_bytes(page1)

    try:
        export_keys(db_dir, tmp_path / "all_keys.json", master_key=b"x" * 32)
    except RuntimeError as exc:
        assert "did not verify" in str(exc)
    else:
        raise AssertionError("unverified master key was accepted")
