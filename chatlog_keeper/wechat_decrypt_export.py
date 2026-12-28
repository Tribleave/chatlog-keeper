"""Export Linux WeChat page keys in ``wechat-decrypt``'s all_keys format.

The normal chatlog-keeper workflow stores one verified 32-byte master key. The
older ``wechat-decrypt`` tools instead expect one derived SQLCipher page key per
database. This small compatibility layer bridges those formats without adding a
second memory scanner: it reuses the Linux active KDF capture, derives each
page key with that database's salt, and verifies every result with page-1 HMAC.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Optional

from chatlog_keeper.linux_key import extract_wechat_key_active, last_error
from chatlog_keeper.wechat_db import (
    _effective_page_key,
    _read_stable_page1,
    load_cached_wechat_key,
    load_cached_wechat_key_for_account,
    save_cached_wechat_key,
    save_cached_wechat_key_for_account,
    wechat_account_id_for_database,
)


PAGE_SIZE = 4096
SALT_SIZE = 16


def _collect_databases(db_dir: Path) -> list[tuple[str, Path, int, bytes]]:
    """Return ``(relative path, path, size, page1)`` for usable DB files."""
    result: list[tuple[str, Path, int, bytes]] = []
    for path in sorted(db_dir.rglob("*.db")):
        if path.name.endswith(("-wal", "-shm")):
            continue
        try:
            page1 = _read_stable_page1(path)
            size = path.stat().st_size
        except OSError:
            continue
        if not page1 or len(page1) < PAGE_SIZE or size < PAGE_SIZE:
            continue
        try:
            rel = path.relative_to(db_dir).as_posix()
        except ValueError:
            continue
        result.append((rel, path, size, page1))
    return result


def _verified_page_key(master_key: bytes, page1: bytes) -> Optional[bytes]:
    """Return the raw/derived page key only when page-1 HMAC verifies."""
    if len(master_key) != 32 or len(page1) < PAGE_SIZE:
        return None
    return _effective_page_key(master_key, page1)


def _load_verified_cached_key(
    verify_path: Path,
    page1: bytes,
) -> Optional[bytes]:
    account_id = wechat_account_id_for_database(verify_path)
    candidates = []
    if account_id:
        candidates.append(load_cached_wechat_key_for_account(account_id))
    candidates.append(load_cached_wechat_key())
    seen: set[bytes] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        if _verified_page_key(candidate, page1) is not None:
            return candidate
    return None


def _cache_verified_key(master_key: bytes, verify_path: Path) -> None:
    account_id = wechat_account_id_for_database(verify_path)
    if account_id:
        save_cached_wechat_key_for_account(master_key, account_id, verify_path)
    else:
        save_cached_wechat_key(master_key)


def _write_json(path: Path, payload: dict) -> None:
    """Write key material atomically with owner-only permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with tmp.open("w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def export_keys(
    db_dir: str | os.PathLike[str],
    output: str | os.PathLike[str],
    *,
    timeout: int = 300,
    master_key: Optional[bytes] = None,
) -> dict:
    """Capture/verify a master key and export per-DB page keys.

    ``master_key`` is intended for tests or callers that already obtained a
    DB-HMAC-verified key. Normal callers should omit it; a valid local cache is
    used first and Linux active KDF capture is used when no cache matches.
    """
    if not sys.platform.startswith("linux"):
        raise RuntimeError("wechat-decrypt compatibility export currently supports Linux only")

    root = Path(db_dir).expanduser().resolve()
    if not root.is_dir():
        raise RuntimeError(f"database directory does not exist: {root}")
    databases = _collect_databases(root)
    if not databases:
        raise RuntimeError(f"no usable .db files found under {root}")

    # A real page-1 HMAC oracle is required before a key can be persisted or
    # exported. The largest DB is usually the best live verification target.
    _verify_rel, verify_path, _verify_size, verify_page1 = max(
        databases, key=lambda item: item[2]
    )
    if master_key is None:
        master_key = _load_verified_cached_key(verify_path, verify_page1)
    if master_key is None:
        master_key = extract_wechat_key_active(
            db_path=str(verify_path), timeout=max(1, int(timeout))
        )
        if not master_key:
            reason = last_error() or "capture_timeout_or_no_verified_candidate"
            raise RuntimeError(f"active WeChat key capture failed: {reason}")
        if _verified_page_key(master_key, verify_page1) is None:
            raise RuntimeError("captured key failed page-1 HMAC verification")
        _cache_verified_key(master_key, verify_path)

    result: dict[str, dict | str] = {}
    missing: list[str] = []
    for rel, _path, size, page1 in databases:
        page_key = _verified_page_key(master_key, page1)
        if page_key is None:
            missing.append(rel)
            continue
        # The original decrypt_db.py looks up Windows-style relative keys even
        # on Linux; keep that format for drop-in compatibility.
        result[rel.replace("/", "\\")] = {
            "enc_key": page_key.hex(),
            "salt": page1[:SALT_SIZE].hex(),
            "size_mb": round(size / 1024 / 1024, 1),
        }

    if not result:
        raise RuntimeError("master key did not verify any database page")
    result["_db_dir"] = str(root)
    if missing:
        result["_missing"] = missing
    _write_json(Path(output).expanduser().resolve(), result)
    return result


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export Linux WeChat page keys as wechat-decrypt all_keys.json"
    )
    parser.add_argument("--db-dir", required=True, help="微信 db_storage 目录")
    parser.add_argument("--output", default="all_keys.json", help="输出 JSON（默认 all_keys.json）")
    parser.add_argument("--timeout", type=int, default=300, help="主动捕获等待秒数（默认 300）")
    args = parser.parse_args(argv)
    try:
        payload = export_keys(args.db_dir, args.output, timeout=args.timeout)
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return 1
    exported = sum(not name.startswith("_") for name in payload)
    missing = len(payload.get("_missing", [])) if isinstance(payload.get("_missing"), list) else 0
    print(f"[+] exported {exported} database page keys; missing={missing}", flush=True)
    print(f"[+] keys saved to {Path(args.output).expanduser().resolve()}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
