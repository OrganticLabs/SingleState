"""SingleState operator CLI: atomic backup / verify / restore, restore tests, spool, startup packet.

Every backup is taken with SQLite's online backup API (the same mechanism as
``sqlite3 .backup``) into a hidden partial file, converted to a self-contained rollback-journal database,
checked with ``PRAGMA integrity_check`` and the FTS5 ``integrity-check``, SHA-256 hashed, then atomically
renamed into place with a ``sha256sum``-compatible sidecar. The receipt it writes is the one ``/v1/health``
reads (``backup_receipt_path``). Restores verify the backup first, refuse to touch a database the hub still
has open, preserve the current database as ``<db>.pre-restore-<ts>.db``, and remove stale ``-wal``/``-shm``
files so they can never be replayed onto the restored file.

Usage::

    python3 memory_cli.py backup --db DATA/singlestate.db --dest DATA/backups --receipt DATA/backup_receipt.json
    python3 memory_cli.py verify DATA/backups/singlestate-20261029T120000000000Z.db
    python3 memory_cli.py restore-test DATA/backups/singlestate-....db [--scratch /tmp/restore_verify.db]
    python3 memory_cli.py restore DATA/backups/singlestate-....db --db DATA/singlestate.db   # server stopped
    python3 memory_cli.py spool status|drain [--spool PATH] [--limit N]
    python3 memory_cli.py startup-packet [--project-scope SCOPE]

Every command prints one JSON receipt on stdout. Exit codes: 0 ok, 1 verification failure, 2 usage/input
error, 3 target database in use, 4 hub unavailable. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import resource
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from memory_interceptor import (HubClient, ReceiptSpool, fetch_startup_context,  # noqa: E402
                                utc_now)

EXIT_OK, EXIT_VERIFY, EXIT_USAGE, EXIT_IN_USE, EXIT_UNAVAILABLE = 0, 1, 2, 3, 4
DEFAULT_KEEP = 14
DEFAULT_SCRATCH = "/tmp/restore_verify.db"
REQUIRED_OBJECTS = {
    "table": {"events", "event_supersessions", "events_fts"},
    "view": {"un_superseded_leaves", "active_events"},
    "trigger": {"enforce_events_append_only_update", "enforce_events_append_only_delete",
                "enforce_supersessions_append_only_update", "enforce_supersessions_append_only_delete",
                "events_fts_insert"},
    "index": {"idx_events_org_correlation", "idx_events_org_scope", "idx_supersessions_parent"},
}


class CliError(Exception):
    def __init__(self, code: int, error: str, message: str, **extra: Any):
        super().__init__(message)
        self.code, self.error, self.message, self.extra = code, error, message, extra


# --------------------------------------------------------------------------- helpers


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _fsync_file(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create_private(path: Path) -> None:
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
    os.chmod(path, 0o600)


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _peak_rss_kib() -> int:
    raw = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return raw // 1024 if sys.platform == "darwin" else raw  # bytes on macOS, KiB on Linux


def _require_db_file(path: Path, what: str) -> None:
    # sqlite3.connect() silently creates a missing file; never let a typo produce an empty "backup".
    if not path.is_file():
        raise CliError(EXIT_USAGE, "NOT_FOUND", f"{what} {path} does not exist")


def _check_database(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
    integrity = "ok" if rows == ["ok"] else "; ".join(rows[:20])
    objects = {(t, n) for t, n in conn.execute("SELECT type, name FROM sqlite_master")}
    missing = sorted(f"{t}:{n}" for t, names in REQUIRED_OBJECTS.items() for n in names if (t, n) not in objects)
    fts = "skipped"
    if ("table", "events_fts") in objects:
        try:
            conn.execute("INSERT INTO events_fts(events_fts) VALUES('integrity-check')")
            fts = "ok"
        except sqlite3.DatabaseError as exc:
            fts = f"failed: {exc}"
    count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] if ("table", "events") in objects else None
    edges = (conn.execute("SELECT COUNT(*) FROM event_supersessions").fetchone()[0]
             if ("table", "event_supersessions") in objects else None)
    return {"integrity_check": integrity, "fts_integrity": fts, "missing_schema_objects": missing,
            "event_count": count, "supersession_count": edges,
            "ok": integrity == "ok" and fts == "ok" and not missing}


def _sidecar(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def _read_sidecar(path: Path) -> str | None:
    side = _sidecar(path)
    if not side.is_file():
        return None
    text = side.read_text(encoding="utf-8").split()
    return text[0].lower() if text and re.fullmatch(r"[0-9a-fA-F]{64}", text[0]) else None


def db_in_use(path: Path) -> bool:
    """True if another connection (e.g. the running hub) has the database open.

    In WAL mode every open connection holds a shared lock on the database, so an exclusive-locking-mode
    ``BEGIN EXCLUSIVE`` with a zero busy timeout fails whenever the hub has it open, even while idle.
    """
    if not path.exists():
        return False
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=0)
    try:
        conn.execute("PRAGMA locking_mode = EXCLUSIVE")
        conn.execute("BEGIN EXCLUSIVE")
        conn.execute("ROLLBACK")
        return False
    except sqlite3.OperationalError:
        return True
    finally:
        conn.close()


# --------------------------------------------------------------------------- backup / verify


def backup(db: Path, dest: Path, receipt: Path | None = None, keep: int = DEFAULT_KEEP) -> dict[str, Any]:
    _require_db_file(db, "database")
    if keep < 1:
        raise CliError(EXIT_USAGE, "INVALID_KEEP", "--keep must be >= 1")
    started, rss_before = time.monotonic(), _peak_rss_kib()
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    final = dest / f"{db.stem}-{_stamp()}.db"
    partial = dest / f".{final.name}.partial"
    result: dict[str, Any] = {"operation": "backup", "source_db": str(db), "created_at": utc_now()}
    try:
        _create_private(partial)
        src = sqlite3.connect(str(db), timeout=5)
        dst = sqlite3.connect(str(partial), isolation_level=None)
        try:
            src.backup(dst)  # single step: one consistent read snapshot, writers keep going under WAL
        finally:
            src.close()
        try:
            dst.execute("PRAGMA journal_mode = DELETE")  # self-contained single-file backup
            checks = _check_database(dst)
        finally:
            dst.close()
        result.update(checks)
        if not checks["ok"]:
            raise CliError(EXIT_VERIFY, "BACKUP_VERIFICATION_FAILED", "backup failed integrity verification",
                           **checks)
        _fsync_file(partial)
        digest = _sha256(partial)
        os.replace(partial, final)
        _write_atomic(_sidecar(final), f"{digest}  {final.name}\n")
        _fsync_dir(dest)
    except BaseException as exc:
        partial.unlink(missing_ok=True)
        if receipt is not None:
            failure = {**result, "verified": False, "error": getattr(exc, "error", type(exc).__name__),
                       "message": str(exc)}
            failure.setdefault("integrity_check", "not_run")
            _write_atomic(receipt, json.dumps(failure, indent=2, sort_keys=True) + "\n")
        raise
    rotated = _rotate(dest, db.stem, keep)
    result.update({
        "verified": True, "backup_path": str(final), "sha256": digest, "bytes": final.stat().st_size,
        "mode": oct(final.stat().st_mode & 0o777), "duration_seconds": round(time.monotonic() - started, 4),
        "peak_rss_kib": _peak_rss_kib(), "peak_rss_growth_kib": _peak_rss_kib() - rss_before,
        "rotated_out": rotated, "keep": keep,
    })
    if receipt is not None:
        _write_atomic(receipt, json.dumps(result, indent=2, sort_keys=True) + "\n")
        result["receipt_path"] = str(receipt)
    return result


def _rotate(dest: Path, stem: str, keep: int) -> list[str]:
    pattern = re.compile(rf"^{re.escape(stem)}-\d{{8}}T\d{{12}}Z\.db$")
    backups = sorted(p for p in dest.iterdir() if pattern.match(p.name))
    removed = []
    for old in backups[:-keep]:
        old.unlink(missing_ok=True)
        _sidecar(old).unlink(missing_ok=True)
        removed.append(old.name)
    return removed


def verify(backup_path: Path) -> dict[str, Any]:
    _require_db_file(backup_path, "backup")
    expected = _read_sidecar(backup_path)
    actual = _sha256(backup_path)
    # The FTS5 integrity-check needs a writable connection, so check a private copy and never the backup itself.
    with tempfile.TemporaryDirectory(prefix="memory_cli_verify_") as scratch:
        copy = Path(scratch) / "verify.db"
        shutil.copyfile(backup_path, copy)
        conn = sqlite3.connect(str(copy), isolation_level=None)
        try:
            try:
                checks = _check_database(conn)
            except sqlite3.DatabaseError as exc:
                checks = {"integrity_check": f"unreadable: {exc}", "ok": False}
        finally:
            conn.close()
    sha_ok = expected is not None and expected == actual
    result = {"operation": "verify", "backup_path": str(backup_path), "sha256": actual,
              "sidecar_sha256": expected, "sha256_match": sha_ok, **checks, "verified": sha_ok and checks["ok"]}
    if not result["verified"]:
        reason = "SHA256_SIDECAR_MISSING" if expected is None else (
            "SHA256_MISMATCH" if not sha_ok else "INTEGRITY_CHECK_FAILED")
        raise CliError(EXIT_VERIFY, reason, f"backup {backup_path} failed verification", **result)
    return result


# --------------------------------------------------------------------------- restore


def _materialize(backup_path: Path, target: Path, expected_sha: str) -> Path:
    """Copy a verified backup next to ``target`` (same filesystem, so the final rename is atomic)."""
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_name(f".{target.name}.restore-{_stamp()}.tmp")
    _create_private(tmp)
    with backup_path.open("rb") as src, tmp.open("wb") as dst:
        for chunk in iter(lambda: src.read(1 << 16), b""):
            dst.write(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    if _sha256(tmp) != expected_sha:
        tmp.unlink(missing_ok=True)
        raise CliError(EXIT_VERIFY, "COPY_SHA256_MISMATCH", "restored copy does not match the verified backup")
    return tmp


def _remove_sidecars(db: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        Path(str(db) + suffix).unlink(missing_ok=True)


def _append_only_enforced(conn: sqlite3.Connection) -> bool | None:
    if conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
        return None
    try:
        conn.execute("BEGIN")
        conn.execute("UPDATE events SET summary = summary WHERE rowid = (SELECT MIN(rowid) FROM events)")
    except sqlite3.DatabaseError as exc:
        return "APPEND_ONLY_VIOLATION" in str(exc)
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
    return False


def restore(backup_path: Path, db: Path, receipt: Path | None = None, scratch: bool = False) -> dict[str, Any]:
    started = time.monotonic()
    verified = verify(backup_path)
    if db_in_use(db):
        raise CliError(EXIT_IN_USE, "TARGET_IN_USE",
                       f"{db} is open by another process; stop the SingleState server before restoring")
    preserved = None
    if db.exists() and not scratch:
        # Fold any WAL content in, then keep a consistent copy of the database being replaced.
        conn = sqlite3.connect(str(db), isolation_level=None, timeout=0)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            preserved = db.with_name(f"{db.stem}.pre-restore-{_stamp()}.db")
            _create_private(preserved)
            out = sqlite3.connect(str(preserved))
            try:
                conn.backup(out)
            finally:
                out.close()
        finally:
            conn.close()
        _fsync_file(preserved)
    tmp = _materialize(backup_path, db, verified["sha256"])
    try:
        if db_in_use(db):  # re-check right before the swap
            raise CliError(EXIT_IN_USE, "TARGET_IN_USE", f"{db} was opened during restore; aborted, target untouched")
        _remove_sidecars(db)  # a stale WAL must never be replayed onto the restored file
        os.replace(tmp, db)
        _fsync_dir(db.parent)
    finally:
        tmp.unlink(missing_ok=True)
    conn = sqlite3.connect(str(db), isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        checks = _check_database(conn)
        append_only = _append_only_enforced(conn)
    finally:
        conn.close()
    result = {"operation": "restore-test" if scratch else "restore", "backup_path": str(backup_path),
              "backup_sha256": verified["sha256"], "target_db": str(db), "preserved_previous_db":
              str(preserved) if preserved else None, **checks, "append_only_enforced": append_only,
              "event_count_matches_backup": checks.get("event_count") == verified.get("event_count"),
              "restored_at": utc_now(), "duration_seconds": round(time.monotonic() - started, 4)}
    result["verified"] = bool(checks["ok"] and result["event_count_matches_backup"] and append_only is not False)
    if receipt is not None:
        _write_atomic(receipt, json.dumps(result, indent=2, sort_keys=True) + "\n")
    if not result["verified"]:
        raise CliError(EXIT_VERIFY, "RESTORE_VERIFICATION_FAILED", "restored database failed verification", **result)
    return result


def restore_test(backup_path: Path, scratch: Path = Path(DEFAULT_SCRATCH),
                 receipt: Path | None = None) -> dict[str, Any]:
    """Weekly restore drill : restore into a scratch path and verify, never touching the hub."""
    if scratch.exists() and db_in_use(scratch):
        raise CliError(EXIT_IN_USE, "TARGET_IN_USE", f"scratch database {scratch} is in use")
    return restore(backup_path, scratch, receipt, scratch=True)


# --------------------------------------------------------------------------- spool / packet


def spool_command(action: str, spool_path: str | None, limit: int | None) -> tuple[int, dict[str, Any]]:
    spool = ReceiptSpool(spool_path) if spool_path else ReceiptSpool.from_env()
    if action == "status":
        return EXIT_OK, {"operation": "spool-status", **spool.stats()}
    report = spool.drain(HubClient.from_env(), limit=limit)
    code = EXIT_UNAVAILABLE if report.stopped_reason and report.remaining else EXIT_OK
    return code, {"operation": "spool-drain", **report.as_dict(), **spool.stats()}


def startup_packet_command(project_scope: str | None) -> tuple[int, dict[str, Any]]:
    ctx = fetch_startup_context(HubClient.from_env(), project_scope)
    return (EXIT_OK if ctx.available else EXIT_UNAVAILABLE), {
        "operation": "startup-packet", "available": ctx.available, "error": ctx.error,
        "elapsed_ms": round(ctx.elapsed_ms, 2), "approval_gates_blocked": ctx.approval_gates_blocked,
        "text": ctx.text}


# --------------------------------------------------------------------------- entry point


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="memory_cli", description="SingleState operator CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup", help="atomic verified online backup")
    b.add_argument("--db", required=True, type=Path)
    b.add_argument("--dest", required=True, type=Path)
    b.add_argument("--receipt", type=Path, help="receipt JSON read by /v1/health (backup_receipt_path)")
    b.add_argument("--keep", type=int, default=DEFAULT_KEEP)
    v = sub.add_parser("verify", help="integrity + SHA-256 sidecar check of a backup")
    v.add_argument("backup", type=Path)
    r = sub.add_parser("restore", help="restore a verified backup over the hub database (server must be stopped)")
    r.add_argument("backup", type=Path)
    r.add_argument("--db", required=True, type=Path)
    r.add_argument("--receipt", type=Path)
    t = sub.add_parser("restore-test", help="restore drill into a scratch database")
    t.add_argument("backup", type=Path)
    t.add_argument("--scratch", type=Path, default=Path(DEFAULT_SCRATCH))
    t.add_argument("--receipt", type=Path)
    s = sub.add_parser("spool", help="inspect or replay the receipt spool")
    s.add_argument("action", choices=("status", "drain"))
    s.add_argument("--spool", help="spool path (default $SINGLESTATE_SPOOL_PATH or $SINGLESTATE_STATE_DIR/spool.jsonl)")
    s.add_argument("--limit", type=int)
    k = sub.add_parser("startup-packet", help="fetch and render the startup packet (1.5s deadline)")
    k.add_argument("--project-scope")
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "backup":
            code, out = EXIT_OK, backup(args.db, args.dest, args.receipt, args.keep)
        elif args.cmd == "verify":
            code, out = EXIT_OK, verify(args.backup)
        elif args.cmd == "restore":
            code, out = EXIT_OK, restore(args.backup, args.db, args.receipt)
        elif args.cmd == "restore-test":
            code, out = EXIT_OK, restore_test(args.backup, args.scratch, args.receipt)
        elif args.cmd == "spool":
            code, out = spool_command(args.action, args.spool, args.limit)
        else:
            code, out = startup_packet_command(args.project_scope)
    except CliError as exc:
        code, out = exc.code, {"ok": False, "error": exc.error, "message": exc.message, **exc.extra}
    except (sqlite3.DatabaseError, OSError) as exc:
        code, out = EXIT_VERIFY, {"ok": False, "error": type(exc).__name__, "message": str(exc)}
    print(json.dumps(out, indent=2, sort_keys=True, default=str))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
