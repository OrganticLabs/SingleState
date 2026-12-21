"""Verification: atomic backup / verify / restore / restore-test CLI (baseline §3.3, §8.10)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import unittest.mock
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))
sys.path.insert(0, str(HERE.parent / "singlestate"))

import memory_cli as cli  # noqa: E402
from memory_interceptor import ReceiptSpool  # noqa: E402
from store import MemoryStore  # noqa: E402
from test_server import ServerTestBase, event  # noqa: E402


def seed(store: MemoryStore, n: int, prefix: str = "seed") -> list[str]:
    ids = []
    for i in range(n):
        ev = event(key=f"{prefix}{i}-{uuid.uuid4().hex[:6]}", correlation_id=f"cal:{prefix}{i}",
                   actor_id="agent-a", runtime_id="agent-a")
        ids.append(store.append_event(ev)["event"]["event_id"])
    return ids


def run_cli(*argv: str) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(list(argv))
    return code, json.loads(out.getvalue())


class CliTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.db = self.dir / "singlestate.db"
        self.dest = self.dir / "backups"
        self.receipt = self.dir / "backup_receipt.json"
        self.store = MemoryStore(self.db)

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def make_backup(self) -> dict:
        code, out = run_cli("backup", "--db", str(self.db), "--dest", str(self.dest), "--receipt", str(self.receipt))
        self.assertEqual(code, 0, out)
        return out


class BackupTests(CliTestBase):
    def test_backup_is_verified_atomic_private_and_self_contained(self):
        seed(self.store, 25)
        out = self.make_backup()
        path = Path(out["backup_path"])
        self.assertTrue(out["verified"])
        self.assertEqual(out["integrity_check"], "ok")
        self.assertEqual(out["fts_integrity"], "ok")
        self.assertEqual(out["missing_schema_objects"], [])
        self.assertEqual(out["event_count"], 25)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(cli._sha256(path), out["sha256"])
        self.assertEqual((path.parent / (path.name + ".sha256")).read_text().split()[0], out["sha256"])
        self.assertFalse(Path(str(path) + "-wal").exists())
        self.assertEqual([p.name for p in self.dest.iterdir() if p.name.startswith(".")], [])  # no partials
        self.assertLess(out["duration_seconds"], 2.0)  # §3.3 online backup target
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual(receipt["sha256"], out["sha256"])
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)

    def test_backup_under_concurrent_writes_is_consistent(self):
        seed(self.store, 50, "pre")
        stop = threading.Event()
        writer_store = MemoryStore(self.db)

        def writer():
            i = 0
            while not stop.is_set():
                seed(writer_store, 1, f"live{i}-")
                i += 1

        t = threading.Thread(target=writer)
        t.start()
        try:
            results = [self.make_backup() for _ in range(3)]
        finally:
            stop.set()
            t.join()
            writer_store.close()
        for r in results:
            self.assertTrue(r["verified"])
            self.assertGreaterEqual(r["event_count"], 50)
            self.assertEqual(run_cli("verify", r["backup_path"])[0], 0)

    def test_rotation_keeps_newest_n(self):
        seed(self.store, 2)
        for _ in range(4):
            code, out = run_cli("backup", "--db", str(self.db), "--dest", str(self.dest), "--keep", "2")
            self.assertEqual(code, 0, out)
        backups = sorted(p.name for p in self.dest.glob("singlestate-*.db"))
        self.assertEqual(len(backups), 2)
        self.assertEqual(len(list(self.dest.glob("*.sha256"))), 2)
        self.assertEqual(Path(out["backup_path"]).name, backups[-1])

    def test_missing_source_db_is_an_error_not_an_empty_backup(self):
        code, out = run_cli("backup", "--db", str(self.dir / "typo.db"), "--dest", str(self.dest))
        self.assertEqual((code, out["error"]), (cli.EXIT_USAGE, "NOT_FOUND"))
        self.assertFalse((self.dir / "typo.db").exists())

    def test_verify_detects_tampering_and_missing_sidecar(self):
        seed(self.store, 5)
        path = Path(self.make_backup()["backup_path"])
        with path.open("r+b") as fh:
            fh.seek(path.stat().st_size // 2)
            fh.write(b"\x00CORRUPT\x00")
        code, out = run_cli("verify", str(path))
        self.assertEqual((code, out["error"]), (cli.EXIT_VERIFY, "SHA256_MISMATCH"))
        (path.parent / (path.name + ".sha256")).unlink()
        self.assertEqual(run_cli("verify", str(path))[1]["error"], "SHA256_SIDECAR_MISSING")

    def test_failed_verification_writes_unverified_receipt(self):
        seed(self.store, 1)
        orig = cli._check_database
        cli._check_database = lambda conn: {**orig(conn), "integrity_check": "page 3 corrupt", "ok": False}
        try:
            code, out = run_cli("backup", "--db", str(self.db), "--dest", str(self.dest),
                                "--receipt", str(self.receipt))
        finally:
            cli._check_database = orig
        self.assertEqual((code, out["error"]), (cli.EXIT_VERIFY, "BACKUP_VERIFICATION_FAILED"))
        receipt = json.loads(self.receipt.read_text())
        self.assertFalse(receipt["verified"])
        self.assertEqual(list(self.dest.glob("*.db")), [])
        self.assertEqual(list(self.dest.glob(".*")), [])


class RestoreTests(CliTestBase):
    def test_restore_refuses_while_hub_has_db_open(self):
        seed(self.store, 3)
        backup = self.make_backup()["backup_path"]
        code, out = run_cli("restore", backup, "--db", str(self.db))
        self.assertEqual((code, out["error"]), (cli.EXIT_IN_USE, "TARGET_IN_USE"))
        self.assertEqual(self.store.stats()["event_count"], 3)

    def test_restore_round_trip_preserves_previous_db_and_drops_stale_wal(self):
        seed(self.store, 10, "a")
        backup = self.make_backup()["backup_path"]
        seed(self.store, 5, "b")  # written after the backup; must survive in the preserved copy
        self.store.close()
        code, out = run_cli("restore", backup, "--db", str(self.db), "--receipt", str(self.dir / "restore.json"))
        self.assertEqual(code, 0, out)
        self.assertTrue(out["verified"])
        self.assertEqual(out["event_count"], 10)
        self.assertTrue(out["append_only_enforced"])
        preserved = Path(out["preserved_previous_db"])
        self.assertEqual(stat.S_IMODE(preserved.stat().st_mode), 0o600)
        with MemoryStore(preserved) as old:
            self.assertEqual(old.stats()["event_count"], 15)
        with MemoryStore(self.db) as restored:
            self.assertEqual(restored.stats()["event_count"], 10)
            seed(restored, 1, "after")  # restored ledger is writable by the hub again
            self.assertEqual(restored.pragma("journal_mode"), "wal")

    def test_restore_rejects_corrupt_backup_and_leaves_target_untouched(self):
        seed(self.store, 4)
        backup = Path(self.make_backup()["backup_path"])
        self.store.close()
        before = cli._sha256(self.db)
        with backup.open("r+b") as fh:
            fh.seek(200)
            fh.write(b"garbage")
        code, out = run_cli("restore", str(backup), "--db", str(self.db))
        self.assertEqual((code, out["error"]), (cli.EXIT_VERIFY, "SHA256_MISMATCH"))
        self.assertEqual(cli._sha256(self.db), before)
        self.assertEqual(list(self.dir.glob("*.pre-restore-*")), [])

    def test_restore_test_drill_into_scratch(self):
        seed(self.store, 7)
        backup = self.make_backup()["backup_path"]
        scratch = self.dir / "restore_verify.db"
        for _ in range(2):  # weekly drill re-runs over the previous scratch copy
            code, out = run_cli("restore-test", backup, "--scratch", str(scratch))
            self.assertEqual(code, 0, out)
        self.assertEqual(out["operation"], "restore-test")
        self.assertTrue(out["verified"])
        self.assertTrue(out["event_count_matches_backup"])
        self.assertIsNone(out["preserved_previous_db"])
        self.assertEqual(self.store.stats()["event_count"], 7)  # live db untouched


class HealthIntegrationTests(ServerTestBase):
    def test_backup_receipt_marks_hub_health_verified(self):
        status, body, _ = self.req("GET", "/v1/health", "agent-a")
        self.assertFalse(body["checks"]["backup_verified"])
        self.post_event("agent-a")
        code, out = run_cli("backup", "--db", self.cfg["db_path"], "--dest", str(Path(self.tmp.name) / "bk"),
                            "--receipt", self.cfg["backup_receipt_path"])
        self.assertEqual(code, 0, out)
        status, body, _ = self.req("GET", "/v1/health", "agent-a")
        self.assertTrue(body["checks"]["backup_verified"], body["backup"])
        self.assertEqual(body["backup"]["receipt"]["sha256"], out["sha256"])


class SpoolCliTests(unittest.TestCase):
    def test_spool_status_and_drain_against_dead_hub(self):
        with tempfile.TemporaryDirectory() as d:
            spool = ReceiptSpool(Path(d) / "memory_spool.jsonl")
            spool.append(event(key="x"), "down")
            code, out = run_cli("spool", "status", "--spool", str(spool.path))
            self.assertEqual((code, out["spool"]["records"], out["spool"]["mode"]), (0, 1, "0o600"))
            env = {"SINGLESTATE_URL": "http://127.0.0.1:9", "SINGLESTATE_TOKEN": "x"}
            with unittest.mock.patch.dict(os.environ, env):
                code, out = run_cli("spool", "drain", "--spool", str(spool.path))
                self.assertEqual((code, out["remaining"]), (cli.EXIT_UNAVAILABLE, 1))
                code, out = run_cli("startup-packet")
                self.assertEqual(code, cli.EXIT_UNAVAILABLE)
                self.assertTrue(out["approval_gates_blocked"])
                self.assertTrue(out["text"].startswith("[WARNING: SINGLESTATE_UNAVAILABLE]"))


if __name__ == "__main__":
    unittest.main()
