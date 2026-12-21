"""Focused portability tests for macOS (/var->/private/var, ru_maxrss units, TimeoutError wording)."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "singlestate"))

import importers  # noqa: E402
import memory_cli  # noqa: E402
import memory_interceptor as mi  # noqa: E402
import service  # noqa: E402
import setup_cli  # noqa: E402


class MacOSPortabilityTests(unittest.TestCase):
    def test_darwin_os_root_normalization_rewrites_var_only_on_darwin(self):
        p = Path("/var/folders/ab/cd/T/sample.jsonl")
        with mock.patch.object(importers.sys, "platform", "darwin"), \
             mock.patch.object(Path, "is_symlink", return_value=True), \
             mock.patch.object(os.path, "realpath", return_value="/private/var"):
            self.assertEqual(
                importers._normalize_darwin_os_root(p),
                Path("/private/var/folders/ab/cd/T/sample.jsonl"),
            )
        # Non-darwin leaves path unchanged.
        with mock.patch.object(importers.sys, "platform", "linux"):
            self.assertEqual(importers._normalize_darwin_os_root(p), p)
        # Non-OS-root symlink is never rewritten on darwin.
        evil = Path("/Users/alice/evil_link/file.jsonl")
        with mock.patch.object(importers.sys, "platform", "darwin"), \
             mock.patch.object(Path, "is_symlink", return_value=True), \
             mock.patch.object(os.path, "realpath", return_value="/private/var"):
            self.assertEqual(importers._normalize_darwin_os_root(evil), evil)

    def test_setup_cli_allows_darwin_var_root_but_refuses_user_symlink_ancestor(self):
        var_root = Path("/var")
        user_link = Path("/var/folders/user_link")
        with mock.patch.object(setup_cli.sys, "platform", "darwin"), \
             mock.patch.object(Path, "is_symlink", return_value=True), \
             mock.patch.object(os.path, "realpath", side_effect=lambda x: "/private/var" if x == var_root else "/tmp/other"):
            self.assertTrue(setup_cli._is_darwin_os_root_symlink(var_root))
            self.assertFalse(setup_cli._is_darwin_os_root_symlink(user_link))
        with mock.patch.object(setup_cli.sys, "platform", "linux"):
            self.assertFalse(setup_cli._is_darwin_os_root_symlink(var_root))

    def test_darwin_memory_metrics_convert_bytes_to_kib(self):
        fake_rusage = SimpleNamespace(ru_maxrss=24 * 1024 * 1024)  # 24 MiB in bytes (macOS)
        with mock.patch.object(memory_cli.sys, "platform", "darwin"), \
             mock.patch.object(memory_cli.resource, "getrusage", return_value=fake_rusage):
            self.assertEqual(memory_cli._peak_rss_kib(), 24 * 1024)

        with mock.patch.object(service.sys, "platform", "darwin"), \
             mock.patch.object(Path, "read_text", side_effect=FileNotFoundError("/proc/self/status")), \
             mock.patch.object(service.resource, "getrusage", return_value=fake_rusage):
            mem = service._proc_memory()
            self.assertEqual(mem.get("vmrss_kib"), 24 * 1024)
            self.assertEqual(mem.get("vmhwm_kib"), 24 * 1024)

    def test_interceptor_normalizes_socket_timeout_error_consistently(self):
        client = mi.HubClient("http://127.0.0.1:1", "ss_test", timeout=1.5)
        with mock.patch.object(client, "_once", side_effect=TimeoutError("timed out")):
            with self.assertRaises(mi.HubUnavailable) as ctx:
                client.request("GET", "/v1/health")
        self.assertIn("timeout after 1.5s", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
