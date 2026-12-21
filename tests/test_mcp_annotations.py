"""Verify every SingleState MCP tool exposes standard MCP annotations."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "singlestate"))
import mcp_endpoint  # noqa: E402

READ_ONLY_TOOLS = {
    "memory_get_current_state",
    "memory_get_startup_packet",
    "memory_search",
    "memory_export_bundle",
    "memory_get_soul",
    "memory_health",
}
WRITE_TOOLS = {
    "memory_log_event",
    "memory_correct_event",
    "memory_propose_soul_change",
}
REQUIRED_KEYS = {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}


class TestMcpAnnotations(unittest.TestCase):
    def test_all_tools_have_valid_annotations(self) -> None:
        names = set()
        for tool in mcp_endpoint.TOOLS:
            name = tool["name"]
            names.add(name)
            ann = tool.get("annotations")
            self.assertIsInstance(ann, dict, f"{name} is missing annotations")
            self.assertEqual(set(ann.keys()), REQUIRED_KEYS, f"{name} has unexpected annotation keys")
            for k, v in ann.items():
                self.assertIsInstance(v, bool, f"{name}.annotations.{k} must be bool")
            self.assertFalse(ann["destructiveHint"], f"{name} should not be marked destructive")
            self.assertFalse(ann["openWorldHint"], f"{name} operates on the local SingleState ledger")
            if name in READ_ONLY_TOOLS:
                self.assertTrue(ann["readOnlyHint"], f"{name} should be readOnlyHint=True")
            elif name in WRITE_TOOLS:
                self.assertFalse(ann["readOnlyHint"], f"{name} should be readOnlyHint=False")
        self.assertEqual(names, READ_ONLY_TOOLS | WRITE_TOOLS)


if __name__ == "__main__":
    unittest.main()
