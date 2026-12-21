"""Scope-registry containment tests: legacy ``private:<agent>`` rows and unknown prefixes."""

import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "singlestate"))

import auth  # noqa: E402


def _principals(**extra):
    base = {"profile": "agent", **extra}
    data = {"scope_registry": ["ops", "research", "company"],
            "runtimes": {r: {"agent_id": r, "runtime_id": r, **base} for r in ("agent-a", "agent-b", "agent-c")}}
    return auth.TokenRegistry.from_mapping(data).principals


class ScopeRegistryTests(unittest.TestCase):
    def setUp(self):
        self.p = _principals()

    def test_legacy_private_readable_only_by_owner_never_writable(self):
        self.assertTrue(self.p["agent-b"].can_read_scope("private:agent-b"))
        self.assertFalse(self.p["agent-b"].can_write_scope("private:agent-b"))
        for other in ("agent-a", "agent-c"):
            self.assertFalse(self.p[other].can_read_scope("private:agent-b"))
            self.assertFalse(self.p[other].can_write_scope("private:agent-b"))

    def test_unknown_prefixes_denied_even_with_wildcard(self):
        for scope in ("nope", "private:", "agent:", "agent:agent-b", "PRIVATE:agent-a", "ops "):
            self.assertFalse(self.p["agent-a"].can_read_scope(scope), scope)
            self.assertFalse(self.p["agent-a"].can_write_scope(scope), scope)

    def test_registered_scopes_still_work(self):
        for scope in ("ops", "research", "agent:agent-a"):
            self.assertTrue(self.p["agent-a"].can_read_scope(scope))
            self.assertTrue(self.p["agent-a"].can_write_scope(scope))

    def test_sql_clause_matches_python_predicate(self):
        db = sqlite3.connect(":memory:")
        db.execute("create table e (project_scope text)")
        scopes = ["ops", "research", "agent:agent-a", "agent:agent-b", "private:agent-b", "private:agent-a",
                  "weird", "company", None]
        db.executemany("insert into e values (?)", [(s,) for s in scopes])
        for name, p in self.p.items():
            sql, args = p.scope_clause()
            got = {r[0] for r in db.execute(f"select project_scope from e where {sql}", args)}
            want = {s for s in scopes if s is not None and p.can_read_scope(s)}
            self.assertEqual(got, want, name)
        sql, args = self.p["agent-a"].scope_clause()
        self.assertNotIn("private:agent-b", {r[0] for r in db.execute(f"select project_scope from e where {sql}", args)})

    def test_explicit_allowlist_intersects_registry(self):
        p = _principals(read_scopes=["research", "unregistered"])["agent-a"]
        self.assertTrue(p.can_read_scope("research"))
        self.assertFalse(p.can_read_scope("ops"))
        self.assertFalse(p.can_read_scope("unregistered"))

    def test_registry_cannot_contain_private_prefixes(self):
        for bad in ("agent:x", "private:x"):
            with self.assertRaises(auth.AuthError):
                auth.TokenRegistry.from_mapping({"scope_registry": [bad], "runtimes": {}})


if __name__ == "__main__":
    unittest.main()
