"""M1 tests: setup_cli dry-run default, token hygiene, honest badges, doctor probe, atomic rollback & symlink refusal."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))

import auth  # noqa: E402
import server  # noqa: E402
import setup_cli  # noqa: E402


class SetupCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.install_dir = self.root / "ss-data"
        self.first_token = server.init_install(self.install_dir, scope="shared", runtime="agent-a", port=18779)
        self.config_path = self.install_dir / "config.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_honest_support_badges(self):
        verified = {k for k, v in setup_cli.CLIENT_SPECS.items() if v["support_status"] == "verified"}
        self.assertEqual(verified, {"claude-code", "codex"})
        for unverified in ("cursor", "windsurf", "cline", "grok", "generic"):
            self.assertEqual(setup_cli.CLIENT_SPECS[unverified]["support_status"], "config-emitted / unverified")

    def test_dry_run_default_writes_nothing_and_mints_no_token(self):
        target = self.root / "codex.toml"
        tok_file = self.root / "codex.token"
        before_tokens = (self.install_dir / "state" / "tokens.json").read_text(encoding="utf-8")
        res = setup_cli.run_setup(
            config_path=self.config_path,
            client="codex",
            runtime="codex-dev",
            config_file=target,
            token_file=tok_file,
            apply=False,
        )
        self.assertEqual(res["mode"], "dry-run")
        self.assertEqual(res["support_status"], "verified")
        self.assertFalse(target.exists())
        self.assertFalse(tok_file.exists())
        self.assertEqual((self.install_dir / "state" / "tokens.json").read_text(encoding="utf-8"), before_tokens)

    def test_codex_apply_preserves_existing_toml_and_rolls_back_atomically(self):
        target = self.root / "config.toml"
        original_toml = 'model = "gpt-5"\n\n[mcp_servers.other]\nurl = "http://127.0.0.1:9999/mcp"\n'
        target.write_text(original_toml, encoding="utf-8")
        tok_file = self.root / "codex.token"

        res = setup_cli.run_setup(
            config_path=self.config_path,
            client="codex",
            runtime="codex-dev",
            config_file=target,
            token_file=tok_file,
            apply=True,
        )
        self.assertEqual(res["mode"], "apply")
        self.assertTrue(tok_file.is_file())
        self.assertEqual(stat.S_IMODE(tok_file.stat().st_mode), 0o600)
        tok_content = tok_file.read_text(encoding="utf-8")
        self.assertIn("SINGLESTATE_TOKEN=ss_", tok_content)
        raw_token = [l.split("=", 1)[1].strip() for l in tok_content.splitlines() if l.startswith("SINGLESTATE_TOKEN=")][0]

        toml_text = target.read_text(encoding="utf-8")
        self.assertIn("[mcp_servers.other]", toml_text)
        self.assertIn("[mcp_servers.singlestate]", toml_text)
        self.assertIn('bearer_token_env_var = "SINGLESTATE_TOKEN"', toml_text)
        self.assertNotIn(raw_token, toml_text)  # no raw bearer token in config.toml
        self.assertNotIn("memory_export_bundle", toml_text)
        self.assertNotIn("--yolo", toml_text)

        # Rollback manifest must never contain raw token
        manifest_text = Path(res["rollback_manifest"]).read_text(encoding="utf-8")
        self.assertNotIn(raw_token, manifest_text)

        # Dry-run rollback touches nothing
        rb_dry = setup_cli.run_rollback(config_path=self.config_path, manifest_path=res["rollback_manifest"], apply=False)
        self.assertEqual(rb_dry["mode"], "dry-run")
        self.assertIn("[mcp_servers.singlestate]", target.read_text(encoding="utf-8"))

        # Apply rollback restores original config byte-for-byte, removes token file, revokes runtime
        rb = setup_cli.run_rollback(
            config_path=self.config_path,
            manifest_path=res["rollback_manifest"],
            apply=True,
            revoke_runtime=True,
        )
        self.assertEqual(target.read_text(encoding="utf-8"), original_toml)
        self.assertFalse(tok_file.exists())
        self.assertTrue(rb["runtime_revoked"])
        reg = auth.TokenRegistry.from_file(self.install_dir / "state" / "tokens.json")
        self.assertNotIn("codex-dev", reg.principals)

    def test_json_client_env_ref_default_and_literal_warning(self):
        target = self.root / "cursor-mcp.json"
        target.write_text(json.dumps({"mcpServers": {"keep": {"url": "http://127.0.0.1:9000"}}}) + "\n", encoding="utf-8")
        tok_file = self.root / "cursor.token"

        res = setup_cli.run_setup(
            config_path=self.config_path,
            client="cursor",
            runtime="cursor-dev",
            config_file=target,
            token_file=tok_file,
            apply=True,
        )
        self.assertEqual(res["support_status"], "config-emitted / unverified")
        self.assertTrue(any("config-emitted / unverified" in w for w in res["warnings"]))
        doc = json.loads(target.read_text(encoding="utf-8"))
        self.assertIn("keep", doc["mcpServers"])
        self.assertEqual(doc["mcpServers"]["singlestate"]["headers"]["Authorization"], "Bearer ${SINGLESTATE_TOKEN}")

        # Literal header requires warning + 0600 on JSON; disallowed on codex
        with self.assertRaises(setup_cli.SetupError):
            setup_cli.run_setup(config_path=self.config_path, client="codex", literal_header=True)
        lit_target = self.root / "claude-lit.json"
        lit_res = setup_cli.run_setup(
            config_path=self.config_path,
            client="claude-code",
            runtime="claude-lit",
            config_file=lit_target,
            token_file=self.root / "claude-lit.token",
            literal_header=True,
            apply=True,
        )
        self.assertTrue(any("SECURITY WARNING" in w for w in lit_res["warnings"]))
        self.assertEqual(stat.S_IMODE(lit_target.stat().st_mode), 0o600)
        self.assertNotIn("ss_", lit_res["rendered_preview"])

    def test_symlink_and_tampered_backup_refused(self):
        real_cfg = self.root / "real.json"
        real_cfg.write_text("{}", encoding="utf-8")
        link_cfg = self.root / "link.json"
        link_cfg.symlink_to(real_cfg)
        with self.assertRaises(setup_cli.SetupError):
            setup_cli.run_setup(config_path=self.config_path, client="claude-code", config_file=link_cfg, apply=False)

        # Tampered backup SHA fails closed during rollback
        target = self.root / "grok.json"
        target.write_text('{"mcpServers":{}}\n', encoding="utf-8")
        res = setup_cli.run_setup(
            config_path=self.config_path,
            client="grok",
            runtime="grok-dev",
            config_file=target,
            token_file=self.root / "grok.token",
            apply=True,
        )
        Path(res["backup_path"]).write_text('{"tampered":true}\n', encoding="utf-8")
        with self.assertRaises(setup_cli.SetupError):
            setup_cli.run_rollback(config_path=self.config_path, manifest_path=res["rollback_manifest"], apply=True)

    def test_doctor_live_mcp_handshake_and_permission_failure(self):
        cfg = server.load_config(str(self.config_path))
        cfg["port"] = 0
        httpd = server.build_server(cfg)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            tok_file = self.root / "agent-a.token"
            tok_file.write_text(f"SINGLESTATE_TOKEN={self.first_token}\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)

            res = setup_cli.run_doctor(
                config_path=self.config_path,
                url=f"http://127.0.0.1:{port}/mcp",
                token_file=tok_file,
                probe=True,
            )
            self.assertTrue(res["ok"], res)
            probe_chk = next(c for c in res["checks"] if c["check"] == "mcp_probe")
            self.assertTrue(probe_chk["ok"])
            self.assertIn("protocol=", probe_chk["detail"])
            self.assertNotIn(self.first_token, json.dumps(res))

            # World-readable tokens.json fails doctor
            os.chmod(self.install_dir / "state" / "tokens.json", 0o644)
            bad = setup_cli.run_doctor(config_path=self.config_path, probe=False)
            self.assertFalse(bad["ok"])
            tok_chk = next(c for c in bad["checks"] if c["check"] == "tokens_file")
            self.assertFalse(tok_chk["ok"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            httpd.service.store.close()


if __name__ == "__main__":
    unittest.main()
