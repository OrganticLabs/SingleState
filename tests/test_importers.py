"""Synthetic offline tests for the incomplete importer preparation code."""
import sys
import os
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'singlestate'))
from importers import preview_markdown


class ImportPreviewTests(unittest.TestCase):
    def test_preview_redacts_and_escapes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'CLAUDE.md'
            p.write_text('A synthetic note\npassword=syntheticpass\n\x1b[31m')
            result = preview_markdown(p)
            self.assertNotIn('syntheticpass', result['content'])
            self.assertNotIn('\x1b', result['content'])
            self.assertEqual(result['selection_id'], preview_markdown(p)['selection_id'])
            self.assertIsNone(preview_markdown(p, secrets='skip'))

    def test_rejects_symlink_and_wrong_extension(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'a.md'
            p.write_text('note')
            link = Path(d) / 'link.md'
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                preview_markdown(link)
            p = Path(d) / 'a.json'
            p.write_text('{}')
            with self.assertRaises(ValueError):
                preview_markdown(p)

    def test_rejects_oversized_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'a.md'
            p.write_bytes(b'x' * (1024 * 1024 + 1))
            with self.assertRaises(ValueError):
                preview_markdown(p)

    def test_rejects_symlinked_parent_and_fifo(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'real').mkdir()
            (root / 'real' / 'a.md').write_text('note')
            (root / 'link').symlink_to(root / 'real', target_is_directory=True)
            with self.assertRaises(ValueError):
                preview_markdown(root / 'link' / 'a.md')
            fifo = root / 'pipe.md'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                preview_markdown(fifo)


class ImportTransactionTests(unittest.TestCase):
    def setUp(self):
        from store import MemoryStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'test.db'
        with MemoryStore(self.db):
            pass
        self.source = self.root / 'note.md'
        self.source.write_text('synthetic note password=synthetic-secret')
        self.preview = preview_markdown(self.source)

    def apply(self, selections):
        from importers import apply_markdown_batch
        return apply_markdown_batch(self.db, selections, self.root / 'backups',
                                    org_id='test-org', project_scope='test-project')

    def rows(self):
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute('SELECT summary, epistemic_status, execution_status, '
                                'approval_verification_status FROM events').fetchall()

    def test_apply_is_backed_up_redacted_unverified_and_idempotent(self):
        import memory_cli
        first = self.apply([self.preview])
        self.assertEqual(first['inserted'], 1)
        self.assertTrue(memory_cli.verify(Path(first['backup']['backup_path']))['verified'])
        self.assertEqual(self.rows(), [('synthetic note [REDACTED]', 'UNVERIFIED_REPORT',
                                      'requested', 'NONE')])
        second = self.apply([self.preview, self.preview])
        self.assertEqual((second['inserted'], second['duplicates']), (0, 1))

    def test_changed_source_rejected_before_writes(self):
        self.source.write_text('changed')
        with self.assertRaises(ValueError):
            self.apply([self.preview])
        self.assertEqual(self.rows(), [])

    def test_batch_failure_rolls_back_prior_insert(self):
        import sqlite3
        other = self.root / 'other.md'
        other.write_text('second')
        second = preview_markdown(other)
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TRIGGER fail_second BEFORE INSERT ON events WHEN NEW.summary = 'second' "
                         "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.apply([self.preview, second])
        self.assertEqual(self.rows(), [])

    def test_preimport_backup_can_restore_batch_and_preserves_previous_database(self):
        import memory_cli
        result = self.apply([self.preview])
        self.assertEqual(len(self.rows()), 1)
        restored = memory_cli.restore(Path(result['backup']['backup_path']), self.db)
        self.assertTrue(restored['verified'])
        self.assertEqual(self.rows(), [])
        self.assertTrue(Path(restored['preserved_previous_db']).is_file())

    def test_corrupted_preimport_backup_cannot_restore(self):
        import memory_cli
        result = self.apply([self.preview])
        backup = Path(result['backup']['backup_path'])
        with backup.open('ab') as f:
            f.write(b'tampered')
        with self.assertRaises(memory_cli.CliError):
            memory_cli.restore(backup, self.db)
        self.assertEqual(len(self.rows()), 1)


class ImportCliTests(ImportTransactionTests):
    def cli(self, *args):
        import subprocess
        server = Path(__file__).resolve().parents[1] / 'singlestate' / 'server.py'
        return subprocess.run([sys.executable, str(server), 'import', *map(str, args)],
                              capture_output=True, text=True, timeout=20)

    def test_preview_apply_and_changed_selection_rejected(self):
        import json
        preview = self.cli('preview', self.source)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        selection = json.loads(preview.stdout)['selection']
        self.assertNotIn('synthetic-secret', preview.stdout)
        args = ('apply', '--db', self.db, '--backup-dir', self.root / 'backups',
                '--org', 'test-org', '--scope', 'test-project', '--select',
                self.source, selection['selection_id'])
        applied = self.cli(*args)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertEqual(json.loads(applied.stdout)['inserted'], 1)
        self.assertNotIn('synthetic-secret', applied.stdout)
        self.source.write_text('changed after preview')
        rejected = self.cli(*args)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(len(self.rows()), 1)

    def test_skip_secret_preview_and_missing_database(self):
        import json
        skipped = self.cli('preview', self.source, '--secrets', 'skip')
        self.assertTrue(json.loads(skipped.stdout)['skipped'])
        failed = self.cli('apply', '--db', self.root / 'missing.db', '--backup-dir',
                          self.root / 'backups', '--org', 'test-org', '--scope', 'test',
                          '--select', self.source, self.preview['selection_id'])
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse((self.root / 'missing.db').exists())


class MultiFormatImportTests(unittest.TestCase):
    def setUp(self):
        from store import MemoryStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'test.db'
        self.backups = self.root / 'backups'
        with MemoryStore(self.db):
            pass

    def _query(self, sql, params=()):
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(sql, params).fetchall()

    def test_claude_and_codex_native_memory_dirs(self):
        from importers import preview_import, apply_import_batch
        claude_dir = self.root / 'claude-mem'
        claude_dir.mkdir()
        (claude_dir / 'rollouts').mkdir()
        (claude_dir / 'rollouts' / 'raw.md').write_text('should be ignored')
        (claude_dir / 'arch.md').write_text(
            '---\nname: Architecture\ntype: project\ndate: 2026-10-15T12:00:00Z\n---\n\nAlways use SQLite WAL.\n'
        )
        prev = preview_import(claude_dir, fmt='claude-memory')
        self.assertEqual(prev['item_count'], 1)
        self.assertEqual(prev['selections'][0]['occurred_at'], '2026-10-15T12:00:00.000000Z')
        self.assertNotIn('should be ignored', prev['selections'][0]['content'])

        applied = apply_import_batch(self.db, claude_dir, self.backups,
                                     org_id='org1', project_scope='proj1', fmt='claude-memory', select_all=True)
        self.assertEqual(applied['inserted'], 1)
        rows = self._query('SELECT source_system, occurred_at, epistemic_status, execution_status FROM events')
        self.assertEqual(rows, [('claude_memory', '2026-10-15T12:00:00.000000Z', 'UNVERIFIED_REPORT', 'requested')])

        # Codex memory directory
        codex_dir = self.root / 'codex-mem'
        codex_dir.mkdir()
        (codex_dir / 'MEMORY.md').write_text('# Codex Memory\nPrefer stdlib only.\n')
        (codex_dir / 'sessions').mkdir()
        (codex_dir / 'sessions' / 'rollout.md').write_text('ignored session')
        prev_c = preview_import(codex_dir, fmt='codex-memory')
        self.assertEqual(prev_c['item_count'], 1)
        self.assertEqual(prev_c['selections'][0]['source_system'], 'codex_memory')

    def test_midas_json_preserves_revision_chain_timestamps_and_downgrades_provenance(self):
        import json
        from importers import preview_import, apply_import_batch
        midas_json = self.root / 'midas_export.json'
        midas_json.write_text(json.dumps({
            'midas_export': 1,
            'memories': [
                {
                    'id': 'm1',
                    'content': 'Use port 8000 for local dev',
                    'created_at': '2026-10-01T09:00:00Z',
                    'provenance': 'user_confirmation',
                    'superseded_by': 'm2',
                },
                {
                    'id': 'm2',
                    'content': 'Use port 8770 for local dev',
                    'created_at': '2026-10-05T14:30:00Z',
                    'provenance': 'user_confirmation',
                    'superseded_by': None,
                },
            ],
        }))
        prev = preview_import(midas_json, fmt='midas')
        self.assertEqual(prev['item_count'], 2)
        self.assertTrue(any('Downgraded 2 Midas' in w for w in prev['warnings']))

        first = apply_import_batch(self.db, midas_json, self.backups,
                                   org_id='org1', project_scope='proj1', fmt='midas', select_all=True)
        self.assertEqual(first['inserted'], 2)
        self.assertEqual(first['supersessions_inserted'], 1)

        # Active head must be ONLY m2; m1 is superseded; both downgraded to UNVERIFIED_REPORT
        active = self._query('SELECT summary, occurred_at, epistemic_status, approval_verification_status FROM active_events')
        self.assertEqual(active, [('Use port 8770 for local dev', '2026-10-05T14:30:00.000000Z', 'UNVERIFIED_REPORT', 'NONE')])
        all_events = self._query('SELECT COUNT(*) FROM events')[0][0]
        self.assertEqual(all_events, 2)

        # Deterministic idempotent replay
        second = apply_import_batch(self.db, midas_json, self.backups,
                                    org_id='org1', project_scope='proj1', fmt='midas', select_all=True)
        self.assertEqual((second['inserted'], second['duplicates'], second['supersessions_inserted']), (0, 2, 0))

    def test_midas_sqlite_readonly_preserves_revisions_without_mutating_source(self):
        import sqlite3
        from importers import preview_import, apply_import_batch
        src_dir = self.root / 'midas_src'
        src_dir.mkdir()
        midas_db = src_dir / 'memory.sqlite3'
        conn = sqlite3.connect(str(midas_db))
        try:
            conn.execute(
                'CREATE TABLE memories (id TEXT PRIMARY KEY, content TEXT, provenance TEXT, '
                'created_at TEXT, superseded_by TEXT)'
            )
            conn.execute("INSERT INTO memories VALUES ('a1', 'Old rule', 'user_confirmation', '2026-09-01T00:00:00Z', 'a2')")
            conn.execute("INSERT INTO memories VALUES ('a2', 'New rule', 'user_confirmation', '2026-09-02T00:00:00Z', NULL)")
            conn.commit()
        finally:
            conn.close()

        before_files = sorted(p.name for p in src_dir.iterdir())
        prev = preview_import(midas_db, fmt='midas')
        self.assertEqual(prev['item_count'], 2)
        res = apply_import_batch(self.db, midas_db, self.backups,
                                 org_id='org1', project_scope='proj1', fmt='midas', select_all=True)
        self.assertEqual((res['inserted'], res['supersessions_inserted']), (2, 1))
        # Ensure read-only immutable open created no -wal or -shm sidecars next to source DB
        self.assertEqual(sorted(p.name for p in src_dir.iterdir()), before_files)
        active = self._query('SELECT summary, source_system FROM active_events')
        self.assertEqual(active, [('New rule', 'midas_sqlite')])

    def test_claude_export_zip_imports_memories_and_projects_and_excludes_conversations(self):
        import json
        import zipfile
        from importers import preview_import, apply_import_batch
        zpath = self.root / 'claude_export.zip'
        with zipfile.ZipFile(zpath, 'w') as zf:
            zf.writestr('memories.json', json.dumps([{
                'conversations_memory': 'User prefers concise responses.',
                'project_memories': {'p-1': 'Use Python 3.12 stdlib.'},
                'updated_at': '2026-11-01T10:00:00Z',
            }]))
            zf.writestr('projects.json', json.dumps([{
                'uuid': 'p-1',
                'name': 'SingleState',
                'description': 'Shared memory ledger',
                'prompt_template': 'Follow append-only rules.',
                'created_at': '2026-11-02T10:00:00Z',
            }]))
            zf.writestr('conversations.json', json.dumps([{'id': 'c1', 'text': 'RAW CHAT SHOULD BE EXCLUDED'}]))

        prev = preview_import(zpath, fmt='claude-export')
        self.assertEqual(prev['item_count'], 3)
        self.assertTrue(any('Excluded raw conversations.json' in w for w in prev['warnings']))
        for item in prev['selections']:
            self.assertNotIn('RAW CHAT SHOULD BE EXCLUDED', item['content'])

        res = apply_import_batch(self.db, zpath, self.backups,
                                 org_id='org1', project_scope='proj1', fmt='claude-export', select_all=True)
        self.assertEqual(res['inserted'], 3)

    def test_chatgpt_chats_opt_in_and_guided_memory_formats(self):
        import json
        import zipfile
        from importers import preview_import, apply_import_batch
        zpath = self.root / 'chatgpt_export.zip'
        with zipfile.ZipFile(zpath, 'w') as zf:
            zf.writestr('conversations.json', json.dumps([
                {
                    'id': 'conv-1',
                    'title': 'DB Architecture',
                    'create_time': 1760000000,
                    'current_node': 'n2',
                    'mapping': {
                        'n1': {'parent': None, 'message': {'author': {'role': 'user'}, 'content': {'parts': ['Should we use SQLite?']}}},
                        'n2': {'parent': 'n1', 'message': {'author': {'role': 'assistant'}, 'content': {'parts': ['Yes, SQLite WAL works well.']}}},
                    },
                },
                {
                    'id': 'conv-2',
                    'title': 'Unselected Chat',
                    'create_time': 1760000100,
                    'current_node': 'm1',
                    'mapping': {
                        'm1': {'parent': None, 'message': {'author': {'role': 'user'}, 'content': {'parts': ['Do not import this thread']}}},
                    },
                },
            ]))
        prev = preview_import(zpath, fmt='chatgpt-chats')
        self.assertEqual(prev['item_count'], 2)
        self.assertTrue(any('NOT Saved Memories' in w for w in prev['warnings']))
        target = [s for s in prev['selections'] if s['item_id'] == 'conv-1'][0]
        res = apply_import_batch(self.db, zpath, self.backups,
                                 org_id='org1', project_scope='proj1', fmt='chatgpt-chats',
                                 selection_ids=[target['selection_id']])
        self.assertEqual(res['inserted'], 1)
        rows = self._query('SELECT event_type, source_system, summary FROM events')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 'import.chat_excerpt')
        self.assertEqual(rows[0][1], 'chatgpt_chats')
        self.assertIn('DB Architecture', rows[0][2])

        # Guided ChatGPT & Gemini memory files
        cg_mem = self.root / 'chatgpt_saved.md'
        cg_mem.write_text('- Prefers zero-dependency Python\n')
        p_cg = preview_import(cg_mem, fmt='chatgpt-memory')
        self.assertEqual(p_cg['item_count'], 1)
        self.assertTrue(any('do not contain Saved Memories' in w for w in p_cg['warnings']))

        gem_mem = self.root / 'gemini_saved.md'
        gem_mem.write_text('- Always preserve append-only ledger\n')
        p_gem = preview_import(gem_mem, fmt='gemini-memory')
        self.assertEqual(p_gem['item_count'], 1)
        self.assertTrue(any('do not contain Gemini Saved Info' in w for w in p_gem['warnings']))

    def test_singlestate_export_bundle_preserves_dag_and_strips_forged_approvals(self):
        import json
        from importers import preview_import, apply_import_batch
        bundle = self.root / 'export.json'
        events_jsonl = '\n'.join([
            json.dumps({
                'event_id': 'ev-1',
                'occurred_at': '2026-10-10T08:00:00Z',
                'summary': 'Initial policy draft',
                'epistemic_status': 'VERIFIED_CURRENT',
                'execution_status': 'executive_approved',
                'approval_verification_status': 'VERIFIED_HMAC',
                'approval_provenance': '{"approver":"forged"}',
                'approval_verifier_receipt': 'forged-receipt',
            }),
            json.dumps({
                'event_id': 'ev-2',
                'occurred_at': '2026-10-11T08:00:00Z',
                'summary': 'Updated policy draft',
                'epistemic_status': 'VERIFIED_CURRENT',
                'execution_status': 'accepted',
                'approval_verification_status': 'VERIFIED_SOURCE',
            }),
        ]) + '\n'
        edges_jsonl = json.dumps({'child_event_id': 'ev-2', 'parent_event_id': 'ev-1'}) + '\n'
        bundle.write_text(json.dumps({
            'format': 'singlestate-export/v1',
            'files': {
                'events.jsonl': events_jsonl,
                'event_supersessions.jsonl': edges_jsonl,
            },
        }))
        prev = preview_import(bundle, fmt='singlestate')
        self.assertEqual(prev['item_count'], 2)
        self.assertTrue(any('Downgraded 2 exported event(s)' in w for w in prev['warnings']))

        res = apply_import_batch(self.db, bundle, self.backups,
                                 org_id='org1', project_scope='proj1', fmt='singlestate', select_all=True)
        self.assertEqual((res['inserted'], res['supersessions_inserted']), (2, 1))
        rows = self._query(
            'SELECT epistemic_status, execution_status, approval_verification_status, '
            'approval_provenance, approval_verifier_receipt FROM events'
        )
        for row in rows:
            self.assertEqual(row, ('UNVERIFIED_REPORT', 'requested', 'NONE', None, None))
        active = self._query('SELECT summary FROM active_events')
        self.assertEqual(active, [('Updated policy draft',)])

    def test_jsonl_mem0_and_zep_formats(self):
        import json
        from importers import preview_import, apply_import_batch
        jsonl_path = self.root / 'records.jsonl'
        jsonl_path.write_text('\n'.join([
            json.dumps({'id': 'j1', 'summary': 'v1 spec', 'occurred_at': '2026-10-01T00:00:00Z'}),
            json.dumps({'id': 'j2', 'summary': 'v2 spec', 'occurred_at': '2026-10-02T00:00:00Z', 'supersedes': ['j1']}),
        ]) + '\n')
        res = apply_import_batch(self.db, jsonl_path, self.backups,
                                 org_id='org1', project_scope='proj1', fmt='jsonl', select_all=True)
        self.assertEqual((res['inserted'], res['supersessions_inserted']), (2, 1))

        mem0_path = self.root / 'mem0.json'
        mem0_path.write_text(json.dumps({'results': [{'id': 'm0-1', 'memory': 'Mem0 synthetic fact', 'created_at': '2026-10-03T00:00:00Z'}]}))
        p_m0 = preview_import(mem0_path, fmt='mem0')
        self.assertEqual(p_m0['item_count'], 1)
        self.assertEqual(p_m0['selections'][0]['source_system'], 'mem0')

        zep_path = self.root / 'zep.json'
        zep_path.write_text(json.dumps({'facts': [{'uuid': 'z-1', 'fact': 'Zep synthetic fact', 'valid_at': '2026-10-04T00:00:00Z'}]}))
        p_zep = preview_import(zep_path, fmt='zep')
        self.assertEqual(p_zep['item_count'], 1)
        self.assertEqual(p_zep['selections'][0]['source_system'], 'zep')


class ImportSecurityAndFailureTests(unittest.TestCase):
    def setUp(self):
        from store import MemoryStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'test.db'
        self.backups = self.root / 'backups'
        with MemoryStore(self.db):
            pass

    def test_expanded_secret_patterns_and_bidi_escape(self):
        from importers import preview_markdown
        # Synthetic placeholder strings matching secret formats (zero real credentials).
        sample = '\n'.join([
            'AWS: AKIAIOSFODNN7EXAMPLE',
            'Anthropic: sk-ant-api03-synthetic1234567890',
            'OpenAI: sk-synthetic1234567890abcdef',
            'GitHub: ghp_syntheticToken1234567890',
            'GitHubPAT: github_pat_synthetic1234567890abcdef',
            'JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSig123456',
            '-----BEGIN RSA PRIVATE KEY-----\nSYNTHETICKEYDATA\n-----END RSA PRIVATE KEY-----',
            'Bidi: \u202ereversed',
        ])
        p = self.root / 'secrets.md'
        p.write_text(sample)
        res = preview_markdown(p, secrets='redact')
        self.assertTrue(res['secrets_detected'])
        for leaked in ('AKIAIOSFODNN7EXAMPLE', 'sk-ant-api03', 'sk-synthetic', 'ghp_synthetic',
                       'github_pat_synthetic', 'eyJhbGci', 'SYNTHETICKEYDATA', '\u202e'):
            self.assertNotIn(leaked, res['content'])
        self.assertIn('\\u202e', res['content'])
        self.assertIsNone(preview_markdown(p, secrets='skip'))

    def test_rejects_duplicate_zip_basenames_before_apply(self):
        import zipfile
        from importers import preview_import
        dup = self.root / 'dup.zip'
        with zipfile.ZipFile(dup, 'w') as zf:
            zf.writestr('a/memories.json', '[]')
            zf.writestr('b/memories.json', '[]')
        with self.assertRaises(ValueError) as cm:
            preview_import(dup, fmt='claude-export')
        self.assertIn('duplicate', str(cm.exception))

    def test_rejects_zip_slip_and_zip_symlink(self):
        import zipfile
        from importers import preview_import
        bad_slip = self.root / 'slip.zip'
        with zipfile.ZipFile(bad_slip, 'w') as zf:
            zf.writestr('../escape.json', '{}')
        with self.assertRaises(ValueError):
            preview_import(bad_slip, fmt='claude-export')

        bad_sym = self.root / 'symlink.zip'
        with zipfile.ZipFile(bad_sym, 'w') as zf:
            info = zipfile.ZipInfo('memories.json')
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, '/etc/passwd')
        with self.assertRaises(ValueError):
            preview_import(bad_sym, fmt='claude-export')

    def test_rejects_corrupt_midas_sqlite_and_cyclic_revision_chains(self):
        import json
        from importers import preview_import, apply_import_batch
        corrupt = self.root / 'corrupt.sqlite3'
        corrupt.write_bytes(b'SQLite format 3\x00' + b'\xff' * 4096)
        with self.assertRaises(ValueError):
            preview_import(corrupt, fmt='midas')

        cyclic = self.root / 'cyclic.jsonl'
        cyclic.write_text('\n'.join([
            json.dumps({'id': 'c1', 'summary': 'one', 'supersedes': ['c2']}),
            json.dumps({'id': 'c2', 'summary': 'two', 'supersedes': ['c1']}),
        ]) + '\n')
        with self.assertRaises(ValueError):
            apply_import_batch(self.db, cyclic, self.backups,
                               org_id='org1', project_scope='proj1', fmt='jsonl', select_all=True)

    def test_rejects_symlink_inside_native_memory_directory(self):
        from importers import preview_import
        mem_dir = self.root / 'mem'
        mem_dir.mkdir()
        outside = self.root / 'outside.md'
        outside.write_text('outside')
        (mem_dir / 'link.md').symlink_to(outside)
        with self.assertRaises(ValueError):
            preview_import(mem_dir, fmt='claude-memory')


class ImportRollbackTests(unittest.TestCase):
    def setUp(self):
        from store import MemoryStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'test.db'
        self.backups = self.root / 'backups'
        with MemoryStore(self.db):
            pass
        self.source = self.root / 'note.md'
        self.source.write_text('synthetic imported note')

    def _cli(self, *args):
        import subprocess
        server = Path(__file__).resolve().parents[1] / 'singlestate' / 'server.py'
        return subprocess.run([sys.executable, str(server), 'import', *map(str, args)],
                              capture_output=True, text=True, timeout=20)

    def _count(self):
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def _apply(self):
        import json
        r = self._cli('apply', '--db', self.db, '--backup-dir', self.backups,
                      '--org', 'org1', '--scope', 'proj1', '--from', 'markdown', '--source', self.source, '--all')
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def _assert_refused_then_forced(self, backup_path, expect_after):
        refused = self._cli('rollback', '--db', self.db, '--backup', backup_path, '--apply')
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self._count(), expect_after)

    def test_rollback_fail_closed_when_sidecar_missing_or_malformed(self):
        import json
        out = self._apply()
        backup_path = out['backup']['backup_path']
        sidecar = Path(out['import_receipt_path'])
        prev = json.loads(self._cli('rollback', '--db', self.db, '--backup', backup_path).stdout)
        self.assertFalse(prev['later_writes_detected'])
        self.assertTrue(prev['receipt_verified'])
        for mutate in (lambda: sidecar.unlink(), lambda: sidecar.write_text('{not json'),
                       lambda: sidecar.write_text('{"applied_at": "x"}'), lambda: sidecar.write_text('[]')):
            mutate()
            prev = json.loads(self._cli('rollback', '--db', self.db, '--backup', backup_path).stdout)
            self.assertTrue(prev['later_writes_detected'])
            self.assertFalse(prev['receipt_verified'])
            self._assert_refused_then_forced(backup_path, 1)
        forced = self._cli('rollback', '--db', self.db, '--backup', backup_path,
                           '--apply', '--force-discard-later-writes')
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertEqual(self._count(), 0)

    def test_rollback_detects_edit_and_delete_of_imported_rows(self):
        import json, sqlite3
        from contextlib import closing
        for sql in ("UPDATE events SET summary = 'tampered'", "DELETE FROM events"):
            with self.subTest(sql=sql):
                out = self._apply()
                backup_path = out['backup']['backup_path']
                with closing(sqlite3.connect(self.db)) as c:
                    c.execute('DROP TRIGGER IF EXISTS events_no_update')
                    c.execute('DROP TRIGGER IF EXISTS events_no_delete')
                    for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
                        c.execute(f'DROP TRIGGER IF EXISTS "{name}"')
                    c.execute(sql)
                    c.commit()
                prev = json.loads(self._cli('rollback', '--db', self.db, '--backup', backup_path).stdout)
                self.assertTrue(prev['state_changed_since_import'])
                self.assertTrue(prev['later_writes_detected'])
                refused = self._cli('rollback', '--db', self.db, '--backup', backup_path, '--apply')
                self.assertNotEqual(refused.returncode, 0)
                forced = self._cli('rollback', '--db', self.db, '--backup', backup_path,
                                   '--apply', '--force-discard-later-writes')
                self.assertEqual(forced.returncode, 0, forced.stderr)

    def test_import_receipt_is_operation_receipt_and_events_are_requested(self):
        import json, sqlite3
        from contextlib import closing
        out = self._apply()
        receipt = json.loads(Path(out['import_receipt_path']).read_text())
        self.assertEqual(receipt['receipt_kind'], 'import_operation_receipt')
        self.assertEqual(receipt['source_work_completion'], 'not_asserted')
        with closing(sqlite3.connect(self.db)) as c:
            self.assertEqual(c.execute('SELECT DISTINCT execution_status, epistemic_status FROM events').fetchall(),
                             [('requested', 'UNVERIFIED_REPORT')])

    def test_rollback_preview_then_apply_restores_cleanly(self):
        import json
        applied = self._cli(
            'apply', '--db', self.db, '--backup-dir', self.backups,
            '--org', 'org1', '--scope', 'proj1', '--from', 'markdown', '--source', self.source, '--all',
        )
        self.assertEqual(applied.returncode, 0, applied.stderr)
        apply_data = json.loads(applied.stdout)
        backup_path = apply_data['backup']['backup_path']
        self.assertEqual(self._count(), 1)

        # Dry-run preview default does not modify DB
        prev = self._cli('rollback', '--db', self.db, '--backup', backup_path)
        self.assertEqual(prev.returncode, 0, prev.stderr)
        prev_data = json.loads(prev.stdout)
        self.assertTrue(prev_data['dry_run'])
        self.assertFalse(prev_data['applied'])
        self.assertFalse(prev_data['later_writes_detected'])
        self.assertEqual(prev_data['events_to_remove'], 1)
        self.assertEqual(self._count(), 1)

        # Apply rollback restores pre-import state and preserves pre-rollback DB
        rb = self._cli('rollback', '--db', self.db, '--backup', backup_path, '--apply')
        self.assertEqual(rb.returncode, 0, rb.stderr)
        rb_data = json.loads(rb.stdout)
        self.assertTrue(rb_data['applied'])
        self.assertTrue(rb_data['verified'])
        self.assertEqual(self._count(), 0)
        self.assertTrue(Path(rb_data['preserved_previous_db']).is_file())

    def test_rollback_blocks_later_writes_unless_forced(self):
        import json
        from store import MemoryStore
        applied = self._cli(
            'apply', '--db', self.db, '--backup-dir', self.backups,
            '--org', 'org1', '--scope', 'proj1', '--from', 'markdown', '--source', self.source, '--all',
        )
        self.assertEqual(applied.returncode, 0, applied.stderr)
        backup_path = json.loads(applied.stdout)['backup']['backup_path']

        # Simulate a later live write after the import
        with MemoryStore(self.db) as st:
            st.append_event({
                'org_id': 'org1', 'occurred_at': '2026-12-20T12:00:00Z', 'actor_id': 'agent-live',
                'runtime_id': 'agent-live', 'capture_mode': 'agent_explicit', 'channel': 'mcp',
                'event_type': 'decision', 'importance': 'operational',
                'epistemic_status': 'UNVERIFIED_REPORT', 'execution_status': 'requested',
                'project_scope': 'proj1', 'summary': 'Later live decision',
                'source_system': 'mcp', 'source_ref': 'live:1', 'correlation_id': 'live:1',
                'idempotency_key': 'live:1',
            })
        self.assertEqual(self._count(), 2)

        # Preview warns about later writes
        prev = self._cli('rollback', '--db', self.db, '--backup', backup_path)
        self.assertEqual(prev.returncode, 0, prev.stderr)
        prev_data = json.loads(prev.stdout)
        self.assertTrue(prev_data['later_writes_detected'])
        self.assertEqual(prev_data['later_writes_count'], 1)
        self.assertTrue(any('DISCARDED' in w for w in prev_data['warnings']))

        # --apply without --force-discard-later-writes is refused
        refused = self._cli('rollback', '--db', self.db, '--backup', backup_path, '--apply')
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self._count(), 2)

        # --apply with --force-discard-later-writes succeeds and preserves previous DB
        forced = self._cli('rollback', '--db', self.db, '--backup', backup_path,
                           '--apply', '--force-discard-later-writes')
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertEqual(self._count(), 0)

    def test_rollback_refuses_when_db_in_use_or_backup_tampered(self):
        import json
        import sqlite3
        from importers import rollback_import
        import memory_cli
        applied = self._cli(
            'apply', '--db', self.db, '--backup-dir', self.backups,
            '--org', 'org1', '--scope', 'proj1', '--from', 'markdown', '--source', self.source, '--all',
        )
        backup_path = Path(json.loads(applied.stdout)['backup']['backup_path'])

        # Open DB connection holding a shared/read lock (simulating running hub)
        holder = sqlite3.connect(str(self.db), isolation_level=None)
        try:
            holder.execute('BEGIN')
            holder.execute('SELECT COUNT(*) FROM events').fetchall()
            with self.assertRaises(memory_cli.CliError) as ctx:
                rollback_import(self.db, backup_path, apply=True)
            self.assertEqual(ctx.exception.error, 'TARGET_IN_USE')
        finally:
            holder.close()

        # Tampered backup refused
        with backup_path.open('ab') as fh:
            fh.write(b'corrupt')
        refused = self._cli('rollback', '--db', self.db, '--backup', backup_path, '--apply')
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self._count(), 1)


if __name__ == '__main__':
    unittest.main()
