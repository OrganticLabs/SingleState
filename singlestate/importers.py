"""Offline multi-format memory importer for SingleState (zero external dependencies).

Supports preview-first, selective, atomic offline imports from:
- ``markdown``: project context files (``CLAUDE.md``, ``AGENTS.md``, ``.cursorrules``, ``*.md``)
- ``claude-memory``: Claude Code native memory markdown files/directories
- ``codex-memory``: Codex native memory markdown files/directories
- ``midas``: Midas JSON exports (``midas_export: 1``) and read-only Midas SQLite DBs (preserving revision chains)
- ``claude-export``: Claude official export ZIP (``memories.json`` + ``projects.json``; excludes raw chat history)
- ``chatgpt-memory``: guided ChatGPT Saved Memories markdown/text file (official ZIP has no Saved Memories)
- ``chatgpt-chats``: opt-in selective ChatGPT ``conversations.json`` excerpts (labeled ``import.chat_excerpt``)
- ``gemini-memory``: guided Gemini Saved Info markdown/text file (Google Takeout has no Saved Info/Gems)
- ``singlestate``: portable ``singlestate-export/v1`` JSON bundles or JSONL directories (preserving DAG supersessions)
- ``jsonl``: generic portable JSONL / JSON arrays (with optional revision links)
- ``mem0``: Mem0 JSON exports
- ``zep``: Zep JSON exports

Security invariants:
- Preview-only by default; zero writes without explicit apply + verified pre-import backup.
- Zero auto-elevation: all imported records are stored as ``UNVERIFIED_REPORT`` / ``requested`` (an import never implies source work completed)
  with ``approval_verification_status = NONE`` and no approval provenance/receipts.
- Symlink-safe file traversal (``O_NOFOLLOW`` + ``dir_fd``), zip-slip/zip-bomb guards, size caps.
- Secret redaction or skipping (``--secrets redact|skip``) and terminal/bidi control-char escaping.
- Deterministic idempotency keys and atomic SQLite transactions.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import unicodedata
import urllib.parse
import zipfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Redaction is best effort, not a guarantee that all secrets are detectable.
_SECRET_PATTERNS = (
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----'),
    re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    re.compile(r'\bsk-ant-[A-Za-z0-9_-]{8,}'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{16,}'),
    re.compile(r'\b(?:ss|mhk|pk|sk|ghp|gho|ghu|ghs|ghr|xox[abprs])_[A-Za-z0-9_-]{8,}'),
    re.compile(r'\bsk-[A-Za-z0-9_-]{16,}'),
    re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
    re.compile(r'(?i)\b(?:token|api[_-]?key|secret|password|passwd|access[_-]?key)\s*[=:]\s*\S+'),
)

_MAX_BYTES = 1024 * 1024          # 1 MiB for text / markdown / json
_MAX_SQLITE_BYTES = 16 * 1024 * 1024  # 16 MiB for read-only Midas SQLite
_MAX_ZIP_BYTES = 16 * 1024 * 1024     # 16 MiB per zip file / entry
_MAX_ITEMS = 5000
_MAX_CHAT_EXCERPT_CHARS = 4000

SUPPORTED_FORMATS = (
    'markdown',
    'claude-memory',
    'codex-memory',
    'midas',
    'claude-export',
    'chatgpt-memory',
    'chatgpt-chats',
    'gemini-memory',
    'singlestate',
    'jsonl',
    'mem0',
    'zep',
)


# --------------------------------------------------------------------------- safe filesystem & sanitization


_DARWIN_OS_ROOT_SYMLINKS = {"var": "private/var", "tmp": "private/tmp", "etc": "private/etc"}


def _normalize_darwin_os_root(abs_path: Path) -> Path:
    """On macOS, rewrite built-in OS root symlinks (/var, /tmp, /etc -> /private/*) before O_NOFOLLOW checks."""
    if sys.platform != "darwin":
        return abs_path
    parts = abs_path.parts
    if len(parts) >= 2 and parts[0] == "/" and parts[1] in _DARWIN_OS_ROOT_SYMLINKS:
        root_link = Path("/", parts[1])
        expected_target = Path("/", _DARWIN_OS_ROOT_SYMLINKS[parts[1]])
        try:
            if root_link.is_symlink() and os.path.realpath(root_link) == str(expected_target):
                return expected_target.joinpath(*parts[2:])
        except OSError:
            pass
    return abs_path


def _open_no_symlinks_dir(path: Path) -> int:
    """Open an existing directory refusing symlinks in every path component."""
    if not hasattr(os, 'O_NOFOLLOW') or os.open not in os.supports_dir_fd:
        raise RuntimeError('safe source traversal is unavailable on this platform')
    abs_path = _normalize_darwin_os_root(Path(os.path.abspath(path)))
    if not abs_path.anchor:
        raise ValueError('absolute path anchor required')
    directory = os.open(abs_path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in abs_path.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except OSError as exc:
        os.close(directory)
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError('symlink or non-directory source path is not allowed') from exc
        raise


def _safe_open_regular_fd(path: Path) -> int:
    """Open a regular file refusing symlinks in every path component and on the leaf."""
    if not hasattr(os, 'O_NOFOLLOW') or os.open not in os.supports_dir_fd:
        raise RuntimeError('safe source traversal is unavailable on this platform')
    abs_path = _normalize_darwin_os_root(Path(os.path.abspath(path)))
    if len(abs_path.parts) < 2:
        raise ValueError('source must be a regular file')
    directory = os.open(abs_path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in abs_path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(abs_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError('symlink or non-directory source path is not allowed') from exc
        raise
    finally:
        os.close(directory)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError('source must be a regular file')
    return fd


def _safe_read_bytes(path: Path, *, max_bytes: int = _MAX_BYTES) -> bytes:
    """Read a regular file safely without following symlinks, enforcing a byte cap."""
    fd = _safe_open_regular_fd(path)
    with os.fdopen(fd, 'rb') as source:
        raw = source.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError('source too large')
    return raw


def _safe_list_markdown_dir(root: Path, *, skip_rollouts: bool = True) -> list[Path]:
    """Walk a directory safely without following symlinks, returning sorted regular .md files."""
    abs_root = Path(os.path.abspath(root))
    # Validate root itself has no symlinks anywhere in its ancestry.
    root_fd = _open_no_symlinks_dir(abs_root)
    os.close(root_fd)

    found: list[Path] = []

    def _walk(cur: Path, depth: int) -> None:
        if depth > 6:
            return
        dir_fd = _open_no_symlinks_dir(cur)
        try:
            entries = sorted(os.listdir(dir_fd))
        finally:
            os.close(dir_fd)
        for name in entries:
            if name.startswith('.'):
                continue
            if skip_rollouts and name.lower() in ('rollouts', 'sessions', 'logs'):
                continue
            child = cur / name
            st = os.lstat(child)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f'symlink not allowed in source directory: {child}')
            if stat.S_ISDIR(st.st_mode):
                _walk(child, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                if child.suffix.lower() == '.md' or child.name == '.cursorrules':
                    found.append(child)
            else:
                raise ValueError(f'non-regular file not allowed in source directory: {child}')

    _walk(abs_root, 0)
    return found


def _safe_read_zip_entries(path: Path, wanted_names: set[str]) -> tuple[dict[str, bytes], list[str]]:
    """Safely read selected entries from a ZIP archive with zip-slip, symlink, and size guards."""
    raw = _safe_read_bytes(path, max_bytes=_MAX_ZIP_BYTES)
    import io
    extracted: dict[str, bytes] = {}
    ignored: list[str] = []
    seen_wanted: set[str] = set()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), 'r')
    except zipfile.BadZipFile as exc:
        raise ValueError(f'invalid zip archive: {exc}') from exc
    with zf:
        for info in zf.infolist():
            name = info.filename
            # Reject zip-slip traversal or absolute paths.
            norm = name.replace('\\', '/')
            if norm.startswith('/') or '..' in norm.split('/'):
                raise ValueError(f'unsafe path in zip archive: {name!r}')
            # Reject symlinks stored in zip archives.
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError(f'symlink entry not allowed in zip archive: {name!r}')
            if info.is_dir():
                continue
            base = Path(norm).name
            if base not in wanted_names:
                ignored.append(norm)
                continue
            if base in seen_wanted:
                raise ValueError(f'duplicate wanted basename in zip archive: {base!r} (ambiguous; rejected before apply)')
            seen_wanted.add(base)
            if info.file_size > _MAX_ZIP_BYTES:
                raise ValueError(f'zip entry too large: {name!r}')
            with zf.open(info, 'r') as member:
                data = member.read(_MAX_ZIP_BYTES + 1)
            if len(data) > _MAX_ZIP_BYTES:
                raise ValueError(f'zip entry exceeded size limit: {name!r}')
            extracted[base] = data
    return extracted, sorted(ignored)


def _sanitize_text(text: str, *, secrets: str = 'redact') -> tuple[str | None, bool]:
    """Redact or skip secrets and escape terminal/bidi control characters."""
    if secrets not in ('redact', 'skip'):
        raise ValueError('invalid secrets policy')
    found = any(p.search(text) for p in _SECRET_PATTERNS)
    if found and secrets == 'skip':
        return None, True
    cleaned = text
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub('[REDACTED]', cleaned)
    # Escape control characters, including ESC and bidi control characters, so
    # displaying the preview cannot inject terminal commands or change ordering.
    cleaned = ''.join(
        c if c in '\n\t' or unicodedata.category(c) not in ('Cc', 'Cf')
        else f'\\u{ord(c):04x}'
        for c in cleaned
    )
    return cleaned, found


def _normalize_timestamp(value: Any) -> str | None:
    """Normalize an ISO-8601 / RFC3339 string or Unix epoch to RFC3339 UTC, or None if invalid."""
    if value is None or value == '':
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if ts > 1e12:  # milliseconds
            ts /= 1000.0
        if ts < 0 or ts > 4102444800:  # 1970..2100 sanity range
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        # Numeric string epoch
        if re.fullmatch(r'\d+(?:\.\d+)?', s):
            return _normalize_timestamp(float(s))
        if s.endswith('Z') or s.endswith('z'):
            s = s[:-1] + '+00:00'
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec='microseconds').replace('+00:00', 'Z')
    return None


def _extract_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse simple YAML-like frontmatter (--- ... ---) without external deps."""
    if not text.startswith('---\n') and not text.startswith('---\r\n'):
        return {}, text
    lines = text.splitlines()
    end_idx = None
    for idx in range(1, min(len(lines), 60)):
        if lines[idx].strip() == '---':
            end_idx = idx
            break
    if end_idx is None:
        return {}, text
    meta: dict[str, str] = {}
    for line in lines[1:end_idx]:
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip().lower()
            v = v.strip().strip('"').strip("'")
            if k:
                meta[k] = v
    body = '\n'.join(lines[end_idx + 1:]).lstrip('\n')
    return meta, body


def _make_selection(
    *,
    fmt: str,
    source_system: str,
    source_ref: str,
    raw_identity_bytes: bytes,
    raw_content: str,
    secrets: str = 'redact',
    occurred_at: str | None = None,
    item_id: str | None = None,
    parent_item_ids: list[str] | None = None,
    event_type: str = 'imported_memory',
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build a sanitized, deterministic preview selection record (or None if skipped)."""
    cleaned, found = _sanitize_text(raw_content, secrets=secrets)
    if cleaned is None:
        return None
    if not cleaned.strip():
        return None
    selection_id = hashlib.sha256(raw_identity_bytes).hexdigest()
    rec: dict[str, Any] = {
        'selection_id': selection_id,
        'format': fmt,
        'source_system': source_system,
        'source_ref': source_ref,
        'event_type': event_type,
        'content': cleaned,
        'secrets_detected': found,
        'occurred_at': occurred_at,
        'item_id': item_id or selection_id[:16],
        'parent_item_ids': list(dict.fromkeys(parent_item_ids or [])),
    }
    if metadata:
        rec['metadata'] = metadata
    return rec


# --------------------------------------------------------------------------- format parsers


def preview_markdown(path: Path, *, secrets: str = 'redact') -> dict | None:
    """Read a single synthetic Markdown file for an offline preview.

    Source paths with symlinks in any component are rejected. Content is never
    written. Caller must still treat both preview and original source as sensitive.
    """
    if secrets not in ('redact', 'skip'):
        raise ValueError('invalid secrets policy')
    abs_path = Path(os.path.abspath(path))
    if abs_path.suffix.lower() != '.md' and abs_path.name != '.cursorrules':
        raise ValueError('expected Markdown or .cursorrules')
    raw = _safe_read_bytes(abs_path, max_bytes=_MAX_BYTES)
    text = raw.decode('utf-8')
    cleaned, found = _sanitize_text(text, secrets=secrets)
    if cleaned is None:
        return None
    meta, _ = _extract_frontmatter(text)
    occurred_at = _normalize_timestamp(meta.get('updated_at') or meta.get('date') or meta.get('created_at'))
    selection_id = hashlib.sha256(b'markdown\0' + os.fsencode(abs_path) + b'\0' + raw).hexdigest()
    rec = {
        'selection_id': selection_id,
        'format': 'markdown',
        'source_system': 'markdown',
        'source_ref': str(abs_path),
        'event_type': 'imported_memory',
        'content': cleaned,
        'secrets_detected': found,
        'occurred_at': occurred_at,
        'item_id': selection_id[:16],
        'parent_item_ids': [],
    }
    return rec


def _preview_guided_markdown(path: Path, *, fmt: str, source_system: str, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    if abs_path.suffix.lower() not in ('.md', '.txt'):
        raise ValueError(f'expected .md or .txt file for {fmt}')
    raw = _safe_read_bytes(abs_path, max_bytes=_MAX_BYTES)
    text = raw.decode('utf-8')
    meta, _ = _extract_frontmatter(text)
    occurred_at = _normalize_timestamp(meta.get('updated_at') or meta.get('date') or meta.get('created_at'))
    rec = _make_selection(
        fmt=fmt,
        source_system=source_system,
        source_ref=str(abs_path),
        raw_identity_bytes=fmt.encode() + b'\0' + os.fsencode(abs_path) + b'\0' + raw,
        raw_content=text,
        secrets=secrets,
        occurred_at=occurred_at,
    )
    warnings = []
    if fmt == 'chatgpt-memory':
        warnings.append('Guided Saved Memories file import: official ChatGPT ZIP exports do not contain Saved Memories.')
    elif fmt == 'gemini-memory':
        warnings.append('Guided Saved Info file import: Google Takeout exports do not contain Gemini Saved Info or Gems.')
    return ([rec] if rec else []), warnings, (1 if rec is None and text.strip() else 0)


def _preview_native_memory(path: Path, *, fmt: str, source_system: str, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    st = os.lstat(abs_path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError('symlink source path is not allowed')
    if stat.S_ISDIR(st.st_mode):
        files = _safe_list_markdown_dir(abs_path, skip_rollouts=True)
    elif stat.S_ISREG(st.st_mode):
        if abs_path.suffix.lower() != '.md' and abs_path.name != '.cursorrules':
            raise ValueError(f'expected Markdown file or directory for {fmt}')
        files = [abs_path]
    else:
        raise ValueError('source must be a regular file or directory')

    items: list[dict] = []
    skipped = 0
    for fpath in files:
        raw = _safe_read_bytes(fpath, max_bytes=_MAX_BYTES)
        text = raw.decode('utf-8')
        meta, body = _extract_frontmatter(text)
        occurred_at = _normalize_timestamp(meta.get('updated_at') or meta.get('date') or meta.get('created_at'))
        header_parts = [p for p in (meta.get('name'), meta.get('type'), meta.get('description')) if p]
        content = f"[{' | '.join(header_parts)}]\n{body}" if header_parts else text
        rec = _make_selection(
            fmt=fmt,
            source_system=source_system,
            source_ref=str(fpath),
            raw_identity_bytes=fmt.encode() + b'\0' + os.fsencode(fpath) + b'\0' + raw,
            raw_content=content,
            secrets=secrets,
            occurred_at=occurred_at,
            metadata=meta or None,
        )
        if rec is None:
            if text.strip():
                skipped += 1
        else:
            items.append(rec)
    return items, [], skipped


def _resolve_midas_records(raw_records: list[dict[str, Any]], *, abs_path: Path, source_system: str,
                           secrets: str) -> tuple[list[dict], list[str], int]:
    # First pass: collect superseded_by -> parent_item_ids reverse mapping.
    reverse_parents: dict[str, list[str]] = {}
    warnings: list[str] = []
    downgraded_count = 0

    for idx, entry in enumerate(raw_records):
        if not isinstance(entry, dict):
            raise ValueError(f'malformed Midas record at index {idx}')
        item_id = str(entry.get('id') or entry.get('memory_id') or f'row-{idx}')
        sup_by = entry.get('superseded_by')
        if sup_by:
            reverse_parents.setdefault(str(sup_by), []).append(item_id)

    items: list[dict] = []
    skipped = 0
    for idx, entry in enumerate(raw_records):
        item_id = str(entry.get('id') or entry.get('memory_id') or f'row-{idx}')
        text = entry.get('content') or entry.get('summary') or entry.get('text') or ''
        if not isinstance(text, str) or not text.strip():
            continue
        prov = str(entry.get('provenance') or '').strip().lower()
        if prov in ('user_confirmation', 'confirmed', 'verified', 'executive_approved'):
            downgraded_count += 1
        parents: list[str] = []
        raw_sup = entry.get('supersedes') or entry.get('parent_id') or entry.get('parent_event_id')
        if isinstance(raw_sup, str) and raw_sup.strip():
            parents.append(raw_sup.strip())
        elif isinstance(raw_sup, list):
            parents.extend(str(p).strip() for p in raw_sup if str(p).strip())
        parents.extend(reverse_parents.get(item_id, []))
        occurred_at = _normalize_timestamp(
            entry.get('created_at') or entry.get('occurred_at') or entry.get('timestamp') or entry.get('updated_at')
        )
        canonical = json.dumps({'id': item_id, 'content': text, 'parents': sorted(set(parents))}, sort_keys=True)
        rec = _make_selection(
            fmt='midas',
            source_system=source_system,
            source_ref=f'{abs_path}#{item_id}',
            raw_identity_bytes=source_system.encode() + b'\0' + os.fsencode(abs_path) + b'\0' + canonical.encode(),
            raw_content=text,
            secrets=secrets,
            occurred_at=occurred_at,
            item_id=item_id,
            parent_item_ids=parents,
        )
        if rec is None:
            skipped += 1
        else:
            items.append(rec)

    if downgraded_count:
        warnings.append(
            f'Downgraded {downgraded_count} Midas record(s) with elevated provenance to UNVERIFIED_REPORT.'
        )
    return items, warnings, skipped


def _preview_midas(path: Path, *, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    suffix = abs_path.suffix.lower()
    if suffix in ('.sqlite', '.sqlite3', '.db'):
        # Validate no symlinks & size cap before opening read-only immutable SQLite.
        fd = _safe_open_regular_fd(abs_path)
        try:
            size = os.fstat(fd).st_size
            header = os.read(fd, 16)
        finally:
            os.close(fd)
        if size > _MAX_SQLITE_BYTES:
            raise ValueError('Midas SQLite database exceeds size limit')
        if not header.startswith(b'SQLite format 3\x00'):
            raise ValueError('source is not a valid SQLite database')
        uri = f'file:{urllib.parse.quote(str(abs_path))}?mode=ro&immutable=1'
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            try:
                qc = conn.execute('PRAGMA quick_check').fetchall()
            except sqlite3.DatabaseError as exc:
                raise ValueError(f'Midas SQLite database failed integrity check: {exc}') from exc
            if [r[0] for r in qc] != ['ok']:
                raise ValueError('Midas SQLite database failed integrity check')
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'memories' not in tables:
                raise ValueError('Midas SQLite database missing memories table')
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute(f'SELECT * FROM memories LIMIT {_MAX_ITEMS + 1}').fetchall()]
            if len(rows) > _MAX_ITEMS:
                raise ValueError(f'source exceeds maximum item limit ({_MAX_ITEMS})')
        finally:
            conn.close()
        return _resolve_midas_records(rows, abs_path=abs_path, source_system='midas_sqlite', secrets=secrets)

    if suffix == '.json':
        raw = _safe_read_bytes(abs_path, max_bytes=_MAX_BYTES)
        try:
            payload = json.loads(raw.decode('utf-8'))
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid Midas JSON: {exc}') from exc
        if isinstance(payload, dict) and isinstance(payload.get('memories'), list):
            records = payload['memories']
        elif isinstance(payload, list):
            records = payload
        else:
            raise ValueError('expected Midas JSON export with "memories" list')
        if len(records) > _MAX_ITEMS:
            raise ValueError(f'source exceeds maximum item limit ({_MAX_ITEMS})')
        return _resolve_midas_records(records, abs_path=abs_path, source_system='midas_json', secrets=secrets)

    raise ValueError('expected Midas .json or .sqlite3/.db source')


def _preview_claude_export(path: Path, *, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    warnings: list[str] = []
    raw_files: dict[str, bytes] = {}
    if abs_path.suffix.lower() == '.zip':
        raw_files, ignored = _safe_read_zip_entries(abs_path, {'memories.json', 'projects.json'})
        if any(Path(name).name == 'conversations.json' for name in ignored):
            warnings.append('Excluded raw conversations.json chat history (only memories.json and projects.json imported).')
        if not raw_files:
            raise ValueError('Claude export zip contains neither memories.json nor projects.json')
    elif abs_path.suffix.lower() == '.json':
        raw_files[abs_path.name] = _safe_read_bytes(abs_path, max_bytes=_MAX_BYTES)
    else:
        raise ValueError('expected Claude export .zip or memories.json/projects.json')

    items: list[dict] = []
    skipped = 0

    for fname, raw in sorted(raw_files.items()):
        try:
            data = json.loads(raw.decode('utf-8'))
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid JSON in {fname}: {exc}') from exc

        if fname == 'memories.json' or (isinstance(data, list) and data and isinstance(data[0], dict)
                                        and ('conversations_memory' in data[0] or 'project_memories' in data[0])):
            entries = data if isinstance(data, list) else [data]
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                conv_mem = entry.get('conversations_memory')
                if isinstance(conv_mem, str) and conv_mem.strip():
                    item_id = f'memories:{idx}:conversations_memory'
                    rec = _make_selection(
                        fmt='claude-export',
                        source_system='claude_export',
                        source_ref=f'{abs_path}#{fname}:{item_id}',
                        raw_identity_bytes=b'claude-export\0' + os.fsencode(abs_path) + b'\0' + item_id.encode() + b'\0' + conv_mem.encode(),
                        raw_content=conv_mem,
                        secrets=secrets,
                        occurred_at=_normalize_timestamp(entry.get('updated_at') or entry.get('created_at')),
                        item_id=item_id,
                    )
                    if rec is None:
                        skipped += 1
                    else:
                        items.append(rec)
                proj_mems = entry.get('project_memories')
                if isinstance(proj_mems, dict):
                    for proj_id, ptext in sorted(proj_mems.items()):
                        if isinstance(ptext, str) and ptext.strip():
                            item_id = f'memories:{idx}:project:{proj_id}'
                            rec = _make_selection(
                                fmt='claude-export',
                                source_system='claude_export',
                                source_ref=f'{abs_path}#{fname}:{item_id}',
                                raw_identity_bytes=b'claude-export\0' + os.fsencode(abs_path) + b'\0' + item_id.encode() + b'\0' + ptext.encode(),
                                raw_content=ptext,
                                secrets=secrets,
                                occurred_at=_normalize_timestamp(entry.get('updated_at') or entry.get('created_at')),
                                item_id=item_id,
                            )
                            if rec is None:
                                skipped += 1
                            else:
                                items.append(rec)
                # Also support flat list of {id, content/memory/text}
                direct = entry.get('memory') or entry.get('content') or entry.get('text')
                if isinstance(direct, str) and direct.strip():
                    item_id = f"memories:{entry.get('uuid') or entry.get('id') or idx}"
                    rec = _make_selection(
                        fmt='claude-export',
                        source_system='claude_export',
                        source_ref=f'{abs_path}#{fname}:{item_id}',
                        raw_identity_bytes=b'claude-export\0' + os.fsencode(abs_path) + b'\0' + item_id.encode() + b'\0' + direct.encode(),
                        raw_content=direct,
                        secrets=secrets,
                        occurred_at=_normalize_timestamp(entry.get('updated_at') or entry.get('created_at')),
                        item_id=item_id,
                    )
                    if rec is None:
                        skipped += 1
                    else:
                        items.append(rec)
        else:
            # projects.json
            projects = data if isinstance(data, list) else data.get('projects', [])
            if not isinstance(projects, list):
                raise ValueError('invalid Claude projects.json structure')
            for idx, proj in enumerate(projects):
                if not isinstance(proj, dict):
                    continue
                proj_id = str(proj.get('uuid') or proj.get('id') or idx)
                name = str(proj.get('name') or f'project-{idx}')
                parts = []
                if proj.get('description'):
                    parts.append(f"Description: {proj['description']}")
                if proj.get('prompt_template'):
                    parts.append(f"Instructions:\n{proj['prompt_template']}")
                for d_idx, doc in enumerate(proj.get('docs') or []):
                    if isinstance(doc, dict) and doc.get('content'):
                        dname = doc.get('filename') or f'doc-{d_idx}'
                        parts.append(f"Doc ({dname}):\n{doc['content']}")
                if not parts:
                    continue
                body = f"[Claude Project: {name}]\n" + '\n\n'.join(parts)
                item_id = f'project:{proj_id}'
                rec = _make_selection(
                    fmt='claude-export',
                    source_system='claude_export',
                    source_ref=f'{abs_path}#{fname}:{item_id}',
                    raw_identity_bytes=b'claude-export\0' + os.fsencode(abs_path) + b'\0' + item_id.encode() + b'\0' + body.encode(),
                    raw_content=body,
                    secrets=secrets,
                    occurred_at=_normalize_timestamp(proj.get('updated_at') or proj.get('created_at')),
                    item_id=item_id,
                )
                if rec is None:
                    skipped += 1
                else:
                    items.append(rec)

    return items, warnings, skipped


def _extract_chatgpt_thread_text(conv: dict[str, Any]) -> tuple[str, int]:
    """Traverse ChatGPT DAG mapping linearly from root/current_node to build a concise excerpt."""
    mapping = conv.get('mapping')
    if not isinstance(mapping, dict):
        return '', 0
    # Walk backwards from current_node if available to follow the active branch.
    ordered_nodes: list[dict[str, Any]] = []
    cur = conv.get('current_node')
    visited: set[str] = set()
    if isinstance(cur, str) and cur in mapping:
        while cur and cur in mapping and cur not in visited:
            visited.add(cur)
            ordered_nodes.append(mapping[cur])
            cur = mapping[cur].get('parent')
        ordered_nodes.reverse()
    else:
        ordered_nodes = list(mapping.values())

    lines: list[str] = []
    msg_count = 0
    for node in ordered_nodes:
        if not isinstance(node, dict):
            continue
        msg = node.get('message')
        if not isinstance(msg, dict):
            continue
        role = (msg.get('author') or {}).get('role') or 'unknown'
        if role not in ('user', 'assistant'):
            continue
        content_obj = msg.get('content') or {}
        parts = content_obj.get('parts') if isinstance(content_obj, dict) else None
        if not isinstance(parts, list):
            continue
        text = '\n'.join(p for p in parts if isinstance(p, str) and p.strip()).strip()
        if not text:
            continue
        msg_count += 1
        lines.append(f'{role}: {text}')
    joined = '\n'.join(lines)
    if len(joined) > _MAX_CHAT_EXCERPT_CHARS:
        joined = joined[:_MAX_CHAT_EXCERPT_CHARS] + '\n...[truncated]'
    return joined, msg_count


def _preview_chatgpt_chats(path: Path, *, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    if abs_path.suffix.lower() == '.zip':
        extracted, _ = _safe_read_zip_entries(abs_path, {'conversations.json'})
        if 'conversations.json' not in extracted:
            raise ValueError('ChatGPT export zip does not contain conversations.json')
        raw = extracted['conversations.json']
    elif abs_path.suffix.lower() == '.json':
        raw = _safe_read_bytes(abs_path, max_bytes=_MAX_ZIP_BYTES)
    else:
        raise ValueError('expected ChatGPT export .zip or conversations.json')

    try:
        conversations = json.loads(raw.decode('utf-8'))
    except json.JSONDecodeError as exc:
        raise ValueError(f'invalid ChatGPT conversations.json: {exc}') from exc
    if not isinstance(conversations, list):
        raise ValueError('expected list of conversations in ChatGPT export')
    if len(conversations) > _MAX_ITEMS:
        raise ValueError(f'source exceeds maximum item limit ({_MAX_ITEMS})')

    warnings = [
        'ChatGPT official exports contain raw chat transcripts, NOT Saved Memories. '
        'Selected threads are imported as opt-in chat excerpts (event_type=import.chat_excerpt).'
    ]
    items: list[dict] = []
    skipped = 0
    for idx, conv in enumerate(conversations):
        if not isinstance(conv, dict):
            continue
        conv_id = str(conv.get('id') or conv.get('conversation_id') or f'thread-{idx}')
        title = str(conv.get('title') or f'Untitled thread {idx}')
        excerpt, msg_count = _extract_chatgpt_thread_text(conv)
        if not excerpt:
            continue
        occurred_at = _normalize_timestamp(conv.get('update_time') or conv.get('create_time'))
        body = f'[ChatGPT Thread: {title} ({msg_count} messages)]\n{excerpt}'
        rec = _make_selection(
            fmt='chatgpt-chats',
            source_system='chatgpt_chats',
            source_ref=f'{abs_path}#conversation:{conv_id}',
            raw_identity_bytes=b'chatgpt-chats\0' + os.fsencode(abs_path) + b'\0' + conv_id.encode() + b'\0' + body.encode(),
            raw_content=body,
            secrets=secrets,
            occurred_at=occurred_at,
            item_id=conv_id,
            event_type='import.chat_excerpt',
            metadata={'title': title, 'message_count': msg_count},
        )
        if rec is None:
            skipped += 1
        else:
            items.append(rec)
    return items, warnings, skipped


def _preview_singlestate_export(path: Path, *, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    st = os.lstat(abs_path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError('symlink source path is not allowed')

    events_text = ''
    edges_text = ''
    if stat.S_ISDIR(st.st_mode):
        dir_fd = _open_no_symlinks_dir(abs_path)
        os.close(dir_fd)
        events_path = abs_path / 'events.jsonl'
        edges_path = abs_path / 'event_supersessions.jsonl'
        events_text = _safe_read_bytes(events_path, max_bytes=_MAX_ZIP_BYTES).decode('utf-8')
        if edges_path.exists():
            edges_text = _safe_read_bytes(edges_path, max_bytes=_MAX_BYTES).decode('utf-8')
    elif stat.S_ISREG(st.st_mode) and abs_path.suffix.lower() == '.json':
        raw = _safe_read_bytes(abs_path, max_bytes=_MAX_ZIP_BYTES)
        try:
            bundle = json.loads(raw.decode('utf-8'))
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid SingleState export JSON: {exc}') from exc
        if not isinstance(bundle, dict) or bundle.get('format') != 'singlestate-export/v1':
            raise ValueError('expected singlestate-export/v1 bundle')
        files = bundle.get('files') or {}
        if not isinstance(files, dict) or 'events.jsonl' not in files:
            raise ValueError('singlestate-export/v1 missing files.events.jsonl')
        events_text = str(files.get('events.jsonl') or '')
        edges_text = str(files.get('event_supersessions.jsonl') or '')
    else:
        raise ValueError('expected singlestate-export/v1 .json bundle or directory with events.jsonl')

    parents_by_child: dict[str, list[str]] = {}
    for line in edges_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            edge = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid supersession JSONL: {exc}') from exc
        child_id = str(edge.get('child_event_id') or '').strip()
        parent_id = str(edge.get('parent_event_id') or '').strip()
        if child_id and parent_id:
            parents_by_child.setdefault(child_id, []).append(parent_id)

    items: list[dict] = []
    skipped = 0
    downgraded = 0
    lines = [ln.strip() for ln in events_text.splitlines() if ln.strip()]
    if len(lines) > _MAX_ITEMS:
        raise ValueError(f'source exceeds maximum item limit ({_MAX_ITEMS})')

    for idx, line in enumerate(lines):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid event JSONL at line {idx + 1}: {exc}') from exc
        if not isinstance(ev, dict):
            raise ValueError(f'expected JSON object at line {idx + 1}')
        item_id = str(ev.get('event_id') or f'event-{idx}')
        summary = ev.get('summary')
        if not isinstance(summary, str) or not summary.strip():
            continue
        if (ev.get('epistemic_status') not in (None, 'UNVERIFIED_REPORT')
                or ev.get('execution_status') not in (None, 'completed_unverified', 'requested')
                or ev.get('approval_verification_status') not in (None, 'NONE')):
            downgraded += 1
        occurred_at = _normalize_timestamp(ev.get('occurred_at'))
        parents = parents_by_child.get(item_id, [])
        canonical = json.dumps({'id': item_id, 'summary': summary, 'parents': sorted(set(parents))}, sort_keys=True)
        rec = _make_selection(
            fmt='singlestate',
            source_system='singlestate_export',
            source_ref=f'{abs_path}#{item_id}',
            raw_identity_bytes=b'singlestate\0' + os.fsencode(abs_path) + b'\0' + canonical.encode(),
            raw_content=summary,
            secrets=secrets,
            occurred_at=occurred_at,
            item_id=item_id,
            parent_item_ids=parents,
        )
        if rec is None:
            skipped += 1
        else:
            items.append(rec)

    warnings = []
    if downgraded:
        warnings.append(
            f'Downgraded {downgraded} exported event(s) with elevated trust/approval fields to UNVERIFIED_REPORT.'
        )
    return items, warnings, skipped


def _preview_structured_json_or_jsonl(path: Path, *, fmt: str, secrets: str) -> tuple[list[dict], list[str], int]:
    abs_path = Path(os.path.abspath(path))
    suffix = abs_path.suffix.lower()
    if suffix not in ('.jsonl', '.ndjson', '.json'):
        raise ValueError(f'expected .jsonl or .json source for {fmt}')
    raw = _safe_read_bytes(abs_path, max_bytes=_MAX_BYTES)
    text = raw.decode('utf-8')

    records: list[dict[str, Any]] = []
    if suffix in ('.jsonl', '.ndjson'):
        for idx, line in enumerate(text.splitlines()):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                raise ValueError(f'invalid JSONL at line {idx + 1}: {exc}') from exc
            if not isinstance(obj, dict):
                raise ValueError(f'expected JSON object at line {idx + 1}')
            records.append(obj)
    else:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f'invalid JSON: {exc}') from exc
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict):
            for key in ('results', 'memories', 'facts', 'items', 'events', 'records'):
                if isinstance(payload.get(key), list):
                    records = payload[key]
                    break
            else:
                raise ValueError(f'unsupported JSON structure for {fmt}')
        else:
            raise ValueError(f'unsupported JSON root for {fmt}')

    if len(records) > _MAX_ITEMS:
        raise ValueError(f'source exceeds maximum item limit ({_MAX_ITEMS})')

    reverse_parents: dict[str, list[str]] = {}
    for idx, entry in enumerate(records):
        if not isinstance(entry, dict):
            raise ValueError(f'malformed record at index {idx}')
        item_id = str(entry.get('id') or entry.get('uuid') or entry.get('event_id') or f'row-{idx}')
        sup_by = entry.get('superseded_by')
        if sup_by:
            reverse_parents.setdefault(str(sup_by), []).append(item_id)

    items: list[dict] = []
    skipped = 0
    downgraded = 0
    for idx, entry in enumerate(records):
        item_id = str(entry.get('id') or entry.get('uuid') or entry.get('event_id') or f'row-{idx}')
        content = (
            entry.get('summary') or entry.get('content') or entry.get('memory')
            or entry.get('fact') or entry.get('text') or ''
        )
        if not isinstance(content, str) or not content.strip():
            continue
        if (entry.get('epistemic_status') not in (None, 'UNVERIFIED_REPORT')
                or entry.get('execution_status') not in (None, 'completed_unverified', 'requested')
                or entry.get('approval_verification_status') not in (None, 'NONE')
                or entry.get('approval_provenance') is not None):
            downgraded += 1
        parents: list[str] = []
        raw_sup = entry.get('supersedes') or entry.get('supersedes_event_ids') or entry.get('parent_id')
        if isinstance(raw_sup, str) and raw_sup.strip():
            parents.append(raw_sup.strip())
        elif isinstance(raw_sup, list):
            parents.extend(str(p).strip() for p in raw_sup if str(p).strip())
        parents.extend(reverse_parents.get(item_id, []))
        occurred_at = _normalize_timestamp(
            entry.get('occurred_at') or entry.get('created_at') or entry.get('valid_at')
            or entry.get('timestamp') or entry.get('updated_at')
        )
        canonical = json.dumps({'id': item_id, 'content': content, 'parents': sorted(set(parents))}, sort_keys=True)
        rec = _make_selection(
            fmt=fmt,
            source_system=fmt,
            source_ref=f'{abs_path}#{item_id}',
            raw_identity_bytes=fmt.encode() + b'\0' + os.fsencode(abs_path) + b'\0' + canonical.encode(),
            raw_content=content,
            secrets=secrets,
            occurred_at=occurred_at,
            item_id=item_id,
            parent_item_ids=parents,
        )
        if rec is None:
            skipped += 1
        else:
            items.append(rec)

    warnings = []
    if downgraded:
        warnings.append(
            f'Downgraded {downgraded} record(s) with claimed trust/approval fields to UNVERIFIED_REPORT.'
        )
    return items, warnings, skipped


def preview_import(source: Path, *, fmt: str = 'markdown', secrets: str = 'redact') -> dict[str, Any]:
    """Preview any supported offline import source without writing to any database."""
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(f'unsupported format {fmt!r}; expected one of {", ".join(SUPPORTED_FORMATS)}')
    if secrets not in ('redact', 'skip'):
        raise ValueError('invalid secrets policy')
    source = Path(source)
    if fmt == 'markdown':
        rec = preview_markdown(source, secrets=secrets)
        return {
            'operation': 'preview',
            'format': 'markdown',
            'source': str(Path(os.path.abspath(source))),
            'skipped': rec is None,
            'skipped_count': 1 if rec is None else 0,
            'selection': rec,
            'selections': [rec] if rec is not None else [],
            'item_count': 1 if rec is not None else 0,
            'secrets_detected_count': 1 if (rec and rec['secrets_detected']) or rec is None else 0,
            'warnings': [],
        }

    if fmt == 'claude-memory':
        items, warnings, skipped = _preview_native_memory(source, fmt=fmt, source_system='claude_memory', secrets=secrets)
    elif fmt == 'codex-memory':
        items, warnings, skipped = _preview_native_memory(source, fmt=fmt, source_system='codex_memory', secrets=secrets)
    elif fmt == 'midas':
        items, warnings, skipped = _preview_midas(source, secrets=secrets)
    elif fmt == 'claude-export':
        items, warnings, skipped = _preview_claude_export(source, secrets=secrets)
    elif fmt == 'chatgpt-memory':
        items, warnings, skipped = _preview_guided_markdown(source, fmt=fmt, source_system='chatgpt_memory', secrets=secrets)
    elif fmt == 'chatgpt-chats':
        items, warnings, skipped = _preview_chatgpt_chats(source, secrets=secrets)
    elif fmt == 'gemini-memory':
        items, warnings, skipped = _preview_guided_markdown(source, fmt=fmt, source_system='gemini_memory', secrets=secrets)
    elif fmt == 'singlestate':
        items, warnings, skipped = _preview_singlestate_export(source, secrets=secrets)
    else:  # jsonl, mem0, zep
        items, warnings, skipped = _preview_structured_json_or_jsonl(source, fmt=fmt, secrets=secrets)

    return {
        'operation': 'preview',
        'format': fmt,
        'source': str(Path(os.path.abspath(source))),
        'skipped': len(items) == 0 and skipped > 0,
        'skipped_count': skipped,
        'selection': items[0] if len(items) == 1 else None,
        'selections': items,
        'item_count': len(items),
        'secrets_detected_count': sum(1 for r in items if r['secrets_detected']) + skipped,
        'warnings': warnings,
    }


# --------------------------------------------------------------------------- revision DAG & atomic apply


def _order_and_group_chains(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[str]], dict[str, str], list[str]]:
    """Topologically sort records by parent_item_ids and group connected chains.

    Returns ``(ordered_records, active_parents_by_item_id, chain_root_key_by_item_id, warnings)``.
    Raises ``ValueError`` if a cycle is detected.
    """
    by_item: dict[str, dict[str, Any]] = {}
    for rec in records:
        iid = rec['item_id']
        if iid in by_item:
            raise ValueError(f'duplicate item_id in batch: {iid!r}')
        by_item[iid] = rec

    active_parents: dict[str, list[str]] = {iid: [] for iid in by_item}
    children_map: dict[str, list[str]] = {iid: [] for iid in by_item}
    omitted_links = 0

    for iid, rec in by_item.items():
        for pid in rec.get('parent_item_ids') or []:
            if pid == iid:
                raise ValueError(f'self-superseding revision cycle on item {iid!r}')
            if pid in by_item:
                active_parents[iid].append(pid)
                children_map[pid].append(iid)
            else:
                omitted_links += 1

    # Kahn's topological sort (parents before children).
    in_degree = {iid: len(active_parents[iid]) for iid in by_item}
    queue = deque([iid for iid in by_item if in_degree[iid] == 0])
    ordered_ids: list[str] = []
    while queue:
        cur = queue.popleft()
        ordered_ids.append(cur)
        for child in children_map[cur]:
            in_degree[child] -= 1
            if in_degree[child] == 0:
                queue.append(child)

    if len(ordered_ids) != len(by_item):
        raise ValueError('cyclic revision chain detected in import batch')

    # Connected components (undirected) so every edge shares one correlation_id.
    visited: set[str] = set()
    chain_key_by_item: dict[str, str] = {}
    for iid in ordered_ids:
        if iid in visited:
            continue
        comp: list[str] = []
        stack = [iid]
        visited.add(iid)
        while stack:
            node = stack.pop()
            comp.append(node)
            for nb in active_parents[node] + children_map[node]:
                if nb not in visited:
                    visited.add(nb)
                    stack.append(nb)
        has_edges = any(active_parents[n] for n in comp)
        if has_edges:
            roots = sorted(by_item[n]['selection_id'] for n in comp if not active_parents[n])
            ckey = hashlib.sha256(('chain\0' + '\0'.join(roots)).encode()).hexdigest()
            for n in comp:
                chain_key_by_item[n] = ckey

    warnings = []
    if omitted_links:
        warnings.append(f'{omitted_links} parent revision link(s) referenced unselected items and were omitted.')
    return [by_item[iid] for iid in ordered_ids], active_parents, chain_key_by_item, warnings


def _db_state_fingerprint(conn: sqlite3.Connection) -> str:
    """SHA-256 over every events + event_supersessions row; detects later inserts, edits AND deletes."""
    h = hashlib.sha256()
    for table, order in (('events', 'event_id'), ('event_supersessions', 'child_event_id, parent_event_id')):
        h.update(table.encode() + b'\0')
        for row in conn.execute(f'SELECT * FROM {table} ORDER BY {order}'):
            h.update(json.dumps(list(row), default=str, sort_keys=True).encode() + b'\n')
    return h.hexdigest()


def _write_import_receipt_sidecar(backup_path: Path, receipt: dict[str, Any]) -> Path:
    """Atomically write a 0600 JSON import receipt sidecar next to the pre-import backup."""
    import memory_cli
    sidecar = backup_path.with_name(backup_path.name + '.import-receipt.json')
    memory_cli._write_atomic(sidecar, json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    return sidecar


def _apply_validated_records(
    db: Path,
    records: list[dict[str, Any]],
    backup_dir: Path,
    *,
    org_id: str,
    project_scope: str,
    fmt: str,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Atomically apply pre-validated records with verified backup and DAG supersession support."""
    import memory_cli
    import store

    db = Path(db)
    if not db.is_file() or db.is_symlink():
        raise ValueError('existing regular database required')
    if not org_id.strip() or not project_scope.strip() or not records:
        raise ValueError('org, scope and selections are required')

    ordered, active_parents, chain_keys, chain_warnings = _order_and_group_chains(records)
    all_warnings = list(warnings or []) + chain_warnings

    conn = sqlite3.connect(str(db), isolation_level=None, timeout=5)
    try:
        conn.execute('PRAGMA foreign_keys = ON')
        version = conn.execute('PRAGMA data_version').fetchone()[0]
        pre_count = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
        backup_receipt = memory_cli.backup(db, Path(backup_dir))
        verified = memory_cli.verify(Path(backup_receipt['backup_path']))
        if not verified['verified']:
            raise ValueError('backup verification failed')

        batch_id = 'import_batch:' + store.uuid7()
        item_to_event_id: dict[str, str] = {}
        inserted = duplicates = supersessions_inserted = 0

        conn.execute('BEGIN IMMEDIATE')
        try:
            if conn.execute('PRAGMA data_version').fetchone()[0] != version:
                raise RuntimeError('database changed during backup; retry import')

            for record in ordered:
                iid = record['item_id']
                parent_event_ids = sorted(item_to_event_id[pid] for pid in active_parents[iid])
                identity = hashlib.sha256(
                    (record['format'] + '\0' + org_id + '\0' + project_scope + '\0' + record['selection_id']).encode()
                ).hexdigest()
                if iid in chain_keys:
                    chain_corr = hashlib.sha256(
                        (record['format'] + '\0' + org_id + '\0' + project_scope + '\0' + chain_keys[iid]).encode()
                    ).hexdigest()
                    correlation_id = 'import:chain:' + chain_corr
                else:
                    correlation_id = 'import:' + identity

                # Zero auto-elevation: hardcoded unverified trust fields regardless of source claims.
                event = dict(
                    org_id=org_id,
                    occurred_at=record.get('occurred_at') or store.utc_now(),
                    actor_id='local-importer',
                    runtime_id='offline-import',
                    capture_mode='agent_explicit',
                    channel='local_import',
                    event_type=record.get('event_type') or 'imported_memory',
                    importance='informational',
                    epistemic_status='UNVERIFIED_REPORT',
                    execution_status='requested',
                    project_scope=project_scope,
                    summary=record['content'],
                    source_system=record.get('source_system') or record['format'],
                    source_ref=record['source_ref'],
                    correlation_id=correlation_id,
                    idempotency_key='import:' + identity,
                    approval_provenance=None,
                    approval_verification_status='NONE',
                    approval_verifier_receipt=None,
                )
                payload_hash = store._canonical_payload_hash(event, parent_event_ids)
                existing = conn.execute(
                    'SELECT event_id, payload_hash FROM events WHERE idempotency_key = ?',
                    (event['idempotency_key'],),
                ).fetchone()
                if existing:
                    if existing[1] != payload_hash:
                        raise store.IdempotencyMismatch('import identity conflicts with existing event')
                    item_to_event_id[iid] = existing[0]
                    duplicates += 1
                    continue

                event_id = store.uuid7()
                row = {
                    **{key: event.get(key) for key in store.EVENT_COLUMNS},
                    'event_id': event_id,
                    'recorded_at': store.utc_now(),
                    'expected_head_event_id': None,
                    'payload_hash': payload_hash,
                }
                columns = ', '.join(store.EVENT_COLUMNS)
                placeholders = ', '.join('?' for _ in store.EVENT_COLUMNS)
                conn.execute(
                    f'INSERT INTO events ({columns}) VALUES ({placeholders})',
                    [row[key] for key in store.EVENT_COLUMNS],
                )
                item_to_event_id[iid] = event_id
                inserted += 1

                for parent_eid in parent_event_ids:
                    cur = conn.execute(
                        'INSERT OR IGNORE INTO event_supersessions (child_event_id, parent_event_id) VALUES (?, ?)',
                        (event_id, parent_eid),
                    )
                    supersessions_inserted += cur.rowcount

            post_fingerprint = _db_state_fingerprint(conn)
            conn.execute('COMMIT')
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise

        post_count = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    finally:
        conn.close()

    receipt_meta = {
        'receipt_kind': 'import_operation_receipt',
        'source_work_completion': 'not_asserted',
        'post_import_fingerprint': post_fingerprint,
        'batch_id': batch_id,
        'applied_at': store.utc_now(),
        'format': fmt,
        'target_db': str(Path(os.path.abspath(db))),
        'backup_path': backup_receipt['backup_path'],
        'backup_sha256': backup_receipt['sha256'],
        'org_id': org_id,
        'project_scope': project_scope,
        'pre_import_event_count': pre_count,
        'post_import_event_count': post_count,
        'inserted': inserted,
        'duplicates': duplicates,
        'supersessions_inserted': supersessions_inserted,
    }
    sidecar_path = _write_import_receipt_sidecar(Path(backup_receipt['backup_path']), receipt_meta)
    return {
        'batch_id': batch_id,
        'format': fmt,
        'inserted': inserted,
        'duplicates': duplicates,
        'supersessions_inserted': supersessions_inserted,
        'backup': backup_receipt,
        'import_receipt_path': str(sidecar_path),
        'warnings': all_warnings,
    }


def apply_markdown_batch(db: Path, selections: list[dict], backup_dir: Path, *, org_id: str,
                         project_scope: str) -> dict:
    """Apply selected Markdown previews atomically with a verified pre-import backup."""
    if not selections:
        raise ValueError('org, scope and selections are required')
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for selection in selections:
        record = preview_markdown(Path(selection['source_ref']))
        if record is None or record['selection_id'] != selection['selection_id']:
            raise ValueError('source changed since preview')
        if record['selection_id'] not in seen:
            records.append(record)
            seen.add(record['selection_id'])
    return _apply_validated_records(db, records, backup_dir, org_id=org_id, project_scope=project_scope, fmt='markdown')


def apply_import_batch(
    db: Path,
    source: Path,
    backup_dir: Path,
    *,
    org_id: str,
    project_scope: str,
    fmt: str = 'markdown',
    selection_ids: list[str] | None = None,
    select_all: bool = False,
    secrets: str = 'redact',
) -> dict[str, Any]:
    """Re-read a source offline, validate selected preview IDs, and apply atomically."""
    if not select_all and not selection_ids:
        raise ValueError('explicit selection_ids or select_all=True required')
    preview = preview_import(source, fmt=fmt, secrets=secrets)
    available = {r['selection_id']: r for r in preview['selections']}
    if select_all:
        selected_records = list(preview['selections'])
        if not selected_records:
            raise ValueError('no importable items found in source')
    else:
        selected_records = []
        seen: set[str] = set()
        for sid in selection_ids or []:
            if sid not in available:
                raise ValueError('source changed since preview')
            if sid not in seen:
                selected_records.append(available[sid])
                seen.add(sid)
    return _apply_validated_records(
        db, selected_records, backup_dir,
        org_id=org_id, project_scope=project_scope, fmt=fmt,
        warnings=preview.get('warnings', []),
    )


# --------------------------------------------------------------------------- safe operator rollback


def rollback_import(
    db: Path,
    backup_path: Path,
    *,
    apply: bool = False,
    force_discard_later_writes: bool = False,
    receipt: Path | None = None,
) -> dict[str, Any]:
    """Preview or apply a safe operator rollback to a verified pre-import backup.

    Defaults to dry-run preview (``apply=False``). Coordinates with ``memory_cli.verify``
    and ``memory_cli.restore``, refuses to run while the server has the database open,
    and blocks ``--apply`` if later non-import writes are detected unless
    ``force_discard_later_writes=True`` is explicitly passed.
    """
    import memory_cli

    db = Path(os.path.abspath(db))
    backup_path = Path(os.path.abspath(backup_path))

    # Reject symlinks on both backup and target db before touching anything.
    if backup_path.is_symlink():
        raise ValueError('symlink backup path is not allowed')
    if db.is_symlink():
        raise ValueError('symlink database path is not allowed')
    if not backup_path.is_file():
        raise ValueError(f'backup file not found: {backup_path}')
    # Validate full path ancestry has no symlinks on the backup file.
    fd = _safe_open_regular_fd(backup_path)
    os.close(fd)

    # Always verify backup SHA-256 sidecar + SQLite + FTS5 integrity first.
    verified = memory_cli.verify(backup_path)

    # Refuse while target DB is open by another process (e.g., running hub).
    if db.exists() and memory_cli.db_in_use(db):
        raise memory_cli.CliError(
            memory_cli.EXIT_IN_USE,
            'TARGET_IN_USE',
            f'{db} is open by another process; stop the SingleState server before rolling back',
        )

    # Optional import receipt sidecar written by apply_import_batch.
    import_receipt: dict[str, Any] | None = None
    sidecar_path = backup_path.with_name(backup_path.name + '.import-receipt.json')
    if sidecar_path.exists() and not sidecar_path.is_symlink():
        try:
            loaded = json.loads(_safe_read_bytes(sidecar_path, max_bytes=_MAX_BYTES).decode('utf-8'))
            if (isinstance(loaded, dict) and isinstance(loaded.get('applied_at'), str)
                    and isinstance(loaded.get('post_import_fingerprint'), str)):
                import_receipt = loaded
        except (ValueError, OSError, json.JSONDecodeError):
            import_receipt = None
    # Fail closed: missing/unreadable/malformed/legacy sidecar => cannot prove "no later changes".
    receipt_unverifiable = import_receipt is None

    # Compare backup events against current DB events (read-only).
    backup_ids: set[str] = set()
    b_uri = f'file:{urllib.parse.quote(str(backup_path))}?mode=ro&immutable=1'
    b_conn = sqlite3.connect(b_uri, uri=True, timeout=5)
    try:
        backup_ids = {r[0] for r in b_conn.execute('SELECT event_id FROM events').fetchall()}
    finally:
        b_conn.close()

    current_event_count = 0
    state_changed_since_import = receipt_unverifiable
    extra_events: list[tuple[str, str, str]] = []
    if db.exists():
        d_uri = f'file:{urllib.parse.quote(str(db))}?mode=ro'
        d_conn = sqlite3.connect(d_uri, uri=True, timeout=5)
        try:
            if import_receipt is not None:
                state_changed_since_import = (
                    _db_state_fingerprint(d_conn) != import_receipt['post_import_fingerprint'])
            rows = d_conn.execute('SELECT event_id, runtime_id, recorded_at FROM events').fetchall()
            current_event_count = len(rows)
            for eid, runtime_id, recorded_at in rows:
                if eid not in backup_ids:
                    extra_events.append((eid, runtime_id, recorded_at))
        finally:
            d_conn.close()

    applied_at = (import_receipt or {}).get('applied_at')
    later_writes_count = 0
    for _eid, runtime_id, recorded_at in extra_events:
        if runtime_id != 'offline-import':
            later_writes_count += 1
        elif applied_at and recorded_at and recorded_at > applied_at:
            later_writes_count += 1

    events_to_remove = len(extra_events)
    later_writes_detected = later_writes_count > 0 or state_changed_since_import
    warnings: list[str] = []
    if events_to_remove > 0:
        warnings.append(
            f'Restoring this pre-import backup will remove {events_to_remove} event(s) added after the backup '
            f'(current DB will be preserved as <db>.pre-restore-<ts>.db).'
        )
    if receipt_unverifiable:
        warnings.append(
            'WARNING: import receipt sidecar is missing, unreadable, malformed or legacy; cannot prove the '
            'database is unchanged since import. Rollback requires --force-discard-later-writes.'
        )
    elif state_changed_since_import:
        warnings.append(
            'WARNING: database state differs from the post-import fingerprint (later inserts, edits or deletes). '
            'Rollback requires --force-discard-later-writes.'
        )
    if later_writes_detected:
        warnings.append(
            f'WARNING: {later_writes_count} event(s) in {db.name} appear to be later non-import writes '
            f'that will be DISCARDED if this rollback is applied. Pass --force-discard-later-writes with --apply to confirm.'
        )

    base_result: dict[str, Any] = {
        'operation': 'rollback',
        'applied': False,
        'dry_run': not apply,
        'backup_verified': bool(verified.get('verified')),
        'backup_path': str(backup_path),
        'backup_sha256': verified['sha256'],
        'target_db': str(db),
        'backup_event_count': len(backup_ids),
        'current_event_count': current_event_count,
        'events_to_remove': events_to_remove,
        'later_writes_detected': later_writes_detected,
        'later_writes_count': later_writes_count,
        'receipt_verified': not receipt_unverifiable,
        'state_changed_since_import': state_changed_since_import,
        'import_receipt': import_receipt,
        'warnings': warnings,
    }

    if not apply:
        warnings.append('Dry-run preview only. No files were modified. Pass --apply to execute rollback.')
        return base_result

    if later_writes_detected and not force_discard_later_writes:
        raise ValueError(
            f'refusing rollback: {later_writes_count} later write(s) detected / unchanged-since-import not proven; pass --force-discard-later-writes'
        )

    restore_receipt = memory_cli.restore(backup_path, db, receipt=receipt)
    return {
        **base_result,
        'applied': True,
        'dry_run': False,
        'verified': bool(restore_receipt.get('verified')),
        'preserved_previous_db': restore_receipt.get('preserved_previous_db'),
        'restore': restore_receipt,
    }


# --------------------------------------------------------------------------- CLI


def register_import_subparser(subparsers):
    """Register the offline multi-format memory import commands."""
    parser = subparsers.add_parser('import', help='offline multi-format memory import (preview/apply/rollback)')
    commands = parser.add_subparsers(dest='import_command', required=True)
    preview = commands.add_parser('preview', help='preview a local memory source without writing')
    preview.add_argument('source', type=Path)
    preview.add_argument('--from', dest='fmt', choices=SUPPORTED_FORMATS, default='markdown')
    preview.add_argument('--secrets', choices=('redact', 'skip'), default='redact')

    apply = commands.add_parser('apply', help='apply explicitly selected preview IDs atomically')
    apply.add_argument('--db', type=Path, required=True)
    apply.add_argument('--backup-dir', type=Path, required=True)
    apply.add_argument('--org', required=True)
    apply.add_argument('--scope', required=True)
    apply.add_argument('--from', dest='fmt', choices=SUPPORTED_FORMATS, default='markdown')
    apply.add_argument('--secrets', choices=('redact', 'skip'), default='redact')
    apply.add_argument('--source', type=Path, help='source path when using --select-id or --all')
    apply.add_argument('--select', nargs=2, action='append', metavar=('SOURCE', 'PREVIEW_ID'),
                       help='select a specific (SOURCE, PREVIEW_ID) pair (repeatable)')
    apply.add_argument('--select-id', action='append', metavar='PREVIEW_ID',
                       help='select a specific PREVIEW_ID from --source (repeatable)')
    apply.add_argument('--all', dest='select_all', action='store_true',
                       help='apply all previewed items from --source')

    rollback = commands.add_parser('rollback', help='preview or apply a safe rollback to a pre-import backup')
    rollback.add_argument('--db', type=Path, required=True)
    rollback.add_argument('--backup', type=Path, required=True, help='verified pre-import backup .db file')
    rollback.add_argument('--receipt', type=Path, help='optional path to write the restore receipt JSON')
    rollback.add_argument('--apply', action='store_true', help='execute the rollback (default is dry-run preview)')
    rollback.add_argument('--force-discard-later-writes', action='store_true',
                          help='allow --apply even when later non-import writes are detected')


def run_import_cli(args):
    """Print a JSON receipt; no source contents are printed by apply."""
    import sys
    import memory_cli
    import store

    try:
        if args.import_command == 'preview':
            result = preview_import(args.source, fmt=args.fmt, secrets=args.secrets)
        elif args.import_command == 'apply':
            if args.select and not args.source and args.fmt == 'markdown':
                selections = [{'source_ref': source, 'selection_id': identity}
                              for source, identity in args.select]
                result = {'operation': 'apply', **apply_markdown_batch(
                    args.db, selections, args.backup_dir, org_id=args.org, project_scope=args.scope)}
            elif args.source is not None:
                result = {'operation': 'apply', **apply_import_batch(
                    args.db, args.source, args.backup_dir,
                    org_id=args.org, project_scope=args.scope,
                    fmt=args.fmt, selection_ids=args.select_id,
                    select_all=args.select_all, secrets=args.secrets)}
            elif args.select:
                # Non-markdown --select SOURCE PREVIEW_ID pairs (all referencing same source)
                sources = {Path(s) for s, _ in args.select}
                if len(sources) != 1:
                    raise ValueError('multi-source --select is only supported for --from markdown; use --source with --select-id')
                src = next(iter(sources))
                sids = [sid for _, sid in args.select]
                result = {'operation': 'apply', **apply_import_batch(
                    args.db, src, args.backup_dir,
                    org_id=args.org, project_scope=args.scope,
                    fmt=args.fmt, selection_ids=sids, secrets=args.secrets)}
            else:
                raise ValueError('provide --select SOURCE PREVIEW_ID or --source with --select-id/--all')
        elif args.import_command == 'rollback':
            result = rollback_import(
                args.db, args.backup,
                apply=args.apply,
                force_discard_later_writes=args.force_discard_later_writes,
                receipt=args.receipt,
            )
        else:
            raise ValueError(f'unknown import subcommand: {args.import_command}')
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except (ValueError, OSError, UnicodeError, KeyError, sqlite3.Error, RuntimeError,
            memory_cli.CliError, store.MemoryHubError) as exc:
        print(json.dumps({'operation': args.import_command, 'error': str(exc)}, ensure_ascii=True),
              file=sys.stderr)
        return 1
