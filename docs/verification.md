# Independent verification checklist

Run from a fresh checkout in a clean environment (no repo-specific env vars, no pre-existing state):

```bash
git status --porcelain                        # empty
git log --oneline                             # exactly one root commit, no parents
sha256sum -c MANIFEST.sha256                  # every tracked file OK (MANIFEST.sha256 itself is excluded)
python3 -I -m unittest discover -s tests      # all tests pass
python3 -I scripts/smoke_quickstart.py        # "result": "PASS"
python3 -I singlestate/server.py init --dir "$(mktemp -d)/x"   # blank install; note time and any friction
```

Negative controls worth repeating by hand: no token → 401; wrong Host → 421; reader token cannot write; a scope not in
`scope_registry` is denied; group-readable `tokens.json` stops the server from starting; `0.0.0.0` bind refuses to start
without `allow_non_loopback` and `allowed_hosts`; a revoked token is rejected after restart; no server path appears in any
response. For the container: start without `SINGLESTATE_ALLOWED_HOSTS` or without a bootstrap hash and confirm exit code 2.
