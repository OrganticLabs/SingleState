# Third-Party Notices

SingleState itself has zero third-party runtime dependencies (Python standard library + SQLite only)
and is licensed under the Apache License, Version 2.0 (`LICENSE`).

## Comparative Reference Attribution

### Midas (reference commit `6bc7ee2`)
- **License:** MIT License
- **Usage:** Comparative product/UX reference during SingleState v0.1 launch-pack design (previewable
  memory import UX, multi-client setup ergonomics, and startup `PRAGMA quick_check` hygiene). No
  Midas source code was copied into SingleState; all SingleState modules are clean-room Python
  standard-library implementations preserving SingleState's append-only ledger, DAG supersession,
  RBAC, and server-side non-elevation security architecture.

```text
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
