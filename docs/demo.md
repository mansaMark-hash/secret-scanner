# Demo and verification

The sample file `examples/classroom-config.txt` contains two intentionally fake secret-like assignments and a recognized placeholder.

```bash
python3 secret_scanner.py examples
echo $?
```

Expected output:

```text
"classroom-config.txt":2: credential_assignment
"classroom-config.txt":3: credential_assignment
Files scanned: 1; skipped entries: 0; errors: 0; findings: 2
1
```

JSON output:

```bash
python3 secret_scanner.py examples --json
```

```json
{
  "findings": [
    {"file": "classroom-config.txt", "line": 2, "kind": "credential_assignment"},
    {"file": "classroom-config.txt", "line": 3, "kind": "credential_assignment"}
  ],
  "scanned": 1,
  "skipped": 0,
  "errors": 0
}
```

Tests cover common configuration formats, placeholders, token shapes, ordinary text, location-only reporting, sorting, ignored directories, binary/large files, hidden configuration files, symlinks, invalid arguments, and CLI reports/exit codes.

For a real project, use only a directory you own or have authorization to inspect, keep the report private, and rotate any credentials you confirm were exposed. An empty result does not guarantee that the project contains no secrets.
