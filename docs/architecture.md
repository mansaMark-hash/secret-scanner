# Architecture and learning guide

## Data flow

```text
Explicit local directory
        |
        v
File walker -> skip policy -> bounded read -> UTF-8 decode
        |
        v
Pattern classifier
        |
        v
Finding(file, line, kind)
        |
        v
Text or JSON report + exit status
```

The core implementation lives in `secret_scanner.py` so a beginner can follow the entire program without navigating dozens of files.

| Function or class | Responsibility |
| --- | --- |
| `Finding` | Minimal metadata-only description of one finding |
| `ScanResult` | Findings and scan counters |
| `is_placeholder()` | Filters some obvious placeholder values |
| `check_line()` | Checks a text line and returns only category names |
| `scan()` | Walks files, enforces skip and read limits, records relative locations |
| `main()` | Parses command-line arguments, formats output, returns an exit code |

A line may produce more than one category (e.g. an assignment containing a token shape). The result is not a count of uniquely identified real credentials.

### Defensive decisions

- No network or credential validation.
- No file modification or automatic remediation; the user decides what to do.
- Only metadata is rendered in reports. Arbitrary path names are JSON-escaped in text output so terminal control characters are not executed.
- Symbolic links and non-regular files are skipped, and each read is bounded to the configured maximum plus one byte.
- On Linux, `O_NOFOLLOW` is used when available to avoid following a substituted file symlink. A directory may change while the scan runs; do not scan untrusted concurrently modified trees.
- An unreadable file increases the error counter rather than including raw exception details.
- Dependency directories, binary-ish formats and non-UTF-8 content are skipped.
- The skip count includes excluded directory entries, not the number of files they contain.

### Explore it yourself

1. Trace how a line gets from `scan()` to `check_line()` and into a `Finding`.
2. Add a test for a false positive, using a clearly synthetic example.
3. Design a configurable rule list without returning matching substrings.
4. Consider whether a maximum total number of files or an allowlist would improve behaviour for very large projects.
5. Compare this heuristic prototype against a trusted secret-detection tool, using only classroom sample repositories.

Never test on someone else's files or use live credentials as fixtures.
