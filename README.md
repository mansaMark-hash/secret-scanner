# Local Secret Scanner

A defensive Python command-line tool for finding **potentially exposed credentials in local project files**. It looks for common secret-like patterns and reports their location and category, without printing the matched value.

> Educational, AI-assisted starter project prepared as a portfolio exercise. Review the implementation, run the tests, and extend it yourself before presenting it as independently authored work. This is a heuristic scanner, not a production secret-detection or credential-validation service.

## Features

- Scans only the directory supplied explicitly on the command line; no network requests.
- Detects common credential assignments, private-key headers, AWS access-key ID shapes and GitHub token shapes.
- Skips common placeholders, common dependency/build directories, symlinks, non-regular files, oversized files, binary files, and non-UTF-8 files.
- Prints a relative file name, 1-based line number and finding category — never the matched credential or source line.
- Supports JSON reports and useful exit codes for automated checks.
- Uses the Python standard library only.

## Quick start (Kali Linux)

Open a terminal in the root of the downloaded/cloned repository:

```bash
cd secret-scanner
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python3 secret_scanner.py examples
```

The example is an intentionally fake classroom configuration. It will report two possible credential assignments and return exit code 1. If creating a virtual environment fails because the venv package is missing, install the package with `sudo apt install python3-venv` or use your system Python 3.10+ directly (the scanner has no dependencies).

## Usage

Run against a project you own or are authorized to inspect:

```bash
python3 secret_scanner.py /path/to/your/project
python3 secret_scanner.py /path/to/your/project --max-bytes 262144
python3 secret_scanner.py /path/to/your/project --json > /tmp/scan-report.json
```

The per-file limit is 1 MiB by default. Avoid scanning your entire home directory or system directories. Reports can disclose file names and structure: keep reports private, and do not commit them to a public repository.

Example output:

```text
"classroom-config.txt":2: credential_assignment
"classroom-config.txt":3: credential_assignment
Files scanned: 1; skipped entries: 0; errors: 0; findings: 2
```

| Exit code | Meaning |
| --- | --- |
| 0 | No indicators found among scanned files |
| 1 | At least one potential secret found |
| 2 | Invalid input or a read/traversal error (the scan may be incomplete) |

The scanner will not read stdin or automatically inspect remote repositories, Git history, or environment variables. It scans working-copy files, including hidden configuration files such as `.env`, if they are inside the supplied directory.

## What to do if a finding appears

1. Inspect the reported file and line in your own editor, without copying any real credential elsewhere.
2. Decide whether it represents a real secret or a false positive.
3. If a real secret was exposed, revoke or rotate it using the provider's authorized settings.
4. Remove it from any committed project configuration; use environment variables or an approved secret store, and ignore local environment files.
5. If it was previously committed, consult your repository administrator about safely cleaning its history. Removing one line from the latest commit is not enough to revoke an exposed secret.

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q secret_scanner.py
```

The tests create temporary projects containing deliberately synthetic values. The included GitHub Actions workflow is intended to run the same tests when configured on GitHub; remote CI has not been verified yet. Local tests were verified on Python 3.12.

## Design and limitations

- [Architecture and learning guide](docs/architecture.md)
- [Demonstration and verification](docs/demo.md)

Pattern matching can produce false positives and misses. Passwords under unusual names, multiline values, encoded credentials, unrecognized token formats and files skipped by policy can be missed. A provider-format match does not establish that a value is a working credential. No detection result guarantees that a repository is safe to publish.

This tool is for projects you are allowed to inspect. Use it on a stable directory you trust; it is not an adversarially hardened filesystem sandbox. It makes no changes to scanned files and never attempts to log in, authenticate, validate or use any credential.
