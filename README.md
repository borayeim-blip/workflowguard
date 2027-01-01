# WorkflowGuard

**Review GitHub Actions security-sensitive configuration before a workflow runs.**

WorkflowGuard is a small, read-only YAML configuration reviewer for explicitly selected local workflow files. It uses Python 3.10+ and PyYAML (6.x), executes no workflow or shell commands, makes no network requests, and never rewrites files.

## Install

When this repository is published:

```bash
python -m pip install git+https://github.com/borayeim-blip/workflowguard.git
workflowguard --version
```

From a local checkout, run `python -m pip install .` or use `python -m workflowguard`.

## Usage

```bash
workflowguard .github/workflows/ci.yml
workflowguard .github/workflows/ci.yml .github/workflows/release.yml --json
```

Synthetic example (save as `example.yml` to test; do not treat as a recommended workflow):

```yaml
name: Example review
on: pull_request_target
permissions: write-all
jobs:
  example:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
```

WorkflowGuard raises three review findings for this file.

## Review rules

| Code | Review |
| --- | --- |
| PULL_REQUEST_TARGET | Review privileged target-event context and ensure untrusted PR code is not executed. |
| WRITE_ALL_PERMISSIONS | Consider explicit least-privilege token permissions. |
| WRITE_PERMISSION | Review whether declared write scopes are necessary at workflow or job level. |
| UNPINNED_REFERENCE | External actions/reusable workflows should use a reviewed full 40-hex commit SHA; Docker actions should use a SHA-256 digest rather than a mutable tag. |

These are **review prompts**, not confirmed vulnerabilities. A write scope can be necessary, and pull_request_target can be used safely. A syntactically pinned reference may still point to malicious content; the tool does not resolve references. Relative `./` references are not reviewed. Omitted permissions inherit repository/organization settings which the tool cannot inspect. It does not inspect shell code, expression injection, secrets/fork behavior, branch settings, dependency code, external action internals, or deployment rights. It is not a comprehensive GitHub workflow validator or GitHub security scanner, and no findings does not imply a workflow is safe.

## Bounds and privacy

The parser uses a customized PyYAML BaseLoader (strings, mappings, lists only; preserves the literal `on` key instead of interpreting it as YAML 1.1 boolean). Explicit tags, anchors, aliases, merge keys, duplicate mapping keys and multi-document files are rejected. Limit: 10 explicit YAML files, 512 KiB each, 48 levels, 20,000 nodes, and 100 displayed findings per file. Input is UTF-8 (optional BOM). Unsupported structures return an incomplete error.

Output reports input ordinal, job/step ordinal, fixed finding code and fixed review message only. Raw file values, job keys, commands, expressions, filenames and secrets are not printed. JSON is structured, and no file is modified.

| Exit code | Meaning |
| --- | --- |
| 0 | All selected inputs reviewed without findings |
| 1 | Review findings present |
| 2 | Input/configuration/parser error or incomplete review (takes precedence) |

## Development

```bash
python -m pip install .
python -m unittest discover -s tests -v
```

The GitHub Actions CI matrix covers Windows, Ubuntu and macOS with Python 3.10 and 3.13. PyYAML is installed as a normal package dependency.

MIT — YEIM BORA.
