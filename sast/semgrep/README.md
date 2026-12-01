# Semgrep Connector

Runs [Semgrep Community Edition](https://github.com/semgrep/semgrep) 1.187.0 via the OASM Worker gRPC bridge. Static analysis (SAST) of one repository of a Git organization target (its capability declares `targetTypes: [git_org]`): injection, SSRF, unsafe deserialization, weak crypto, insecure framework and CI settings, across 30+ languages. Each result is reported as a finding with its file, lines, CWE and references. Metrics are disabled (`--metrics off`); source code never leaves the worker.

## Requirements

- Go 1.26+, Docker, Worker reachable at `WORKER_GRPC_ADDR`
- `semgrep` and `git` bundled in the image via `FROM semgrep/semgrep:1.187.0`
- Outbound HTTPS to `semgrep.dev` at scan time: rule packs (`p/...`) are fetched from the Semgrep registry

This connector is its own Go module. All dependencies, including the SDK (pulled in via a local `replace` to `../../sdk`), are declared in this directory's `go.mod`, so run build and test commands from here.

## Inputs

The repository contract of `sdk/gitrepo`, filled in by the platform for every repository:

| Input | mandatory | description |
|-------|-----------|-------------|
| `repository` | yes | https clone URL |
| `ref` | no | branch, tag or commit; empty = default branch |
| `username`, `token` | no | credentials for private repositories |

The repository is shallow-cloned (depth 1) and removed after the scan. The checkout goes to `SEMGREP_WORKDIR`, a persisted volume (`oasm.persist`), not the worker's 256 MB `/tmp` tmpfs, which large repositories do not fit in.

## Configuration

| Parameter | source | default | description |
|-----------|--------|---------|-------------|
| `rules` | `OASM_CONFIG` | `["p/default"]` | Semgrep `--config` values: registry packs such as `p/owasp-top-ten`, `p/golang`, `p/javascript` |
| `exclude` | `OASM_CONFIG` | `node_modules`, `vendor`, `Pods`, `bower_components`, `dist`, `build`, `*.min.js`, `*.bundle.js` | Path globs skipped (`--exclude`) |
| `minSeverity` | `OASM_CONFIG` | `info` | Drop findings below this platform severity |
| `jobs` | `OASM_CONFIG` | `1` | Parallel semgrep processes (`--jobs`), capped at 8 |
| `maxTargetBytes` | `OASM_CONFIG` | `1000000` | Files larger than this are skipped |
| `timeoutSeconds` | `OASM_CONFIG` | `10` | Time limit for one rule on one file, capped at 300 |
| Work dir | `SEMGREP_WORKDIR` | (image: `/var/lib/oasm-semgrep/work`) | Parent of checkouts and reports |
| Semgrep binary | `SEMGREP_BIN` | `semgrep` | Override path to the semgrep binary |

## Findings

| Finding field | Source |
|---------------|--------|
| `Name` | `SAST: <rule> (<rule namespace>)` |
| `Severity` | `CRITICAL` → critical, `ERROR`/`HIGH` → high, `WARNING`/`MEDIUM` → medium, `LOW` → low, else info |
| `FilePath`, `LineStart`, `LineEnd` | the match's file (repository-relative) and lines |
| `Commit` | the scanned commit |
| `CWEID`, `References`, `Tags` | rule metadata (`cwe`, `references`/`source`, `category`, `technology`, `owasp`) |
| `Confidence` | rule `confidence`: HIGH 90, MEDIUM 60, LOW 30 |
| `Solution` | the rule's suggested `fix` when it has one |
| `Fingerprint` | `<check_id>:<file>:<line>` — stable while the code stays put; the platform dedupes on it |

## Build and test

```bash
GOWORK=off go test ./...
docker build -f sast/semgrep/Dockerfile -t connector-semgrep .   # from the repo root
```
