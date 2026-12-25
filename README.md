# composevet

**Zero-dependency Docker Compose & Dockerfile security, supply-chain, and production-readiness linter.**

[![CI](https://github.com/zhaizhoux/composevet/actions/workflows/ci.yml/badge.svg)](https://github.com/zhaizhoux/composevet/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | [简体中文](README_CN.md)

`composevet` statically audits both `Dockerfile` (multi-stage aware) and `compose.yaml` / `docker-compose.yml` files in milliseconds — with **zero Docker daemon**, **zero vulnerability DB downloads**, and **zero external dependencies**.

---

## Core Features

- **Unified Compose + Dockerfile Auditing (16 Rules `CV001`–`CV016`)**: Catches `privileged: true`, `/var/run/docker.sock` mounts, `network_mode: host`, dangerous Linux capabilities, hardcoded credentials (with automatic log redaction), `0.0.0.0`-exposed databases, unpinned `:latest` images, root final stages, `curl | sh` pipes, `ADD` misuse, and bloated `apt-get`/`apk` layers.
- **Multi-Stage & Interpolation Aware**: Understands multi-stage `FROM ... AS builder`, exempts `FROM scratch` final stages, and ignores `${SECRET_VAR}` / `/run/secrets/...` references so real production setups get zero false positives.
- **Git Diff Mode (`composevet diff`)**: Audits only container files added or modified since `origin/main` so legacy files never block PRs.
- **CI-Ready Outputs**: Supports ANSI terminal output, `json`, `markdown` (PR comments), `sarif` (GitHub Code Scanning), and standalone interactive `--html` reports.
- **Inline Suppression & Zero Dependencies**: Pure Go 1.22+ standard library single binary; supports `# composevet:ignore CV006` at file, service, property, or instruction level.

---

## Quick Start

### Install (one command)

```bash
go install github.com/zhaizhoux/composevet/cmd/composevet@latest
```

### Try instantly with zero setup

```bash
composevet check --demo
```

### Audit a repository or PR diff

```bash
# Audit all Dockerfiles and Compose files in the current repository
composevet check .

# Audit only container files changed since origin/main (ideal for CI)
composevet diff origin/main

# Export GitHub Code Scanning SARIF or standalone interactive HTML report
composevet check . --format sarif > composevet.sarif
composevet check . --html report.html
```

---

## Example Output (`composevet check --demo --no-color`)

```text
composevet v0.1.0  (demo: demo://containers)
Security Score: 0/100 (F)  |  Files: 4  |  Units: 7  |  Issues: 8 error, 7 warn, 3 info  |  Suppressed: 1

FILES
  FAIL  compose.yaml                        compose     (2 services, 5 err, 3 warn, 2 info)
  FAIL  Dockerfile                          dockerfile  (1 stages, 3 err, 4 warn, 1 info)
  PASS  Dockerfile.prod                     dockerfile  (2 stages, 0 err, 0 warn, 0 info)
  PASS  compose.prod.yaml                   compose     (2 services, 0 err, 0 warn, 0 info)

FINDINGS (18)

  ERROR CV001 [security] compose.yaml:4 (api)
    Service "api" runs in privileged mode (`privileged: true`).
    Line: privileged: true
    Fix:  Remove `privileged: true`; grant only specific Linux capabilities via `cap_drop: [ALL]` + minimal `cap_add`.

  ERROR CV002 [security] compose.yaml:7 (api)
    Service "api" mounts Docker socket ("/var/run/docker.sock:/var/run/docker.sock"), enabling host root escape.
    Line: - /var/run/docker.sock:/var/run/docker.sock
    Fix:  Remove the `/var/run/docker.sock` mount or route requests through a restricted read-only socket proxy.

  ERROR CV005 [security] compose.yaml:10 (api)
    Service "api" hardcodes secret "JWT_SECRET" in `environment`; use `${JWT_SECRET}` or Compose secrets.
    Line: JWT_SECRET=<redacted>
    Fix:  Reference `${SECRET_VAR}` from a `.env` file excluded from Git or mount secrets via Compose `secrets:`.

  WARN  CV006 [security] compose.yaml:14 (postgres)
    Service "postgres" exposes PostgreSQL port 5432 on all interfaces ("5432:5432"); bind to 127.0.0.1.
    Line: - "5432:5432"
    Fix:  Bind sensitive datastore ports to loopback (`127.0.0.1:5432:5432`) or keep them internal to a Compose bridge network.
...
```

---

## Built-in Rules (`composevet rules`)

| Rule | Target | Severity | Category | What It Catches |
| :--- | :--- | :---: | :--- | :--- |
| `CV001` | Compose | `ERROR` | `security` | `privileged: true` (full host root & device access) |
| `CV002` | Compose | `ERROR` | `security` | Host Docker socket mount (`docker.sock`) |
| `CV003` | Compose | `ERROR` | `security` | Host namespace sharing (`network_mode`/`pid`/`ipc: host`) |
| `CV004` | Compose | `ERROR` | `security` | Dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `ALL`, etc.) or `seccomp`/`apparmor:unconfined` |
| `CV005` | Compose | `ERROR` | `security` | Hardcoded secret literal in `environment` (ignores `${VAR}` & `/run/secrets/`) |
| `CV006` | Compose | `WARN` | `security` | Sensitive datastore port (`5432`, `3306`, `6379`, `27017`, `9200`, `2379`, etc.) published on `0.0.0.0` |
| `CV007` | Compose | `WARN` | `supply-chain` | Unpinned `:latest` or untagged service image |
| `CV008` | Compose | `INFO` | `reliability` | Service missing both `healthcheck` and memory limit |
| `CV009` | Dockerfile | `ERROR` | `security` | Final stage runs as `root` (missing `USER` or `USER root`/`0`; exempts `FROM scratch`) |
| `CV010` | Dockerfile | `ERROR` | `security` | Hardcoded secret baked into `ENV` or `ARG` |
| `CV011` | Dockerfile | `ERROR` | `supply-chain` | Remote script piped directly into shell (`curl`/`wget ... \| sh`) |
| `CV012` | Dockerfile | `WARN` | `supply-chain` | Unpinned `FROM` base image (`:latest` or untagged; exempts `scratch` & stage aliases) |
| `CV013` | Dockerfile | `WARN` | `security` | `ADD` used for remote URL or plain local file instead of `COPY` |
| `CV014` | Dockerfile | `WARN` | `image-size` | `apt-get install` without `--no-install-recommends` / cache cleanup or `apk add` without `--no-cache` |
| `CV015` | Dockerfile | `WARN` | `security` | `sudo` or world-writable `chmod 777` / `a+rwx` in `RUN` |
| `CV016` | Dockerfile | `INFO` | `reliability` | Final stage missing active `HEALTHCHECK` (exempts `FROM scratch`) |

### Inline Suppression

```yaml
services:
  db:
    image: postgres:16.4-alpine
    # composevet:ignore CV006
    ports:
      - "5432:5432"
```

---

## GitHub Actions Integration (PR Diff + SARIF)

```yaml
name: Container Security Check
on: [pull_request]

jobs:
  composevet:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"
      - run: go install github.com/zhaizhoux/composevet/cmd/composevet@v0.1.0
      - run: composevet diff origin/${{ github.base_ref }} --format sarif > composevet.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: composevet.sarif
```

---

## Comparison

| Tool | Dockerfiles | Compose YAML | Docker Daemon Required | Git Diff Mode | SARIF + HTML | Dependencies |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **composevet** | Yes (multi-stage) | Yes | **No** | **Built-in** | **Yes** | **0 (Go stdlib)** |
| `hadolint` | Yes | No | No | No | SARIF only | Haskell runtime |
| `dockle` | Built image only | No | Yes (image build) | No | SARIF only | Heavy binary |
| `trivy config` | Yes | Yes | No | No | SARIF only | Large binary + policy bundle |

---

## License

[MIT](LICENSE)
