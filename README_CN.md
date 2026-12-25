# composevet

**零依赖 Docker Compose 与 Dockerfile 安全、供应链及生产可靠性静态审计工具。**

[![CI](https://github.com/zhaizhoux/composevet/actions/workflows/ci.yml/badge.svg)](https://github.com/zhaizhoux/composevet/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[English](README.md) | [简体中文](README_CN.md)

`composevet` 无需 Docker 守护进程、无需下载漏洞库、零外部依赖，毫秒级统一静态扫描 `Dockerfile`（支持多阶段构建）与 `compose.yaml` / `docker-compose.yml`，在镜像构建和上线前拦截高危容器配置隐患。

---

## 核心特性

- **Compose + Dockerfile 一体化审计（16 条规则 `CV001`–`CV016`）**：精准检测 `privileged: true`、挂载 `docker.sock`、共享宿主机命名空间（`network_mode`/`pid`/`ipc: host`）、高危 `cap_add`/关闭 seccomp、硬编码密钥（日志自动脱敏）、数据库端口暴露在 `0.0.0.0`、未锁定 `:latest` 镜像、最终阶段 root 运行、`curl | sh` 管道执行、`ADD` 滥用及包管理器缓存膨胀。
- **多阶段构建与环境变量插值感知**：原生识别 `FROM ... AS builder` 阶段别名，豁免 `FROM scratch` 最小镜像，忽略 `${SECRET_VAR}` 与 `/run/secrets/` 引用，杜绝生产环境误报。
- **Git 增量检查（`composevet diff`）**：只审计相对基准分支（如 `origin/main`）新增或修改的容器配置，历史遗留配置不阻塞新 PR。
- **CI 原生多格式输出**：支持终端彩色报告、`json`、`markdown`（PR 评论）、`sarif`（GitHub Code Scanning）以及独立交互式 `--html` 报告。
- **行级豁免与纯标准库单二进制**：纯 Go 1.22+ 零外部依赖；支持在文件、服务、属性或指令行前通过 `# composevet:ignore CV006` 显式豁免。

---

## 快速开始

### 一行安装

```bash
go install github.com/zhaizhoux/composevet/cmd/composevet@latest
```

### 零配置立即体验

```bash
composevet check --demo
```

### 审计本地仓库或 PR 增量变更

```bash
# 扫描当前目录下全部 Dockerfile 与 Compose 配置
composevet check .

# 仅扫描相对 origin/main 新增/修改的容器配置文件（推荐用于 CI）
composevet diff origin/main

# 输出 GitHub Code Scanning SARIF 或独立交互式 HTML 报告
composevet check . --format sarif > composevet.sarif
composevet check . --html report.html
```

---

## 真实运行输出示例（`composevet check --demo --no-color`）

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
...
```

---

## 内置规则一览（`composevet rules`）

| 规则 | 目标 | 级别 | 分类 | 检测内容 |
| :--- | :--- | :---: | :--- | :--- |
| `CV001` | Compose | `ERROR` | `security` | 开启特权模式 `privileged: true` |
| `CV002` | Compose | `ERROR` | `security` | 挂载宿主机 `docker.sock`（容器逃逸风险） |
| `CV003` | Compose | `ERROR` | `security` | 共享宿主机命名空间（`network_mode`/`pid`/`ipc: host`） |
| `CV004` | Compose | `ERROR` | `security` | 授予高危 Linux 能力（`SYS_ADMIN`/`NET_ADMIN`/`ALL`）或关闭 seccomp/AppArmor |
| `CV005` | Compose | `ERROR` | `security` | `environment` 硬编码明文密钥（自动忽略 `${VAR}` 与 `/run/secrets/`） |
| `CV006` | Compose | `WARN` | `security` | 敏感数据库/缓存端口（5432/3306/6379/27017/9200/2379 等）暴露在 `0.0.0.0` |
| `CV007` | Compose | `WARN` | `supply-chain` | 服务镜像使用 `:latest` 或未指定显式版本/摘要 |
| `CV008` | Compose | `INFO` | `reliability` | 服务同时缺失 `healthcheck` 与内存限额 |
| `CV009` | Dockerfile | `ERROR` | `security` | 最终运行阶段以 `root` 运行（缺失非 root `USER`，豁免 `FROM scratch`） |
| `CV010` | Dockerfile | `ERROR` | `security` | `ENV`/`ARG` 将明文密钥固化到镜像层 |
| `CV011` | Dockerfile | `ERROR` | `supply-chain` | `RUN` 中使用 `curl`/`wget ... \| sh` 管道执行未校验远程脚本 |
| `CV012` | Dockerfile | `WARN` | `supply-chain` | `FROM` 基础镜像未锁定版本标签或摘要（豁免 `scratch` 与多阶段别名） |
| `CV013` | Dockerfile | `WARN` | `security` | 对远程 URL 或普通本地文件使用 `ADD` 而非 `COPY` |
| `CV014` | Dockerfile | `WARN` | `image-size` | `apt-get install` 缺少 `--no-install-recommends`/缓存清理或 `apk add` 缺少 `--no-cache` |
| `CV015` | Dockerfile | `WARN` | `security` | `RUN` 中使用 `sudo` 或 `chmod 777` / `a+rwx` |
| `CV016` | Dockerfile | `INFO` | `reliability` | 最终阶段缺少有效 `HEALTHCHECK`（豁免 `FROM scratch`） |

---

## 与现有方案对比

| 工具 | Dockerfile | Compose YAML | 需要 Docker Daemon | Git 增量检查 | SARIF + HTML | 依赖 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **composevet** | 支持（多阶段感知） | 支持 | **否** | **内置** | **支持** | **0（仅 Go 标准库）** |
| `hadolint` | 支持 | 不支持 | 否 | 不支持 | 仅 SARIF | Haskell 运行时 |
| `dockle` | 仅已构建镜像 | 不支持 | 需要构建镜像 | 不支持 | 仅 SARIF | 重型二进制 |
| `trivy config` | 支持 | 支持 | 否 | 不支持 | 仅 SARIF | 大体积二进制 + 规则包 |

---

## 许可证

[MIT](LICENSE)
