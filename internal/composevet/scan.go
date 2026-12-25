package composevet

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".next":        true,
	"__pycache__":  true,
}

// DetectFileKind returns the FileKind if path looks like a Dockerfile or Docker Compose YAML.
func DetectFileKind(path string) (FileKind, bool) {
	base := strings.ToLower(filepath.Base(path))
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
		return FileKindDockerfile, true
	}
	if base == "compose.yml" || base == "compose.yaml" ||
		base == "docker-compose.yml" || base == "docker-compose.yaml" ||
		(strings.HasPrefix(base, "docker-compose.") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))) ||
		(strings.HasPrefix(base, "compose.") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))) {
		return FileKindCompose, true
	}
	return "", false
}

// ScanPath walks a file or directory and lints all discovered Dockerfiles and Compose files.
func ScanPath(target string, opts Options) (Report, error) {
	info, err := os.Stat(target)
	if err != nil {
		return Report{}, fmt.Errorf("stat %s: %w", target, err)
	}

	type item struct {
		path string
		kind FileKind
	}
	var items []item

	if !info.IsDir() {
		kind, ok := DetectFileKind(target)
		if !ok {
			// Inspect content as fallback when a single file is explicitly passed.
			raw, rerr := os.ReadFile(target)
			if rerr != nil {
				return Report{}, rerr
			}
			kind = inferKindFromContent(string(raw))
		}
		items = append(items, item{path: target, kind: kind})
	} else {
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				if p != target && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if kind, ok := DetectFileKind(p); ok {
				items = append(items, item{path: p, kind: kind})
			}
			return nil
		})
		if err != nil {
			return Report{}, err
		}
	}

	sort.Slice(items, func(i, j int) bool { return items[i].path < items[j].path })

	rep := Report{
		Version: Version,
		Mode:    "check",
		Target:  target,
	}

	for _, it := range items {
		raw, rerr := os.ReadFile(it.path)
		if rerr != nil {
			return Report{}, fmt.Errorf("read %s: %w", it.path, rerr)
		}
		displayPath := it.path
		if info.IsDir() {
			if rel, relErr := filepath.Rel(target, it.path); relErr == nil {
				displayPath = filepath.ToSlash(rel)
			}
		} else {
			displayPath = filepath.ToSlash(it.path)
		}
		var fr FileReport
		if it.kind == FileKindCompose {
			fr = LintCompose(displayPath, string(raw), opts)
		} else {
			fr = LintDockerfile(displayPath, string(raw), opts)
		}
		rep.Files = append(rep.Files, fr)
		rep.Findings = append(rep.Findings, fr.Findings...)
	}

	finalizeReport(&rep)
	return rep, nil
}

// ScanGitDiff lints only Dockerfiles and Compose files added or modified since baseRef.
func ScanGitDiff(repoDir, baseRef string, opts Options) (Report, error) {
	if baseRef == "" {
		baseRef = "HEAD"
	}
	cmd := exec.Command("git", "diff", "--name-only", "--diff-filter=ACMRT", baseRef)
	cmd.Dir = repoDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return Report{}, fmt.Errorf("git diff %s: %w (%s)", baseRef, err, strings.TrimSpace(string(out)))
	}

	rep := Report{
		Version: Version,
		Mode:    "diff",
		Target:  baseRef,
	}

	seen := make(map[string]bool)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	sort.Strings(lines)
	for _, rel := range lines {
		rel = strings.TrimSpace(rel)
		if rel == "" || seen[rel] {
			continue
		}
		seen[rel] = true
		kind, ok := DetectFileKind(rel)
		if !ok {
			continue
		}
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		raw, rerr := os.ReadFile(full)
		if rerr != nil {
			continue
		}
		var fr FileReport
		if kind == FileKindCompose {
			fr = LintCompose(filepath.ToSlash(rel), string(raw), opts)
		} else {
			fr = LintDockerfile(filepath.ToSlash(rel), string(raw), opts)
		}
		rep.Files = append(rep.Files, fr)
		rep.Findings = append(rep.Findings, fr.Findings...)
	}

	finalizeReport(&rep)
	return rep, nil
}

// ScanDemo runs composevet against 4 realistic built-in showcase files (vulnerable & hardened).
func ScanDemo(opts Options) Report {
	type demoFile struct {
		path    string
		kind    FileKind
		content string
	}
	demos := []demoFile{
		{
			path: "compose.yaml",
			kind: FileKindCompose,
			content: `services:
  api:
    image: myorg/api:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      APP_ENV: production
      JWT_SECRET: s3cr3t-hardcoded-value
  postgres:
    image: postgres
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: supersecretpassword
`,
		},
		{
			path: "Dockerfile",
			kind: FileKindDockerfile,
			content: `FROM node:latest
WORKDIR /app
ENV API_KEY=demo_hardcoded_api_key_value
ADD https://example.com/install.sh /tmp/install.sh
RUN apt-get update && apt-get install -y curl && curl -fsSL https://example.com/setup.sh | sh
RUN chmod 777 /app
COPY . .
CMD ["node", "server.js"]
`,
		},
		{
			path: "Dockerfile.prod",
			kind: FileKindDockerfile,
			content: `FROM golang:1.24.2-alpine AS builder
WORKDIR /src
COPY go.mod .
COPY . .
RUN go build -o /out/server ./cmd/server

FROM alpine:3.21.3
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 appuser
COPY --from=builder /out/server /usr/local/bin/server
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/server"]
`,
		},
		{
			path: "compose.prod.yaml",
			kind: FileKindCompose,
			content: `services:
  api:
    image: ghcr.io/acme/api:1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    read_only: true
    cap_drop:
      - ALL
    environment:
      JWT_SECRET: ${JWT_SECRET}
    ports:
      - "127.0.0.1:8080:8080"
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:8080/healthz"]
    deploy:
      resources:
        limits:
          memory: 512M
  db:
    image: postgres:16.4-alpine
    # composevet:ignore CV006
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
    deploy:
      resources:
        limits:
          memory: 1G
`,
		},
	}

	rep := Report{
		Version: Version,
		Mode:    "demo",
		Target:  "demo://containers",
	}
	for _, d := range demos {
		var fr FileReport
		if d.kind == FileKindCompose {
			fr = LintCompose(d.path, d.content, opts)
		} else {
			fr = LintDockerfile(d.path, d.content, opts)
		}
		rep.Files = append(rep.Files, fr)
		rep.Findings = append(rep.Findings, fr.Findings...)
	}

	finalizeReport(&rep)
	return rep
}

func inferKindFromContent(content string) FileKind {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		up := strings.ToUpper(t)
		if strings.HasPrefix(up, "FROM ") || strings.HasPrefix(up, "ARG ") {
			return FileKindDockerfile
		}
		if strings.HasPrefix(t, "services:") || strings.HasPrefix(t, "version:") {
			return FileKindCompose
		}
	}
	return FileKindCompose
}

func finalizeReport(rep *Report) {
	rep.Summary.Files = len(rep.Files)
	for _, fr := range rep.Files {
		rep.Summary.Units += fr.Units
		rep.Summary.Errors += fr.Errors
		rep.Summary.Warnings += fr.Warnings
		rep.Summary.Infos += fr.Infos
		rep.Summary.Suppressed += fr.Suppressed
	}
	rep.Summary.Score, rep.Summary.Grade = computeScoreAndGrade(
		rep.Summary.Errors,
		rep.Summary.Warnings,
		rep.Summary.Infos,
	)
}
