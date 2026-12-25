package composevet

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func hasRule(fr FileReport, ruleID string) bool {
	for _, f := range fr.Findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestComposeRulesPositiveAndSafe(t *testing.T) {
	tests := []struct {
		name     string
		ruleID   string
		badYAML  string
		goodYAML string
	}{
		{
			name:   "CV001_privileged",
			ruleID: "CV001",
			badYAML: `services:
  app:
    image: alpine:3.21
    privileged: true
`,
			goodYAML: `services:
  app:
    image: alpine:3.21
    privileged: false
`,
		},
		{
			name:   "CV002_docker_socket",
			ruleID: "CV002",
			badYAML: `services:
  ci:
    image: alpine:3.21
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`,
			goodYAML: `services:
  ci:
    image: alpine:3.21
    volumes:
      - ./data:/data:ro
`,
		},
		{
			name:   "CV003_host_namespace",
			ruleID: "CV003",
			badYAML: `services:
  net:
    image: alpine:3.21
    network_mode: host
`,
			goodYAML: `services:
  net:
    image: alpine:3.21
    network_mode: bridge
`,
		},
		{
			name:   "CV004_dangerous_caps_and_seccomp",
			ruleID: "CV004",
			badYAML: `services:
  dbg:
    image: alpine:3.21
    cap_add:
      - SYS_ADMIN
    security_opt:
      - seccomp:unconfined
`,
			goodYAML: `services:
  dbg:
    image: alpine:3.21
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
`,
		},
		{
			name:   "CV005_hardcoded_secret_vs_interpolation",
			ruleID: "CV005",
			badYAML: `services:
  api:
    image: alpine:3.21
    environment:
      POSTGRES_PASSWORD: hard_coded_prod_password
`,
			goodYAML: `services:
  api:
    image: alpine:3.21
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
`,
		},
		{
			name:   "CV006_exposed_datastore_port",
			ruleID: "CV006",
			badYAML: `services:
  db:
    image: postgres:16.4-alpine
    ports:
      - "5432:5432"
`,
			goodYAML: `services:
  db:
    image: postgres:16.4-alpine
    ports:
      - "127.0.0.1:5432:5432"
`,
		},
		{
			name:   "CV007_unpinned_image",
			ruleID: "CV007",
			badYAML: `services:
  web:
    image: nginx:latest
`,
			goodYAML: `services:
  web:
    image: nginx:1.27.3-alpine
`,
		},
		{
			name:   "CV008_missing_guardrails",
			ruleID: "CV008",
			badYAML: `services:
  worker:
    image: alpine:3.21
`,
			goodYAML: `services:
  worker:
    image: alpine:3.21
    healthcheck:
      test: ["CMD", "true"]
    deploy:
      resources:
        limits:
          memory: 256M
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			badRep := LintCompose("compose.yaml", tc.badYAML, Options{})
			if !hasRule(badRep, tc.ruleID) {
				t.Fatalf("expected %s on bad YAML, got %+v", tc.ruleID, badRep.Findings)
			}
			goodRep := LintCompose("compose.yaml", tc.goodYAML, Options{})
			if hasRule(goodRep, tc.ruleID) {
				t.Fatalf("unexpected %s on safe YAML, got %+v", tc.ruleID, goodRep.Findings)
			}
		})
	}
}

func TestDockerfileRulesPositiveAndSafe(t *testing.T) {
	tests := []struct {
		name   string
		ruleID string
		badDF  string
		goodDF string
	}{
		{
			name:   "CV009_root_user_and_scratch_exemption",
			ruleID: "CV009",
			badDF: `FROM alpine:3.21
CMD ["sh"]
`,
			goodDF: `FROM alpine:3.21
USER 10001:10001
CMD ["sh"]
`,
		},
		{
			name:   "CV010_hardcoded_secret_in_env_arg",
			ruleID: "CV010",
			badDF: `FROM alpine:3.21
ENV JWT_SECRET=supersecretvalue123
USER 10001
`,
			goodDF: `FROM alpine:3.21
ARG BUILD_VERSION=1.2.3
ENV APP_ENV=production
USER 10001
`,
		},
		{
			name:   "CV011_pipe_to_shell",
			ruleID: "CV011",
			badDF: `FROM alpine:3.21
RUN curl -fsSL https://example.com/install.sh | bash
USER 10001
`,
			goodDF: `FROM alpine:3.21
RUN apk add --no-cache curl
USER 10001
`,
		},
		{
			name:   "CV012_unpinned_from_and_multistage_alias",
			ruleID: "CV012",
			badDF: `FROM node:latest
USER 1000
`,
			goodDF: `FROM golang:1.24.2-alpine AS builder
RUN echo build
FROM builder AS runtime
USER 1000
`,
		},
		{
			name:   "CV013_add_vs_copy_and_local_tar",
			ruleID: "CV013",
			badDF: `FROM alpine:3.21
ADD config.yaml /app/config.yaml
USER 1000
`,
			goodDF: `FROM alpine:3.21
COPY config.yaml /app/config.yaml
ADD bundle.tar.gz /app/
USER 1000
`,
		},
		{
			name:   "CV014_unclean_apt_and_apk",
			ruleID: "CV014",
			badDF: `FROM debian:12.8-slim
RUN apt-get update && apt-get install -y curl
USER 1000
`,
			goodDF: `FROM debian:12.8-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
USER 1000
`,
		},
		{
			name:   "CV015_sudo_and_chmod_777",
			ruleID: "CV015",
			badDF: `FROM alpine:3.21
RUN chmod 777 /app
USER 1000
`,
			goodDF: `FROM alpine:3.21
RUN chmod 755 /app
USER 1000
`,
		},
		{
			name:   "CV016_missing_healthcheck",
			ruleID: "CV016",
			badDF: `FROM alpine:3.21
USER 1000
CMD ["sh"]
`,
			goodDF: `FROM alpine:3.21
USER 1000
HEALTHCHECK CMD true
CMD ["sh"]
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			badRep := LintDockerfile("Dockerfile", tc.badDF, Options{})
			if !hasRule(badRep, tc.ruleID) {
				t.Fatalf("expected %s on bad Dockerfile, got %+v", tc.ruleID, badRep.Findings)
			}
			goodRep := LintDockerfile("Dockerfile", tc.goodDF, Options{})
			if hasRule(goodRep, tc.ruleID) {
				t.Fatalf("unexpected %s on safe Dockerfile, got %+v", tc.ruleID, goodRep.Findings)
			}
		})
	}

	// FROM scratch final stage should NOT trigger CV009, CV012, or CV016.
	scratchDF := `FROM golang:1.24.2-alpine AS builder
RUN echo build
FROM scratch
COPY --from=builder /bin/app /app
ENTRYPOINT ["/app"]
`
	scratchRep := LintDockerfile("Dockerfile", scratchDF, Options{})
	if len(scratchRep.Findings) != 0 {
		t.Fatalf("expected 0 findings on scratch multi-stage Dockerfile, got %+v", scratchRep.Findings)
	}
}

func TestInlineIgnoreDirectives(t *testing.T) {
	compose := `services:
  db:
    image: postgres:16.4-alpine
    # composevet:ignore CV006
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD", "true"]
`
	rep := LintCompose("compose.yaml", compose, Options{})
	if hasRule(rep, "CV006") {
		t.Fatalf("expected CV006 to be suppressed, got %+v", rep.Findings)
	}
	if rep.Suppressed != 1 {
		t.Fatalf("expected Suppressed=1, got %d", rep.Suppressed)
	}

	df := `FROM alpine:3.21
# composevet:ignore CV015
RUN chmod 777 /tmp/shared
USER 1000
HEALTHCHECK CMD true
`
	dfRep := LintDockerfile("Dockerfile", df, Options{})
	if hasRule(dfRep, "CV015") {
		t.Fatalf("expected CV015 to be suppressed, got %+v", dfRep.Findings)
	}
	if dfRep.Suppressed != 1 {
		t.Fatalf("expected Suppressed=1, got %d", dfRep.Suppressed)
	}
}

func TestScanDemoAndRenderers(t *testing.T) {
	rep := ScanDemo(Options{})
	if rep.Summary.Files != 4 {
		t.Fatalf("expected 4 demo files, got %d", rep.Summary.Files)
	}
	if rep.Summary.Errors == 0 || rep.Summary.Warnings == 0 || rep.Summary.Suppressed != 1 {
		t.Fatalf("unexpected demo summary: %+v", rep.Summary)
	}

	txt := RenderText(rep, false)
	if !strings.Contains(txt, "composevet v"+Version) || !strings.Contains(txt, "CV001") {
		t.Fatalf("unexpected text output:\n%s", txt)
	}

	js, err := RenderJSON(rep)
	if err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Summary.Files != 4 {
		t.Fatalf("expected 4 files in JSON, got %d", decoded.Summary.Files)
	}

	md := RenderMarkdown(rep)
	if !strings.Contains(md, "| Severity | Rule |") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}

	sarif, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF error: %v", err)
	}
	if !strings.Contains(sarif, `"version": "2.1.0"`) || !strings.Contains(sarif, `"ruleId": "CV001"`) {
		t.Fatalf("unexpected SARIF output:\n%s", sarif)
	}

	htmlOut := RenderHTML(rep)
	if !strings.Contains(htmlOut, "<!DOCTYPE html>") || !strings.Contains(htmlOut, "filterSev") {
		t.Fatalf("unexpected HTML output")
	}
}

func TestScanPathAndGitDiff(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	// Commit an old vulnerable compose file on main.
	oldCompose := "services:\n  old:\n    image: alpine:latest\n    privileged: true\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(oldCompose), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	// Add a new Dockerfile without committing yet.
	newDF := "FROM alpine:3.21\nRUN curl -fsSL https://example.com/a.sh | sh\nUSER 1000\nHEALTHCHECK CMD true\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(newDF), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "Dockerfile")
	runGit("commit", "-m", "add dockerfile")

	// ScanPath sees both files.
	fullRep, err := ScanPath(dir, Options{})
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if fullRep.Summary.Files != 2 {
		t.Fatalf("expected 2 files in ScanPath, got %d", fullRep.Summary.Files)
	}

	// ScanGitDiff HEAD~1 sees only the newly added Dockerfile!
	diffRep, err := ScanGitDiff(dir, "HEAD~1", Options{})
	if err != nil {
		t.Fatalf("ScanGitDiff failed: %v", err)
	}
	if diffRep.Summary.Files != 1 || diffRep.Files[0].Path != "Dockerfile" {
		t.Fatalf("expected only Dockerfile in diff, got %+v", diffRep.Files)
	}
	if !hasRule(diffRep.Files[0], "CV011") {
		t.Fatalf("expected CV011 on new Dockerfile, got %+v", diffRep.Files[0].Findings)
	}
}
