package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zhaizhoux/composevet/internal/composevet"
)

func TestCLIDemoFormatsAndExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), composevet.Version) {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	htmlFile := filepath.Join(t.TempDir(), "report.html")
	code := run([]string{"check", "--demo", "--no-color", "--html", htmlFile}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1 on demo errors, got %d (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "CV001") || !strings.Contains(out.String(), "CV009") {
		t.Fatalf("expected CV001 and CV009 in demo text output:\n%s", out.String())
	}
	if _, err := os.Stat(htmlFile); err != nil {
		t.Fatalf("expected HTML report file to exist: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--demo", "--format", "sarif", "--fail-on", "none"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("sarif demo failed: code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"rules", "--format", "json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("rules json failed: code=%d err=%q", code, errBuf.String())
	}
	var rules []composevet.Rule
	if err := json.Unmarshal(out.Bytes(), &rules); err != nil || len(rules) != 16 {
		t.Fatalf("expected 16 rules in JSON, got len=%d err=%v", len(rules), err)
	}
}

func TestCLICheckDirectoryAndDisable(t *testing.T) {
	dir := t.TempDir()
	df := "FROM alpine:3.21\nUSER 10001\nCMD [\"sh\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// Only CV016 (info) triggers, so --fail-on error returns 0 and --fail-on info returns 1.
	if code := run([]string{"check", dir, "--fail-on", "error", "--no-color"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for info-only finding, got %d", code)
	}
	out.Reset()
	if code := run([]string{"check", dir, "--fail-on", "info", "--no-color"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 with --fail-on info, got %d", code)
	}
	out.Reset()
	if code := run([]string{"check", dir, "--disable", "CV016", "--fail-on", "info", "--no-color"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 when CV016 disabled, got %d", code)
	}
}
