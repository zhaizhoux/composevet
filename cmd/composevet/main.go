package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/composevet/internal/composevet"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "composevet v%s\n", composevet.Version)
		return 0
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	default:
		// Convenience: `composevet --demo` or `composevet .` delegates to `check`.
		if strings.HasPrefix(sub, "-") || pathExists(sub) {
			return runCheck(args, stdout, stderr)
		}
		fmt.Fprintf(stderr, "composevet: unknown command %q (run `composevet --help`)\n", sub)
		return 2
	}
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text|json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rules := composevet.AllRules()
	if *format == "json" {
		b, err := json.MarshalIndent(rules, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "composevet: encode json: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	fmt.Fprintf(stdout, "composevet v%s — Built-in Container Security & Reliability Rules (%d)\n\n", composevet.Version, len(rules))
	for _, r := range rules {
		fmt.Fprintf(stdout, "  %-6s  %-5s  %-10s  %-14s  %s\n",
			r.ID, strings.ToUpper(string(r.Severity)), string(r.Target), "["+string(r.Category)+"]", r.Name)
		fmt.Fprintf(stdout, "          %s\n", r.Description)
	}
	return 0
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	demo := fs.Bool("demo", false, "run on built-in showcase Compose & Dockerfile fixtures")
	format := fs.String("format", "text", "output format: text|json|markdown|sarif")
	htmlPath := fs.String("html", "", "write standalone interactive HTML report to file")
	failOn := fs.String("fail-on", "error", "exit 1 threshold: error|warn|info|none")
	disable := fs.String("disable", "", "comma-separated rule IDs to disable (e.g. CV008,CV016)")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in text output")

	if err := fs.Parse(reorderFlags(args)); err != nil {
		return 2
	}

	opts := composevet.Options{
		DisabledRules: parseDisableList(*disable),
	}

	var rep composevet.Report
	var err error
	if *demo {
		rep = composevet.ScanDemo(opts)
	} else {
		target := "."
		if fs.NArg() > 0 {
			target = fs.Arg(0)
		}
		rep, err = composevet.ScanPath(target, opts)
		if err != nil {
			fmt.Fprintf(stderr, "composevet: %v\n", err)
			return 2
		}
	}

	return emitAndExit(rep, *format, *htmlPath, *failOn, *noColor, stdout, stderr)
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text|json|markdown|sarif")
	htmlPath := fs.String("html", "", "write standalone interactive HTML report to file")
	failOn := fs.String("fail-on", "error", "exit 1 threshold: error|warn|info|none")
	disable := fs.String("disable", "", "comma-separated rule IDs to disable")
	dir := fs.String("dir", ".", "git repository root directory")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in text output")

	if err := fs.Parse(reorderFlags(args)); err != nil {
		return 2
	}

	baseRef := "HEAD"
	if fs.NArg() > 0 {
		baseRef = fs.Arg(0)
	}
	opts := composevet.Options{
		DisabledRules: parseDisableList(*disable),
	}
	rep, err := composevet.ScanGitDiff(*dir, baseRef, opts)
	if err != nil {
		fmt.Fprintf(stderr, "composevet: %v\n", err)
		return 2
	}
	return emitAndExit(rep, *format, *htmlPath, *failOn, *noColor, stdout, stderr)
}

func emitAndExit(rep composevet.Report, format, htmlPath, failOn string, noColor bool, stdout, stderr io.Writer) int {
	var out string
	var err error
	switch strings.ToLower(format) {
	case "text", "":
		useColor := !noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
		out = composevet.RenderText(rep, useColor)
	case "json":
		out, err = composevet.RenderJSON(rep)
	case "markdown", "md":
		out = composevet.RenderMarkdown(rep)
	case "sarif":
		out, err = composevet.RenderSARIF(rep)
	default:
		fmt.Fprintf(stderr, "composevet: unsupported format %q (expected text|json|markdown|sarif)\n", format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "composevet: render %s: %v\n", format, err)
		return 2
	}
	fmt.Fprint(stdout, out)

	if htmlPath != "" {
		if werr := os.WriteFile(htmlPath, []byte(composevet.RenderHTML(rep)), 0o644); werr != nil {
			fmt.Fprintf(stderr, "composevet: write html report: %v\n", werr)
			return 2
		}
	}

	if shouldFail(rep, failOn) {
		return 1
	}
	return 0
}

func shouldFail(rep composevet.Report, failOn string) bool {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none", "off":
		return false
	case "info":
		return rep.Summary.Errors > 0 || rep.Summary.Warnings > 0 || rep.Summary.Infos > 0
	case "warn", "warning":
		return rep.Summary.Errors > 0 || rep.Summary.Warnings > 0
	default: // "error"
		return rep.Summary.Errors > 0
	}
}

func parseDisableList(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, tok := range strings.Split(raw, ",") {
		t := strings.ToUpper(strings.TrimSpace(tok))
		if t != "" {
			out[t] = true
		}
	}
	return out
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// reorderFlags moves flags before positional arguments so Go's stdlib flag parser
// supports both `composevet check --format json ./dir` and `composevet check ./dir --format json`.
func reorderFlags(args []string) []string {
	boolFlags := map[string]bool{
		"-demo": true, "--demo": true,
		"-no-color": true, "--no-color": true,
		"-h": true, "--help": true,
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `composevet v%s — Zero-dependency Docker Compose & Dockerfile security linter

Usage:
  composevet check [path] [flags]    Audit Dockerfiles & Compose files (default: .)
  composevet check --demo            Run on built-in showcase fixtures (zero setup)
  composevet diff [git-ref] [flags]  Audit only container files changed since git-ref (default: HEAD)
  composevet rules [--format json]   List all 16 built-in rules (CV001-CV016)
  composevet version                 Print version

Flags:
  --format text|json|markdown|sarif  Output format (default: text)
  --html <file>                      Write standalone interactive HTML report
  --fail-on error|warn|info|none     Exit 1 threshold (default: error)
  --disable CV008,CV016              Comma-separated rule IDs to skip
  --no-color                         Disable ANSI terminal colors
`, composevet.Version)
}
