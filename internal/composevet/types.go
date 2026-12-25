package composevet

// Version is the semantic version of composevet.
const Version = "0.1.0"

// Severity ranks finding impact.
type Severity string

const (
	SeverityError Severity = "error"
	SeverityWarn  Severity = "warn"
	SeverityInfo  Severity = "info"
)

// Category classifies the risk domain of a rule.
type Category string

const (
	CategorySecurity    Category = "security"
	CategorySupplyChain Category = "supply-chain"
	CategoryReliability Category = "reliability"
	CategoryImageSize   Category = "image-size"
)

// FileKind identifies the kind of container config file scanned.
type FileKind string

const (
	FileKindCompose    FileKind = "compose"
	FileKindDockerfile FileKind = "dockerfile"
)

// Rule describes a built-in container security or reliability check.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Target      FileKind `json:"target"`
	Severity    Severity `json:"severity"`
	Category    Category `json:"category"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
}

// Finding represents a single rule violation on a specific file and line.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Severity    Severity `json:"severity"`
	Category    Category `json:"category"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Subject     string   `json:"subject,omitempty"`
	Message     string   `json:"message"`
	Snippet     string   `json:"snippet,omitempty"`
	Remediation string   `json:"remediation"`
}

// FileReport summarizes findings for one Dockerfile or Compose file.
type FileReport struct {
	Path       string    `json:"path"`
	Kind       FileKind  `json:"kind"`
	Units      int       `json:"units"` // services count for compose, stages count for dockerfile
	Errors     int       `json:"errors"`
	Warnings   int       `json:"warnings"`
	Infos      int       `json:"infos"`
	Suppressed int       `json:"suppressed"`
	Findings   []Finding `json:"findings"`
}

// Summary aggregates metrics across all scanned files.
type Summary struct {
	Files      int    `json:"files"`
	Units      int    `json:"units"`
	Errors     int    `json:"errors"`
	Warnings   int    `json:"warnings"`
	Infos      int    `json:"infos"`
	Suppressed int    `json:"suppressed"`
	Score      int    `json:"score"`
	Grade      string `json:"grade"`
}

// Report is the complete analysis result for a scan invocation.
type Report struct {
	Version  string       `json:"version"`
	Mode     string       `json:"mode"`
	Target   string       `json:"target"`
	Summary  Summary      `json:"summary"`
	Files    []FileReport `json:"files"`
	Findings []Finding    `json:"findings"`
}

// Options customizes scanning and rule execution.
type Options struct {
	DisabledRules map[string]bool
}

// SeverityRank maps severity to a comparable integer.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarn:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseIgnoreDirective parses `# composevet:ignore CV001,CV006` or `# composevet:ignore all`.
func ParseIgnoreDirective(comment string) map[string]bool {
	lower := comment
	idx := indexFold(lower, "composevet:ignore")
	if idx < 0 {
		return nil
	}
	rest := trimSpace(comment[idx+len("composevet:ignore"):])
	if rest == "" {
		return map[string]bool{"ALL": true}
	}
	out := make(map[string]bool)
	for _, tok := range splitFieldsAndCommas(rest) {
		up := toUpperASCII(tok)
		if up == "*" || up == "ALL" {
			out["ALL"] = true
		} else if up != "" {
			out[up] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func indexFold(s, needle string) int {
	nl := len(needle)
	if nl == 0 || len(s) < nl {
		return -1
	}
	for i := 0; i <= len(s)-nl; i++ {
		match := true
		for j := 0; j < nl; j++ {
			a := s[i+j]
			b := needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

func splitFieldsAndCommas(s string) []string {
	var parts []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		sep := c == ',' || c == ' ' || c == '\t' || c == ';'
		if sep {
			if start >= 0 {
				parts = append(parts, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		parts = append(parts, s[start:])
	}
	return parts
}

func toUpperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}
