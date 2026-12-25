package composevet

import (
	"strings"
)

// DockerInstruction represents a single logical instruction in a Dockerfile.
type DockerInstruction struct {
	Keyword string
	Args    string
	Raw     string
	Line    int
	Stage   int // 0-based stage index (-1 before first FROM)
	Ignores map[string]bool
}

// DockerStage represents one FROM stage in a Dockerfile.
type DockerStage struct {
	Index           int
	Name            string
	BaseImage       string
	Line            int
	HasUser         bool
	LastUser        string
	LastUserLine    int
	HasHealthcheck  bool
	HealthcheckNone bool
	Instructions    []DockerInstruction
	Ignores         map[string]bool
}

// ParsedDockerfile holds parsed stages and instructions from a Dockerfile.
type ParsedDockerfile struct {
	Stages       []DockerStage
	Instructions []DockerInstruction
	FileIgnores  map[string]bool
}

// ParseDockerfile parses a Dockerfile with backslash line continuations,
// multi-stage FROM tracking, and inline `# composevet:ignore` directives.
func ParseDockerfile(content string) ParsedDockerfile {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	parsed := ParsedDockerfile{
		FileIgnores: make(map[string]bool),
	}

	pendingIgnores := make(map[string]bool)
	seenInstruction := false
	currentStage := -1

	i := 0
	for i < len(rawLines) {
		lineNum := i + 1
		trimmed := strings.TrimSpace(rawLines[i])
		if trimmed == "" {
			if !seenInstruction {
				// Keep file-level ignores across blank lines at top of file.
			} else {
				pendingIgnores = make(map[string]bool)
			}
			i++
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if ig := ParseIgnoreDirective(trimmed); ig != nil {
				if !seenInstruction && strings.Contains(strings.ToLower(trimmed), "file") {
					for k := range ig {
						parsed.FileIgnores[k] = true
					}
				} else {
					for k := range ig {
						pendingIgnores[k] = true
					}
				}
			}
			i++
			continue
		}

		// Accumulate backslash-continued lines (ignoring comment lines in between).
		var combined strings.Builder
		startLine := lineNum
		for i < len(rawLines) {
			cur := rawLines[i]
			curTrim := strings.TrimSpace(cur)
			if i > startLine-1 && strings.HasPrefix(curTrim, "#") {
				if ig := ParseIgnoreDirective(curTrim); ig != nil {
					for k := range ig {
						pendingIgnores[k] = true
					}
				}
				i++
				continue
			}
			rtrim := strings.TrimRight(cur, " \t")
			if strings.HasSuffix(rtrim, "\\") {
				piece := strings.TrimSpace(strings.TrimSuffix(rtrim, "\\"))
				if combined.Len() > 0 && piece != "" {
					combined.WriteByte(' ')
				}
				combined.WriteString(piece)
				i++
				continue
			}
			piece := strings.TrimSpace(cur)
			if combined.Len() > 0 && piece != "" {
				combined.WriteByte(' ')
			}
			combined.WriteString(piece)
			i++
			break
		}

		full := strings.TrimSpace(combined.String())
		if full == "" {
			continue
		}
		seenInstruction = true

		kw, args := splitInstruction(full)
		kw = strings.ToUpper(kw)

		instIgnores := make(map[string]bool, len(pendingIgnores))
		for k := range pendingIgnores {
			instIgnores[k] = true
		}
		pendingIgnores = make(map[string]bool)

		if kw == "FROM" {
			baseImg, stageAlias := parseFromArgs(args)
			currentStage = len(parsed.Stages)
			st := DockerStage{
				Index:     currentStage,
				Name:      stageAlias,
				BaseImage: baseImg,
				Line:      startLine,
				Ignores:   copyMap(instIgnores),
			}
			parsed.Stages = append(parsed.Stages, st)
		}

		inst := DockerInstruction{
			Keyword: kw,
			Args:    args,
			Raw:     full,
			Line:    startLine,
			Stage:   currentStage,
			Ignores: instIgnores,
		}
		parsed.Instructions = append(parsed.Instructions, inst)

		if currentStage >= 0 {
			st := &parsed.Stages[currentStage]
			st.Instructions = append(st.Instructions, inst)
			switch kw {
			case "USER":
				st.HasUser = true
				st.LastUser = strings.TrimSpace(args)
				st.LastUserLine = startLine
			case "HEALTHCHECK":
				st.HasHealthcheck = true
				if strings.EqualFold(strings.TrimSpace(args), "NONE") {
					st.HealthcheckNone = true
				}
			}
		}
	}

	return parsed
}

func splitInstruction(line string) (string, string) {
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return line, ""
	}
	return line[:idx], strings.TrimSpace(line[idx+1:])
}

func parseFromArgs(args string) (image string, alias string) {
	fields := strings.Fields(args)
	var positional []string
	for _, f := range fields {
		if strings.HasPrefix(f, "--") {
			continue
		}
		positional = append(positional, f)
	}
	if len(positional) >= 1 {
		image = positional[0]
	}
	for i := 1; i+1 < len(positional); i++ {
		if strings.EqualFold(positional[i], "AS") {
			alias = positional[i+1]
			break
		}
	}
	return image, alias
}

func copyMap(m map[string]bool) map[string]bool {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
