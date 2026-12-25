package composevet

import (
	"strings"
)

// ComposeEntry captures a scalar/list value along with its 1-based line number and ignores.
type ComposeEntry struct {
	Key     string
	Value   string
	Line    int
	Raw     string
	Ignores map[string]bool
}

// ComposeService holds parsed security and reliability fields for one Compose service.
type ComposeService struct {
	Name           string
	Line           int
	Ignores        map[string]bool
	Image          *ComposeEntry
	HasBuild       bool
	Privileged     *ComposeEntry
	NetworkMode    *ComposeEntry
	PID            *ComposeEntry
	IPC            *ComposeEntry
	User           *ComposeEntry
	ReadOnly       *ComposeEntry
	Restart        *ComposeEntry
	HasHealthcheck bool
	HasMemLimit    bool
	Ports          []ComposeEntry
	Volumes        []ComposeEntry
	Environment    []ComposeEntry
	CapAdd         []ComposeEntry
	CapDrop        []ComposeEntry
	SecurityOpt    []ComposeEntry
}

// ParsedCompose holds parsed services from a docker-compose / compose YAML file.
type ParsedCompose struct {
	Services    []ComposeService
	FileIgnores map[string]bool
}

// ParseCompose parses docker-compose.yml / compose.yaml files using a zero-dependency
// indentation-aware YAML scanner focused on `services:` definitions.
func ParseCompose(content string) ParsedCompose {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	parsed := ParsedCompose{
		FileIgnores: make(map[string]bool),
	}

	inServices := false
	servicesIndent := -1
	serviceIndent := -1
	propIndent := -1

	curServiceIdx := -1
	curProp := ""
	var curPropIgnores map[string]bool
	inDeploy := false
	deployIndent := -1
	inResources := false
	resourcesIndent := -1
	inLimits := false
	limitsIndent := -1

	pendingIgnores := make(map[string]bool)

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if ig := ParseIgnoreDirective(trimmed); ig != nil {
				if !inServices && strings.Contains(strings.ToLower(trimmed), "file") {
					for k := range ig {
						parsed.FileIgnores[k] = true
					}
				} else {
					for k := range ig {
						pendingIgnores[k] = true
					}
				}
			}
			continue
		}

		indent := countIndent(raw)
		code, inlineComment := splitYAMLComment(trimmed)
		if ig := ParseIgnoreDirective(inlineComment); ig != nil {
			for k := range ig {
				pendingIgnores[k] = true
			}
		}

		lineIgnores := copyMap(pendingIgnores)
		pendingIgnores = make(map[string]bool)

		// Detect top-level section transitions.
		if !inServices {
			key, _, ok := splitYAMLKeyVal(code)
			if ok && key == "services" && indent == 0 {
				inServices = true
				servicesIndent = indent
			}
			continue
		}

		// Left `services:` block when indentation returns to servicesIndent or less.
		if indent <= servicesIndent {
			inServices = false
			curServiceIdx = -1
			curProp = ""
			curPropIgnores = nil
			key, _, ok := splitYAMLKeyVal(code)
			if ok && key == "services" && indent == 0 {
				inServices = true
				servicesIndent = indent
			}
			continue
		}

		// Determine service indentation from the first child under `services:`.
		if serviceIndent < 0 {
			serviceIndent = indent
		}

		// New service declaration.
		if indent == serviceIndent {
			key, _, ok := splitYAMLKeyVal(code)
			if ok && !strings.HasPrefix(code, "-") {
				svc := ComposeService{
					Name:    unquoteYAML(key),
					Line:    lineNum,
					Ignores: lineIgnores,
				}
				parsed.Services = append(parsed.Services, svc)
				curServiceIdx = len(parsed.Services) - 1
				propIndent = -1
				curProp = ""
				curPropIgnores = nil
				inDeploy, inResources, inLimits = false, false, false
			}
			continue
		}

		if curServiceIdx < 0 {
			continue
		}
		svc := &parsed.Services[curServiceIdx]

		if propIndent < 0 {
			propIndent = indent
		}

		// Direct property of a service (e.g. image:, ports:, privileged:, deploy:).
		if indent == propIndent && !strings.HasPrefix(code, "-") {
			key, val, ok := splitYAMLKeyVal(code)
			if !ok {
				continue
			}
			key = unquoteYAML(key)
			val = strings.TrimSpace(val)
			curProp = key
			curPropIgnores = lineIgnores
			inDeploy, inResources, inLimits = false, false, false

			switch key {
			case "image":
				svc.Image = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "build":
				svc.HasBuild = true
			case "privileged":
				svc.Privileged = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "network_mode":
				svc.NetworkMode = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "pid":
				svc.PID = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "ipc":
				svc.IPC = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "user":
				svc.User = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "read_only":
				svc.ReadOnly = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "restart":
				svc.Restart = &ComposeEntry{Key: key, Value: unquoteYAML(val), Line: lineNum, Raw: trimmed, Ignores: lineIgnores}
			case "healthcheck":
				svc.HasHealthcheck = true
			case "mem_limit":
				if val != "" {
					svc.HasMemLimit = true
				}
			case "deploy":
				inDeploy = true
				deployIndent = indent
			case "ports":
				for _, item := range parseFlowList(val) {
					svc.Ports = append(svc.Ports, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			case "volumes":
				for _, item := range parseFlowList(val) {
					svc.Volumes = append(svc.Volumes, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			case "cap_add":
				for _, item := range parseFlowList(val) {
					svc.CapAdd = append(svc.CapAdd, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			case "cap_drop":
				for _, item := range parseFlowList(val) {
					svc.CapDrop = append(svc.CapDrop, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			case "security_opt":
				for _, item := range parseFlowList(val) {
					svc.SecurityOpt = append(svc.SecurityOpt, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			case "environment":
				for _, item := range parseFlowList(val) {
					ek, ev := splitEnvString(item)
					svc.Environment = append(svc.Environment, ComposeEntry{Key: ek, Value: ev, Line: lineNum, Raw: trimmed, Ignores: lineIgnores})
				}
			}
			continue
		}

		// Nested lines inside a service property.
		if indent > propIndent {
			if inDeploy {
				if indent <= deployIndent {
					inDeploy, inResources, inLimits = false, false, false
				} else {
					if inLimits && indent <= limitsIndent {
						inLimits = false
					}
					if inResources && indent <= resourcesIndent {
						inResources = false
						inLimits = false
					}
					k, v, ok := splitYAMLKeyVal(code)
					if ok {
						k = unquoteYAML(k)
						switch {
						case k == "resources":
							inResources = true
							resourcesIndent = indent
						case inResources && k == "limits":
							inLimits = true
							limitsIndent = indent
						case inLimits && k == "memory" && strings.TrimSpace(v) != "":
							svc.HasMemLimit = true
						}
					}
				}
				continue
			}

			mergedIgnores := mergeMaps(curPropIgnores, lineIgnores)

			switch curProp {
			case "ports":
				if item, ok := parseListItem(code); ok {
					svc.Ports = append(svc.Ports, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				} else if k, v, ok := splitYAMLKeyVal(code); ok {
					k = unquoteYAML(k)
					if k == "published" || k == "target" || k == "host_ip" {
						svc.Ports = append(svc.Ports, ComposeEntry{Key: k, Value: unquoteYAML(v), Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
					}
				}
			case "volumes":
				if item, ok := parseListItem(code); ok {
					svc.Volumes = append(svc.Volumes, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				} else if k, v, ok := splitYAMLKeyVal(code); ok {
					k = unquoteYAML(k)
					if k == "source" || k == "target" {
						svc.Volumes = append(svc.Volumes, ComposeEntry{Key: k, Value: unquoteYAML(v), Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
					}
				}
			case "cap_add":
				if item, ok := parseListItem(code); ok {
					svc.CapAdd = append(svc.CapAdd, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				}
			case "cap_drop":
				if item, ok := parseListItem(code); ok {
					svc.CapDrop = append(svc.CapDrop, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				}
			case "security_opt":
				if item, ok := parseListItem(code); ok {
					svc.SecurityOpt = append(svc.SecurityOpt, ComposeEntry{Value: item, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				}
			case "environment":
				if item, ok := parseListItem(code); ok {
					ek, ev := splitEnvString(item)
					svc.Environment = append(svc.Environment, ComposeEntry{Key: ek, Value: ev, Line: lineNum, Raw: trimmed, Ignores: mergedIgnores})
				} else if k, v, ok := splitYAMLKeyVal(code); ok {
					svc.Environment = append(svc.Environment, ComposeEntry{
						Key:     unquoteYAML(k),
						Value:   unquoteYAML(v),
						Line:    lineNum,
						Raw:     trimmed,
						Ignores: mergedIgnores,
					})
				}
			case "healthcheck":
				if k, v, ok := splitYAMLKeyVal(code); ok && unquoteYAML(k) == "disable" && strings.EqualFold(unquoteYAML(v), "true") {
					svc.HasHealthcheck = false
				}
			}
		}
	}

	return parsed
}

func mergeMaps(a, b map[string]bool) map[string]bool {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[string]bool, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func countIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func splitYAMLComment(s string) (code, comment string) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i:])
			}
		}
	}
	return s, ""
}

func splitYAMLKeyVal(s string) (key, val string, ok bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

func parseListItem(code string) (string, bool) {
	if strings.HasPrefix(code, "- ") {
		return unquoteYAML(strings.TrimSpace(code[2:])), true
	}
	return "", false
}

func parseFlowList(val string) []string {
	v := strings.TrimSpace(val)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := unquoteYAML(strings.TrimSpace(p))
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func splitEnvString(item string) (key, val string) {
	idx := strings.IndexByte(item, '=')
	if idx < 0 {
		return strings.TrimSpace(item), ""
	}
	return strings.TrimSpace(item[:idx]), unquoteYAML(strings.TrimSpace(item[idx+1:]))
}
