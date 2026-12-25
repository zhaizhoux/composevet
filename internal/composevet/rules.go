package composevet

import (
	"fmt"
	"regexp"
	"strings"
)

var allRules = []Rule{
	{
		ID:          "CV001",
		Name:        "compose-privileged",
		Target:      FileKindCompose,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Service sets `privileged: true`, granting full host root capabilities and device access.",
		Remediation: "Remove `privileged: true`; grant only specific Linux capabilities via `cap_drop: [ALL]` + minimal `cap_add`.",
	},
	{
		ID:          "CV002",
		Name:        "compose-docker-socket",
		Target:      FileKindCompose,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Service mounts the host Docker daemon socket (`docker.sock`), allowing trivial container escape to host root.",
		Remediation: "Remove the `/var/run/docker.sock` mount or route requests through a restricted read-only socket proxy.",
	},
	{
		ID:          "CV003",
		Name:        "compose-host-namespace",
		Target:      FileKindCompose,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Service shares a host namespace (`network_mode: host`, `pid: host`, or `ipc: host`), weakening container isolation.",
		Remediation: "Use bridge networks with explicit port bindings and keep container PID/IPC namespaces isolated.",
	},
	{
		ID:          "CV004",
		Name:        "compose-dangerous-cap-or-secopt",
		Target:      FileKindCompose,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Service adds high-risk Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `ALL`) or disables seccomp/AppArmor.",
		Remediation: "Drop all capabilities (`cap_drop: [ALL]`), add only minimal needed caps (e.g. `NET_BIND_SERVICE`), and keep default seccomp/AppArmor profiles enabled.",
	},
	{
		ID:          "CV005",
		Name:        "compose-hardcoded-secret",
		Target:      FileKindCompose,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Compose service hardcodes a credential/secret literal in `environment` instead of using `${VAR}` interpolation or Docker secrets.",
		Remediation: "Reference `${SECRET_VAR}` from a `.env` file excluded from Git or mount secrets via Compose `secrets:`.",
	},
	{
		ID:          "CV006",
		Name:        "compose-exposed-datastore-port",
		Target:      FileKindCompose,
		Severity:    SeverityWarn,
		Category:    CategorySecurity,
		Description: "Sensitive database/cache port (Postgres, MySQL, Redis, MongoDB, Elasticsearch, etcd) is published on all interfaces (`0.0.0.0`).",
		Remediation: "Bind sensitive datastore ports to loopback (`127.0.0.1:5432:5432`) or keep them internal to a Compose bridge network.",
	},
	{
		ID:          "CV007",
		Name:        "compose-unpinned-image",
		Target:      FileKindCompose,
		Severity:    SeverityWarn,
		Category:    CategorySupplyChain,
		Description: "Service image uses `:latest` or omits an explicit version tag/digest, risking silent breaking or supply-chain changes.",
		Remediation: "Pin the image to an explicit version tag or immutable digest (e.g. `postgres:16.4-alpine@sha256:...`).",
	},
	{
		ID:          "CV008",
		Name:        "compose-missing-guardrails",
		Target:      FileKindCompose,
		Severity:    SeverityInfo,
		Category:    CategoryReliability,
		Description: "Service lacks production reliability guardrails (`healthcheck` and memory limit via `deploy.resources.limits.memory` or `mem_limit`).",
		Remediation: "Define a `healthcheck` and `deploy.resources.limits.memory` (plus a `restart` policy) so orchestrators detect unhealthy or runaway containers.",
	},
	{
		ID:          "CV009",
		Name:        "dockerfile-root-user",
		Target:      FileKindDockerfile,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Final runtime stage runs as `root` (missing non-root `USER` instruction or explicit `USER root`/`USER 0`).",
		Remediation: "Create an unprivileged user and switch to it before `CMD`/`ENTRYPOINT` (e.g. `USER 65532:65532` or `USER appuser`).",
	},
	{
		ID:          "CV010",
		Name:        "dockerfile-hardcoded-secret",
		Target:      FileKindDockerfile,
		Severity:    SeverityError,
		Category:    CategorySecurity,
		Description: "Dockerfile bakes a secret/credential literal into `ENV` or `ARG`, permanently persisting it in image layers/history.",
		Remediation: "Inject secrets at runtime via environment variables or use BuildKit `--mount=type=secret` during build.",
	},
	{
		ID:          "CV011",
		Name:        "dockerfile-pipe-to-shell",
		Target:      FileKindDockerfile,
		Severity:    SeverityError,
		Category:    CategorySupplyChain,
		Description: "`RUN` pipes an unverified remote script directly into a shell (`curl ... | sh` / `wget ... | bash`).",
		Remediation: "Download the artifact, verify its SHA-256 checksum (`sha256sum -c`), and execute or install from a pinned package release.",
	},
	{
		ID:          "CV012",
		Name:        "dockerfile-unpinned-from",
		Target:      FileKindDockerfile,
		Severity:    SeverityWarn,
		Category:    CategorySupplyChain,
		Description: "`FROM` base image uses `:latest` or omits an explicit tag/digest, breaking reproducible builds.",
		Remediation: "Pin `FROM` to a specific minor/patch tag or `@sha256:` digest (e.g. `golang:1.24.2-alpine`).",
	},
	{
		ID:          "CV013",
		Name:        "dockerfile-add-instead-of-copy",
		Target:      FileKindDockerfile,
		Severity:    SeverityWarn,
		Category:    CategorySecurity,
		Description: "`ADD` is used for a remote URL or regular local file instead of `COPY`, risking unexpected tar extraction or unverified downloads.",
		Remediation: "Use `COPY` for local files; for remote files use `RUN curl -fsSL ...` with checksum verification.",
	},
	{
		ID:          "CV014",
		Name:        "dockerfile-unclean-pkg-cache",
		Target:      FileKindDockerfile,
		Severity:    SeverityWarn,
		Category:    CategoryImageSize,
		Description: "Package installation bloats image layers (`apt-get install` without `--no-install-recommends` or `/var/lib/apt/lists/*` cleanup, or `apk add` without `--no-cache`).",
		Remediation: "Use `apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*` or `apk add --no-cache ...` in the same `RUN` layer.",
	},
	{
		ID:          "CV015",
		Name:        "dockerfile-sudo-or-chmod-777",
		Target:      FileKindDockerfile,
		Severity:    SeverityWarn,
		Category:    CategorySecurity,
		Description: "`RUN` invokes `sudo` or sets world-writable permissions (`chmod 777` / `chmod a+rwx`).",
		Remediation: "Run privileged setup steps before switching `USER`, and apply least-privilege permissions (`chmod 755` / `644` + `chown`).",
	},
	{
		ID:          "CV016",
		Name:        "dockerfile-missing-healthcheck",
		Target:      FileKindDockerfile,
		Severity:    SeverityInfo,
		Category:    CategoryReliability,
		Description: "Final runtime stage does not define a `HEALTHCHECK` instruction (or disables it with `HEALTHCHECK NONE`).",
		Remediation: "Add a `HEALTHCHECK --interval=30s --timeout=3s CMD ...` instruction for runtime liveness detection.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(allRules))
	for _, r := range allRules {
		m[r.ID] = r
	}
	return m
}()

// AllRules returns a copy of all built-in composevet rules.
func AllRules() []Rule {
	out := make([]Rule, len(allRules))
	copy(out, allRules)
	return out
}

var (
	dangerousCaps = map[string]bool{
		"ALL":             true,
		"SYS_ADMIN":       true,
		"NET_ADMIN":       true,
		"SYS_PTRACE":      true,
		"SYS_MODULE":      true,
		"SYS_RAWIO":       true,
		"DAC_OVERRIDE":    true,
		"DAC_READ_SEARCH": true,
		"CAP_SYS_ADMIN":   true,
		"CAP_NET_ADMIN":   true,
		"CAP_SYS_PTRACE":  true,
		"CAP_SYS_MODULE":  true,
		"CAP_SYS_RAWIO":   true,
	}

	sensitiveDatastorePorts = map[string]string{
		"5432":  "PostgreSQL",
		"3306":  "MySQL",
		"6379":  "Redis",
		"27017": "MongoDB",
		"9200":  "Elasticsearch",
		"2379":  "etcd",
		"11211": "Memcached",
		"5672":  "RabbitMQ",
		"9042":  "Cassandra",
	}

	reSecretKey     = regexp.MustCompile(`(?i)(^|_)(PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|JWT_SECRET|DATABASE_URL|DSN|TOKEN)$`)
	reSecretValHint = regexp.MustCompile(`(?i)^(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY)`)
	rePipeToShell   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(sh|bash|zsh|ash|dash|ksh)\b`)
	reAptInstall    = regexp.MustCompile(`(?i)\bapt-get\s+[^;&\n]*\binstall\b`)
	reApkAdd        = regexp.MustCompile(`(?i)\bapk\s+[^;&\n]*\badd\b`)
	reSudo          = regexp.MustCompile(`(^|[;&|\s])sudo(\s|$)`)
	reChmod777      = regexp.MustCompile(`(?i)\bchmod\s+(-[A-Za-z]+\s+)*(0?777|a\+rwx|ugo\+rwx)\b`)
)

// LintCompose analyzes a Docker Compose YAML file and returns a FileReport.
func LintCompose(path, content string, opts Options) FileReport {
	parsed := ParseCompose(content)
	fr := FileReport{
		Path:  path,
		Kind:  FileKindCompose,
		Units: len(parsed.Services),
	}

	emit := func(ruleID string, line int, subject, msg, snippet string, igs ...map[string]bool) {
		if opts.DisabledRules != nil && opts.DisabledRules[ruleID] {
			return
		}
		if isIgnored(ruleID, parsed.FileIgnores, igs...) {
			fr.Suppressed++
			return
		}
		r := ruleByID[ruleID]
		fr.Findings = append(fr.Findings, Finding{
			RuleID:      r.ID,
			RuleName:    r.Name,
			Severity:    r.Severity,
			Category:    r.Category,
			File:        path,
			Line:        line,
			Subject:     subject,
			Message:     msg,
			Snippet:     truncateSnippet(snippet),
			Remediation: r.Remediation,
		})
	}

	for _, svc := range parsed.Services {
		// CV001: privileged: true
		if svc.Privileged != nil && strings.EqualFold(svc.Privileged.Value, "true") {
			emit("CV001", svc.Privileged.Line, svc.Name,
				fmt.Sprintf("Service %q runs in privileged mode (`privileged: true`).", svc.Name),
				svc.Privileged.Raw, svc.Ignores, svc.Privileged.Ignores)
		}

		// CV002: Docker socket mount
		for _, v := range svc.Volumes {
			if strings.Contains(v.Value, "docker.sock") {
				emit("CV002", v.Line, svc.Name,
					fmt.Sprintf("Service %q mounts Docker socket (%q), enabling host root escape.", svc.Name, v.Value),
					v.Raw, svc.Ignores, v.Ignores)
			}
		}

		// CV003: Host namespace sharing
		if svc.NetworkMode != nil && strings.EqualFold(svc.NetworkMode.Value, "host") {
			emit("CV003", svc.NetworkMode.Line, svc.Name,
				fmt.Sprintf("Service %q shares the host network namespace (`network_mode: host`).", svc.Name),
				svc.NetworkMode.Raw, svc.Ignores, svc.NetworkMode.Ignores)
		}
		if svc.PID != nil && strings.EqualFold(svc.PID.Value, "host") {
			emit("CV003", svc.PID.Line, svc.Name,
				fmt.Sprintf("Service %q shares the host PID namespace (`pid: host`).", svc.Name),
				svc.PID.Raw, svc.Ignores, svc.PID.Ignores)
		}
		if svc.IPC != nil && strings.EqualFold(svc.IPC.Value, "host") {
			emit("CV003", svc.IPC.Line, svc.Name,
				fmt.Sprintf("Service %q shares the host IPC namespace (`ipc: host`).", svc.Name),
				svc.IPC.Raw, svc.Ignores, svc.IPC.Ignores)
		}

		// CV004: Dangerous capabilities or unconfined security_opt
		for _, c := range svc.CapAdd {
			up := strings.ToUpper(strings.TrimSpace(c.Value))
			if dangerousCaps[up] {
				emit("CV004", c.Line, svc.Name,
					fmt.Sprintf("Service %q adds high-risk capability %q.", svc.Name, c.Value),
					c.Raw, svc.Ignores, c.Ignores)
			}
		}
		for _, so := range svc.SecurityOpt {
			low := strings.ToLower(strings.ReplaceAll(so.Value, " ", ""))
			if strings.Contains(low, "seccomp:unconfined") || strings.Contains(low, "seccomp=unconfined") ||
				strings.Contains(low, "apparmor:unconfined") || strings.Contains(low, "apparmor=unconfined") {
				emit("CV004", so.Line, svc.Name,
					fmt.Sprintf("Service %q disables container confinement via %q.", svc.Name, so.Value),
					so.Raw, svc.Ignores, so.Ignores)
			}
		}

		// CV005: Hardcoded secret in environment
		for _, env := range svc.Environment {
			if isHardcodedSecret(env.Key, env.Value) {
				emit("CV005", env.Line, svc.Name,
					fmt.Sprintf("Service %q hardcodes secret %q in `environment`; use `${%s}` or Compose secrets.", svc.Name, env.Key, env.Key),
					redactSecretSnippet(env.Key), svc.Ignores, env.Ignores)
			}
		}

		// CV006: Sensitive datastore port exposed on 0.0.0.0
		for _, p := range svc.Ports {
			if p.Key != "" {
				continue // long-syntax fragment handled separately below if needed
			}
			if port, serviceLabel, exposed := detectExposedDatastorePort(p.Value); exposed {
				emit("CV006", p.Line, svc.Name,
					fmt.Sprintf("Service %q exposes %s port %s on all interfaces (%q); bind to 127.0.0.1.", svc.Name, serviceLabel, port, p.Value),
					p.Raw, svc.Ignores, p.Ignores)
			}
		}

		// CV007: Unpinned image tag
		if svc.Image != nil && isUnpinnedImage(svc.Image.Value, nil) {
			emit("CV007", svc.Image.Line, svc.Name,
				fmt.Sprintf("Service %q uses unpinned image %q.", svc.Name, svc.Image.Value),
				svc.Image.Raw, svc.Ignores, svc.Image.Ignores)
		}

		// CV008: Missing healthcheck and memory limit
		if !svc.HasHealthcheck && !svc.HasMemLimit {
			emit("CV008", svc.Line, svc.Name,
				fmt.Sprintf("Service %q defines neither `healthcheck` nor a memory limit (`deploy.resources.limits.memory` / `mem_limit`).", svc.Name),
				svc.Name+":", svc.Ignores)
		}
	}

	tallyFile(&fr)
	return fr
}

// LintDockerfile analyzes a Dockerfile and returns a FileReport.
func LintDockerfile(path, content string, opts Options) FileReport {
	parsed := ParseDockerfile(content)
	fr := FileReport{
		Path:  path,
		Kind:  FileKindDockerfile,
		Units: len(parsed.Stages),
	}

	emit := func(ruleID string, line int, subject, msg, snippet string, igs ...map[string]bool) {
		if opts.DisabledRules != nil && opts.DisabledRules[ruleID] {
			return
		}
		if isIgnored(ruleID, parsed.FileIgnores, igs...) {
			fr.Suppressed++
			return
		}
		r := ruleByID[ruleID]
		fr.Findings = append(fr.Findings, Finding{
			RuleID:      r.ID,
			RuleName:    r.Name,
			Severity:    r.Severity,
			Category:    r.Category,
			File:        path,
			Line:        line,
			Subject:     subject,
			Message:     msg,
			Snippet:     truncateSnippet(snippet),
			Remediation: r.Remediation,
		})
	}

	stageAliases := make(map[string]bool)
	for _, st := range parsed.Stages {
		// CV012: Unpinned FROM base image (skip scratch and previously declared stage aliases)
		if isUnpinnedImage(st.BaseImage, stageAliases) {
			emit("CV012", st.Line, stageSubject(st),
				fmt.Sprintf("Base image %q is unpinned (uses `:latest` or omits an explicit tag/digest).", st.BaseImage),
				"FROM "+st.BaseImage, st.Ignores)
		}
		if st.Name != "" {
			stageAliases[strings.ToLower(st.Name)] = true
		}

		for _, inst := range st.Instructions {
			switch inst.Keyword {
			case "ENV", "ARG":
				for _, kv := range parseDockerEnvArgPairs(inst.Args) {
					if isHardcodedSecret(kv[0], kv[1]) {
						emit("CV010", inst.Line, stageSubject(st),
							fmt.Sprintf("%s %q embeds a hardcoded secret into the image layer.", inst.Keyword, kv[0]),
							fmt.Sprintf("%s %s=<redacted>", inst.Keyword, kv[0]), st.Ignores, inst.Ignores)
					}
				}
			case "RUN":
				if rePipeToShell.MatchString(inst.Args) {
					emit("CV011", inst.Line, stageSubject(st),
						"`RUN` pipes a remote script directly into a shell without checksum verification.",
						inst.Raw, st.Ignores, inst.Ignores)
				}
				if reAptInstall.MatchString(inst.Args) {
					low := strings.ToLower(inst.Args)
					missingNoRec := !strings.Contains(low, "--no-install-recommends")
					missingClean := !strings.Contains(low, "/var/lib/apt/lists")
					if missingNoRec || missingClean {
						var reasons []string
						if missingNoRec {
							reasons = append(reasons, "missing `--no-install-recommends`")
						}
						if missingClean {
							reasons = append(reasons, "missing `rm -rf /var/lib/apt/lists/*` cleanup")
						}
						emit("CV014", inst.Line, stageSubject(st),
							fmt.Sprintf("`apt-get install` bloats image layer (%s).", strings.Join(reasons, " and ")),
							inst.Raw, st.Ignores, inst.Ignores)
					}
				}
				if reApkAdd.MatchString(inst.Args) && !strings.Contains(strings.ToLower(inst.Args), "--no-cache") {
					emit("CV014", inst.Line, stageSubject(st),
						"`apk add` without `--no-cache` leaves Alpine package index cache in the layer.",
						inst.Raw, st.Ignores, inst.Ignores)
				}
				if reSudo.MatchString(inst.Args) {
					emit("CV015", inst.Line, stageSubject(st),
						"`RUN` uses `sudo` inside a Dockerfile; execute setup before switching `USER` instead.",
						inst.Raw, st.Ignores, inst.Ignores)
				} else if reChmod777.MatchString(inst.Args) {
					emit("CV015", inst.Line, stageSubject(st),
						"`RUN` sets world-writable permissions (`chmod 777` / `a+rwx`).",
						inst.Raw, st.Ignores, inst.Ignores)
				}
			case "ADD":
				if shouldPreferCopy(inst.Args) {
					emit("CV013", inst.Line, stageSubject(st),
						"Prefer `COPY` over `ADD` unless intentionally extracting a verified local tar archive.",
						inst.Raw, st.Ignores, inst.Ignores)
				}
			}
		}
	}

	// Final runtime stage checks: CV009 (root user) and CV016 (healthcheck).
	if len(parsed.Stages) > 0 {
		final := parsed.Stages[len(parsed.Stages)-1]
		isScratch := strings.EqualFold(final.BaseImage, "scratch")
		if !isScratch {
			if !final.HasUser {
				emit("CV009", final.Line, stageSubject(final),
					fmt.Sprintf("Final stage (%s) has no `USER` instruction and will run as `root`.", stageSubject(final)),
					"FROM "+final.BaseImage, final.Ignores)
			} else if isRootUser(final.LastUser) {
				emit("CV009", final.LastUserLine, stageSubject(final),
					fmt.Sprintf("Final stage (%s) explicitly runs as root (`USER %s`).", stageSubject(final), final.LastUser),
					"USER "+final.LastUser, final.Ignores)
			}
			if !final.HasHealthcheck || final.HealthcheckNone {
				emit("CV016", final.Line, stageSubject(final),
					fmt.Sprintf("Final stage (%s) has no active `HEALTHCHECK` instruction.", stageSubject(final)),
					"FROM "+final.BaseImage, final.Ignores)
			}
		}
	}

	tallyFile(&fr)
	return fr
}

func stageSubject(st DockerStage) string {
	if st.Name != "" {
		return "stage:" + st.Name
	}
	return fmt.Sprintf("stage#%d", st.Index+1)
}

func isIgnored(ruleID string, fileIg map[string]bool, igs ...map[string]bool) bool {
	if fileIg != nil && (fileIg["ALL"] || fileIg[ruleID]) {
		return true
	}
	for _, m := range igs {
		if m != nil && (m["ALL"] || m[ruleID]) {
			return true
		}
	}
	return false
}

func isUnpinnedImage(img string, stageAliases map[string]bool) bool {
	img = strings.TrimSpace(img)
	if img == "" {
		return false
	}
	low := strings.ToLower(img)
	if low == "scratch" {
		return false
	}
	if stageAliases != nil && stageAliases[low] {
		return false
	}
	// If image contains variable interpolation for tag/image, e.g. myorg/app:${TAG}, skip false positive.
	if strings.Contains(img, "$") {
		return false
	}
	// Pinned by digest is always immutable.
	if strings.Contains(img, "@sha256:") {
		return false
	}
	// Separate registry port from tag by looking after the last '/'.
	lastSlash := strings.LastIndexByte(img, '/')
	namePart := img
	if lastSlash >= 0 {
		namePart = img[lastSlash+1:]
	}
	colon := strings.IndexByte(namePart, ':')
	if colon < 0 {
		return true // no tag at all -> implicit :latest
	}
	tag := strings.ToLower(strings.TrimSpace(namePart[colon+1:]))
	return tag == "" || tag == "latest"
}

func isHardcodedSecret(key, val string) bool {
	key = strings.TrimSpace(key)
	val = strings.TrimSpace(val)
	if key == "" || val == "" {
		return false
	}
	// Ignore variable references / interpolations like ${DB_PASSWORD}, $TOKEN, empty placeholders.
	if strings.Contains(val, "${") || strings.HasPrefix(val, "$") {
		return false
	}
	lowVal := strings.ToLower(val)
	if lowVal == "changeme" || lowVal == "example" || lowVal == "placeholder" || lowVal == "your_secret_here" || lowVal == "true" || lowVal == "false" || lowVal == "none" || lowVal == "null" {
		return false
	}
	if reSecretValHint.MatchString(val) {
		return true
	}
	if reSecretKey.MatchString(key) {
		// Ignore file path references like PASSWORD_FILE=/run/secrets/...
		if strings.HasPrefix(val, "/run/secrets/") || strings.HasSuffix(strings.ToUpper(key), "_FILE") {
			return false
		}
		return true
	}
	return false
}

func redactSecretSnippet(key string) string {
	return key + "=<redacted>"
}

func detectExposedDatastorePort(spec string) (port string, label string, exposed bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", "", false
	}
	// Strip protocol suffix like /tcp or /udp.
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 1:
		// Bare container port like "5432" binds host port on 0.0.0.0.
		if lbl, ok := sensitiveDatastorePorts[parts[0]]; ok {
			return parts[0], lbl, true
		}
	case 2:
		// "5432:5432" -> host port on 0.0.0.0
		if lbl, ok := sensitiveDatastorePorts[parts[1]]; ok {
			return parts[1], lbl, true
		}
		if lbl, ok := sensitiveDatastorePorts[parts[0]]; ok {
			return parts[0], lbl, true
		}
	case 3:
		// "host_ip:host_port:container_port"
		hostIP := strings.TrimSpace(parts[0])
		if hostIP == "127.0.0.1" || hostIP == "localhost" || hostIP == "::1" || hostIP == "[::1]" {
			return "", "", false
		}
		if hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::" {
			if lbl, ok := sensitiveDatastorePorts[parts[2]]; ok {
				return parts[2], lbl, true
			}
			if lbl, ok := sensitiveDatastorePorts[parts[1]]; ok {
				return parts[1], lbl, true
			}
		}
	}
	return "", "", false
}

func parseDockerEnvArgPairs(args string) [][2]string {
	args = strings.TrimSpace(args)
	if args == "" {
		return nil
	}
	// Handle both `ENV KEY=VAL KEY2=VAL2` and legacy `ENV KEY VAL`.
	if strings.Contains(args, "=") {
		var out [][2]string
		for _, tok := range splitShellTokens(args) {
			if eq := strings.IndexByte(tok, '='); eq > 0 {
				k := strings.TrimSpace(tok[:eq])
				v := unquoteYAML(strings.TrimSpace(tok[eq+1:]))
				out = append(out, [2]string{k, v})
			}
		}
		return out
	}
	parts := strings.Fields(args)
	if len(parts) >= 2 {
		return [][2]string{{parts[0], unquoteYAML(strings.Join(parts[1:], " "))}}
	}
	return nil
}

func splitShellTokens(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (c == ' ' || c == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func shouldPreferCopy(args string) bool {
	tokens := splitShellTokens(args)
	var srcs []string
	for _, t := range tokens {
		if strings.HasPrefix(t, "--") {
			continue
		}
		srcs = append(srcs, t)
	}
	if len(srcs) < 2 {
		return true
	}
	// All args except last are sources.
	for _, src := range srcs[:len(srcs)-1] {
		low := strings.ToLower(src)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			return true
		}
		if strings.HasSuffix(low, ".tar") || strings.HasSuffix(low, ".tar.gz") ||
			strings.HasSuffix(low, ".tgz") || strings.HasSuffix(low, ".tar.bz2") ||
			strings.HasSuffix(low, ".tar.xz") || strings.HasSuffix(low, ".tar.zst") {
			continue
		}
		return true
	}
	return false
}

func isRootUser(user string) bool {
	u := strings.TrimSpace(user)
	if colon := strings.IndexByte(u, ':'); colon >= 0 {
		u = u[:colon]
	}
	u = strings.ToLower(strings.TrimSpace(u))
	return u == "" || u == "root" || u == "0"
}

func truncateSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

func tallyFile(fr *FileReport) {
	for _, f := range fr.Findings {
		switch f.Severity {
		case SeverityError:
			fr.Errors++
		case SeverityWarn:
			fr.Warnings++
		case SeverityInfo:
			fr.Infos++
		}
	}
}

func computeScoreAndGrade(errs, warns, infos int) (int, string) {
	score := 100 - errs*18 - warns*7 - infos*2
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 90:
		return score, "A"
	case score >= 80:
		return score, "B"
	case score >= 65:
		return score, "C"
	case score >= 50:
		return score, "D"
	default:
		return score, "F"
	}
}
