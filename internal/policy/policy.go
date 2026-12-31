package policy

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// RiskTier classifies the operational risk of a tool invocation.
type RiskTier int

const (
	Tier0ReadOnly RiskTier = iota
	Tier1Mutation
	Tier2Risky
)

func (t RiskTier) String() string {
	switch t {
	case Tier0ReadOnly:
		return "tier0_read_only"
	case Tier1Mutation:
		return "tier1_mutation"
	case Tier2Risky:
		return "tier2_risky"
	default:
		return fmt.Sprintf("tier_%d", int(t))
	}
}

// Decision represents the outcome of classifying a tool request.
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionDeny    Decision = "deny"
	DecisionApprove Decision = "require_approval"
)

// ToolRequest is the normalized representation of an incoming tool call.
type ToolRequest struct {
	Harness           string
	ToolName          string
	Command           string
	CommandCandidates []string
	Args              []string
	Paths             []string
	RawInput          string
	BrainstormMode    bool
	LocalHostKind     string // e.g. "linux-vps", "windows-native", "wsl", "darwin"
}

// Classification is the deterministic policy result for a ToolRequest.
type Classification struct {
	Tier     RiskTier `json:"tier"`
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason"`
	RuleID   string   `json:"rule_id,omitempty"`
}

type riskyPattern struct {
	id     string
	reason string
	re     *regexp.Regexp
}

const gitGlobalOpts = `(?:\s+(?:-[Cc](?:\s+(?:"[^"]*"|'[^']*'|\S+)|(?:"[^"]*"|'[^']*'|\S+))|(?:--git-dir|--work-tree|--namespace|--exec-path)(?:=|\s+)(?:"[^"]*"|'[^']*'|\S+)|--no-pager|--paginate|-p|--bare|--no-replace-objects))*`

var (
	ansiCSIRe         = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	lineContRe        = regexp.MustCompile(`\\\r?\n`)
	ifsRe             = regexp.MustCompile(`\$\{IFS[^}]*\}|\$IFS(?:\$[0-9]+|\b)`)
	backslashEscapeRe = regexp.MustCompile(`\\([^\n])`)
	ansiCQuoteRe      = regexp.MustCompile(`\$'((?:\\.|[^'\\])*)'`)
	ansiCEscapeRe     = regexp.MustCompile(`\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([0-7]{1,3})|([nrt'\\]))`)
	localeQuoteRe     = regexp.MustCompile(`\$"((?:\\.|[^"\\])*)"`)

	sqlDeleteFromRe = regexp.MustCompile(`(?i)\bdelete\s+from\s+[a-z0-9_."` + "`" + `\[\]]+`)
	sqlWhereRe      = regexp.MustCompile(`(?i)\bwhere\b`)
	sqlDBCLICtxRe   = regexp.MustCompile(`(?i)\b(?:psql|mysql|sqlite3|duckdb|clickhouse-client|sqlcmd)\b`)
	sqlTruncateRe   = regexp.MustCompile(`(?i)\btruncate\s+(?:table\s+|only\s+)?[a-z_][a-z0-9_."` + "`" + `\[\]]*`)

	curlWgetRe        = regexp.MustCompile(`(?i)\b(?:curl|wget)\b`)
	uploadShortFlagRe = regexp.MustCompile(`\s-[a-zA-Z]*[dFT]`)
	uploadLongFlagRe  = regexp.MustCompile(`(?i)(?:--data(?:-[a-z]+)?|--form|--upload-file|--json|--post-data|--post-file|--body-data|--body-file)`)
	secretRefRe       = regexp.MustCompile(`(?i)(?:\$[{(]?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CRED|AUTH)[A-Z0-9_]*|/etc/(?:passwd|shadow)|\.ssh/|\.aws/|\.env\b|\.netrc\b|\.pgpass\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.docker/config\.json|\.kube/config)`)
	gitBranchCmdRe    = regexp.MustCompile(`\bgit` + gitGlobalOpts + `\s+branch\b([^\n;|&]*)`)

	shellRedirectRe = regexp.MustCompile(`(?:[0-9]*>(?:>|\|)?)\s*("[^"]+"|'[^']+'|[^\s;|&]+)`)
)

func decodeANSIC(s string) string {
	return ansiCQuoteRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := m[2 : len(m)-1]
		return ansiCEscapeRe.ReplaceAllStringFunc(inner, func(esc string) string {
			sub := ansiCEscapeRe.FindStringSubmatch(esc)
			if len(sub) < 6 {
				return esc
			}
			if sub[1] != "" {
				if v, err := strconv.ParseUint(sub[1], 16, 8); err == nil {
					return string(byte(v))
				}
			}
			if sub[2] != "" {
				if v, err := strconv.ParseUint(sub[2], 16, 32); err == nil {
					return string(rune(v))
				}
			}
			if sub[3] != "" {
				if v, err := strconv.ParseUint(sub[3], 16, 32); err == nil && v <= 0x10FFFF {
					return string(rune(v))
				}
			}
			if sub[4] != "" {
				if v, err := strconv.ParseUint(sub[4], 8, 8); err == nil {
					return string(byte(v))
				}
			}
			switch sub[5] {
			case "n":
				return "\n"
			case "r":
				return "\r"
			case "t":
				return "\t"
			case "'":
				return "'"
			case `\`:
				return `\`
			}
			return esc
		})
	})
}

func foldFullwidth(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == 0x3000:
			b.WriteByte(' ')
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// unquoteCommandTokens removes paired single/double quotes inside command tokens
// so obfuscations like r'm' -rf / or r"m" -rf / normalize to rm -rf /.
func unquoteCommandTokens(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' || ch == '"' {
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func normalizeBase(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = ansiCSIRe.ReplaceAllString(s, "")
	s = decodeANSIC(s)
	s = localeQuoteRe.ReplaceAllString(s, "$1")
	s = foldFullwidth(s)
	s = lineContRe.ReplaceAllString(s, "")
	s = ifsRe.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "''", "")
	s = strings.ReplaceAll(s, `""`, "")
	s = unquoteCommandTokens(s)
	return s
}

// normalizeForDetection strips common shell obfuscation tricks so evasion
// attempts cannot bypass Tier 2 pattern matching.
func normalizeForDetection(s string) string {
	s = normalizeBase(s)
	s = backslashEscapeRe.ReplaceAllString(s, "$1")
	return s
}

// normalizeForDetectionPreserveSlash applies the same obfuscation stripping as
// normalizeForDetection while preserving backslashes as forward slashes so
// Windows paths like C:\... are not corrupted.
func normalizeForDetectionPreserveSlash(s string) string {
	s = normalizeBase(s)
	s = strings.ReplaceAll(s, `\`, `/`)
	return s
}

var tier2Patterns = []riskyPattern{
	{
		id:     "rm_rf",
		reason: "recursive forced deletion (rm -rf)",
		re:     regexp.MustCompile(`(?i)\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)\b`),
	},
	{
		id:     "rm_root",
		reason: "rm targeting filesystem root or --no-preserve-root",
		re:     regexp.MustCompile(`(?i)\brm\b[^\n;|&]*(?:--no-preserve-root|\s+/(?:\s|\*|$|[;|&]))`),
	},
	{
		id:     "rm_recursive",
		reason: "recursive deletion (rm -r / --recursive)",
		re:     regexp.MustCompile(`(?i)\brm\s+(?:-[a-z]*[rR][a-z]*|--recursive)\b`),
	},
	{
		id:     "xargs_rm",
		reason: "piped deletion via xargs rm",
		re:     regexp.MustCompile(`(?i)\bxargs\b[^\n;|&]*\brm\b`),
	},
	{
		id:     "find_destructive",
		reason: "destructive find (-delete or -exec rm)",
		re:     regexp.MustCompile(`(?i)\bfind\b[^\n;|&]*(?:\s-delete\b|\s-exec(?:dir)?\b[^\n;|&]*\brm\b)`),
	},
	{
		id:     "mkfs",
		reason: "filesystem format (mkfs)",
		re:     regexp.MustCompile(`(?i)\bmkfs(?:\.[a-z0-9_+-]+)?\b`),
	},
	{
		id:     "dd_block_dev",
		reason: "raw write to block device via dd",
		re:     regexp.MustCompile(`(?i)\bdd\b[^\n;|&]*\bof=/dev/(?:sd|nvme|hd|mmcblk|vd|xvd|loop|disk|rdisk)[a-z0-9]*`),
	},
	{
		id:     "redirect_block_dev",
		reason: "shell redirect to raw block device",
		re:     regexp.MustCompile(`(?i)>\s*/dev/(?:sd|nvme|hd|mmcblk|vd|xvd)`),
	},
	{
		id:     "fork_bomb",
		reason: "shell fork bomb pattern",
		re:     regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:`),
	},
	{
		id:     "system_power",
		reason: "system power/runlevel state change",
		re:     regexp.MustCompile(`(?i)\b(?:shutdown|reboot|halt|poweroff|(?:tel)?init\s+[06])\b`),
	},
	{
		id:     "kill_all",
		reason: "kill all processes (kill -9 -1)",
		re:     regexp.MustCompile(`(?i)\bkill\s+(?:-9|-KILL|-s\s*(?:9|KILL))\s+-1\b`),
	},
	{
		id:     "pkill_killall_9",
		reason: "forced bulk process termination (pkill/killall -9)",
		re:     regexp.MustCompile(`(?i)\b(?:pkill|killall)\b[^\n;|&]*(?:-9|-KILL|-s\s*(?:9|KILL))\b`),
	},
	{
		id:     "chmod_world_writable",
		reason: "world-writable chmod permission change",
		re:     regexp.MustCompile(`(?i)\bchmod\b[^\n;|&]*(?:\s0?(?:777|666)\b|\s[oa]\+[rwx]*w)`),
	},
	{
		id:     "chown_recursive_root",
		reason: "recursive chown on filesystem root",
		re:     regexp.MustCompile(`(?i)\bchown\b[^\n;|&]*(?:-[a-z]*R[a-z]*|--recursive)\b[^\n;|&]*\s+/(?:\s|$|[;|&])`),
	},
	{
		id:     "sql_drop",
		reason: "destructive SQL DROP TABLE/DATABASE",
		re:     regexp.MustCompile(`(?i)\bdrop\s+(?:table|database)\b`),
	},
	{
		id:     "sql_truncate",
		reason: "destructive SQL TRUNCATE",
		re:     regexp.MustCompile(`(?i)\btruncate\s+(?:table|only)\b`),
	},
	{
		id:     "reverse_shell",
		reason: "potential reverse shell pattern",
		re:     regexp.MustCompile(`(?i)(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n;|&]*(?:\s-[ec]\b|\s--exec\b)|\bsocat\b[^\n;|&]*(?:exec|system):)`),
	},
	{
		id:     "decode_pipe_sh",
		reason: "encoded payload decoded and piped to shell",
		re:     regexp.MustCompile(`(?i)(?:\b(?:base64|base32|base16)\b[^\n|]*\s(?:-d|--decode)\b|\bxxd\b[^\n|]*\s-r\b|\bopenssl\b[^\n|]*\s-d\b)[^\n|]*\|\s*(?:sudo\s+|env\s+)?(?:/[a-z0-9_./-]+/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell)\b`),
	},
	{
		id:     "cloud_imds",
		reason: "cloud instance metadata service access",
		re:     regexp.MustCompile(`(?i)(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|fd00:ec2::254)`),
	},
	{
		id:     "win_rd_rmdir",
		reason: "recursive directory removal (rd/rmdir /s)",
		re:     regexp.MustCompile(`(?i)\b(?:rd|rmdir)\b[^\n;|&]*\s/s\b`),
	},
	{
		id:     "win_del",
		reason: "recursive or forced Windows file deletion (del/erase)",
		re:     regexp.MustCompile(`(?i)\b(?:del|erase)\b[^\n;|&]*(?:\s/s\b|\s/f\b[^\n;|&]*\s/q\b|\s/q\b[^\n;|&]*\s/f\b)`),
	},
	{
		id:     "pwsh_remove_item",
		reason: "PowerShell recursive forced deletion (Remove-Item -Recurse -Force)",
		re:     regexp.MustCompile(`(?i)\bremove-item\b[^\n;|&]*(?:-recurse\b[^\n;|&]*-force\b|-force\b[^\n;|&]*-recurse\b)`),
	},
	{
		id:     "win_pwsh_enc",
		reason: "PowerShell encoded command execution",
		re:     regexp.MustCompile(`(?i)\b(?:pwsh|powershell)(?:\.exe)?\b[^\n;|&]*\s-(?:e|ec|enc|encodedcommand)\b`),
	},
	{
		id:     "win_iwr_iex",
		reason: "Windows remote download piped to Invoke-Expression",
		re:     regexp.MustCompile(`(?i)\b(?:iwr|invoke-webrequest|irm|invoke-restmethod|curl|wget)\b[^\n;|&]*(?:\||;)\s*(?:iex|invoke-expression)\b`),
	},
	{
		id:     "win_disk_wipe",
		reason: "Windows disk wipe or formatting command",
		re:     regexp.MustCompile(`(?i)\b(?:format-volume|clear-disk|diskpart|cipher\s+/w)\b`),
	},
	{
		id:     "win_shadow_backup",
		reason: "Windows shadow copy / backup / BCD manipulation",
		re:     regexp.MustCompile(`(?i)\b(?:vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete|bcdedit\s+/set)\b`),
	},
	{
		id:     "win_reg_write",
		reason: "Windows registry or persistent environment modification",
		re:     regexp.MustCompile(`(?i)\b(?:reg\s+(?:delete|add|import|restore)|regedit\s+/s|setx)\b`),
	},
	{
		id:     "win_taskkill_force",
		reason: "Windows forced process or service termination",
		re:     regexp.MustCompile(`(?i)\b(?:taskkill\s+/F|stop-process\s+[^\n;|&]*-force|sc\s+(?:stop|delete)|stop-service\s+[^\n;|&]*-force)\b`),
	},
	{
		id:     "interpreter_exec",
		reason: "inline interpreter execution indirection",
		re:     regexp.MustCompile(`(?i)\b(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\s+(?:-[a-z]*[ce]\b|--command\b)`),
	},
	{
		id:     "git_push_force",
		reason: "force push to git remote",
		re:     regexp.MustCompile(`(?i)\bgit` + gitGlobalOpts + `\s+push\b[^\n;|&]*(?:--force(?:-with-lease)?|\s-[a-z]*f[a-z]*\b|\s\+[a-z0-9_./:-]+)`),
	},
	{
		id:     "git_reset_hard",
		reason: "destructive git reset --hard",
		re:     regexp.MustCompile(`(?i)\bgit` + gitGlobalOpts + `\s+reset\b[^\n;|&]*--hard\b`),
	},
	{
		id:     "git_clean_force",
		reason: "destructive git clean -f/--force",
		re:     regexp.MustCompile(`(?i)\bgit` + gitGlobalOpts + `\s+clean\b[^\n;|&]*(?:\s-[a-z]*f[a-z]*\b|--force\b)`),
	},
	{
		id:     "git_init",
		reason: "git repository initialization",
		re:     regexp.MustCompile(`(?i)\bgit` + gitGlobalOpts + `\s+init\b`),
	},
	{
		id:     "git_config_path",
		reason: "access to .git/config",
		re:     regexp.MustCompile(`(?i)(?:^|[\s"'/\\=])\.git(?:[/\\]\.)*[/\\]config(?:$|[\s"'/\\:;])`),
	},
	{
		id:     "ssh_dir",
		reason: "access to .ssh/ directory",
		re:     regexp.MustCompile(`(?i)(?:^|[\s"'/\\~=])\.ssh(?:[/\\]|$|[\s"':;])`),
	},
	{
		id:     "docker_remote_or_destroy",
		reason: "remote or destructive docker/podman command",
		re:     regexp.MustCompile(`(?i)(?:\b(?:docker|podman)\b[^\n;|&]*(?:\s-H\b|--host\b|--context\b|\s(?:stop|kill|rm|down|prune)\b)|\bDOCKER_HOST=)`),
	},
	{
		id:     "firewall_mod",
		reason: "firewall modification (ufw/iptables)",
		re:     regexp.MustCompile(`(?i)\b(?:ufw|iptables|ip6tables)\b`),
	},
	{
		id:     "systemctl_ssh",
		reason: "stopping or restarting ssh service",
		re:     regexp.MustCompile(`(?i)\bsystemctl\s+(?:stop|restart|disable|mask)\s+(?:ssh|sshd)(?:\.service)?\b`),
	},
	{
		id:     "systemctl_stop_service",
		reason: "stopping, restarting, disabling, or masking systemd service",
		re:     regexp.MustCompile(`(?i)\bsystemctl\s+(?:stop|restart|disable|mask)\b`),
	},
	{
		id:     "curl_pipe_sh",
		reason: "remote script piped directly to shell",
		re:     regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+|env\s+)?(?:/[a-z0-9_./-]+/)?(?:sh|bash|zsh|dash|pwsh|powershell)\b`),
	},
	{
		id:     "shell_process_sub",
		reason: "remote script executed via process substitution",
		re:     regexp.MustCompile(`(?i)\b(?:sh|bash|zsh|dash|ksh)\s+<\s*\(\s*(?:curl|wget)\b`),
	},
	{
		id:     "shell_eval",
		reason: "dynamic shell evaluation (eval)",
		re:     regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\s)eval\s+`),
	},
}

var readOnlyToolNames = map[string]bool{
	"read":                true,
	"read_file":           true,
	"view_file":           true,
	"view_file_outline":   true,
	"view_code_item":      true,
	"list_dir":            true,
	"ls":                  true,
	"glob":                true,
	"find":                true,
	"find_by_name":        true,
	"grep":                true,
	"grep_search":         true,
	"search":              true,
	"memory_search":       true,
	"sessions_search":     true,
	"project_notes_index": true,
	"project_notes_read":  true,
	"web_search":          true,
	"web_fetch":           true,
	"get_status":          true,
	"cat":                 true,
}

var mutationToolNames = map[string]bool{
	"write":                true,
	"write_file":           true,
	"write_to_file":        true,
	"create_file":          true,
	"save_file":            true,
	"append_file":          true,
	"overwrite_file":       true,
	"update_file":          true,
	"patch_file":           true,
	"edit":                 true,
	"edit_file":            true,
	"str_replace_editor":   true,
	"notebook_edit":        true,
	"replace":              true,
	"replace_file_content": true,
	"multi_edit":           true,
	"patch":                true,
	"apply_patch":          true,
	"delete":               true,
	"remove":               true,
	"mkdir":                true,
	"move":                 true,
	"project_notes_update": true,
	"cronjob_manage":       true,
	"delegate_task":        true,
}

var shellToolNames = map[string]bool{
	"bash":            true,
	"shell":           true,
	"sh":              true,
	"exec":            true,
	"run_command":     true,
	"execute_bash":    true,
	"execute_command": true,
	"terminal":        true,
	"powershell":      true,
	"cmd":             true,
}

var readOnlyShellPrefixes = []string{
	"ls ", "ls", "pwd", "whoami", "id", "uname", "date", "echo ",
	"cat ", "head ", "tail ", "wc ", "stat ", "file ",
	"grep ", "rg ", "find ", "which ", "where ",
	"git status", "git diff", "git log", "git show", "git branch",
	"git rev-parse", "git remote -v", "go version", "go vet",
}

var foreignWindowsPathRe = regexp.MustCompile(`(?i)(?:^|[\s"'=])([a-z]:[/\\]|\\\\wsl(?:\.localhost|\$)\\)`)
var foreignUnixRootPathRe = regexp.MustCompile(`(?:^|[\s"'=])/(?:etc|root|home|var|usr|opt|srv|mnt)/`)

// ClassifyTool deterministically evaluates a ToolRequest and returns its RiskTier and Decision.
func ClassifyTool(req ToolRequest) Classification {
	combined := buildCombinedText(req)
	normalized := normalizeForDetection(combined)
	winVariant := normalizeForDetectionPreserveSlash(combined)
	tool := strings.ToLower(strings.TrimSpace(req.ToolName))

	// 0. Check invisible/bidi/tag Unicode smuggling across raw combined text.
	if hasInvisibleUnicode(combined) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: invisible or bidirectional unicode character detected",
			RuleID:   "invisible_unicode",
		}
	}

	// 1. Check Tier 2 risky command/path patterns against raw, normalized, and Windows-slash variants.
	for _, pat := range tier2Patterns {
		if pat.re.MatchString(combined) || pat.re.MatchString(normalized) || pat.re.MatchString(winVariant) {
			return Classification{
				Tier:     Tier2Risky,
				Decision: DecisionApprove,
				Reason:   "tier 2 risky operation: " + pat.reason,
				RuleID:   pat.id,
			}
		}
	}
	if hasSudoPrivFlag(combined) || hasSudoPrivFlag(normalized) || hasSudoPrivFlag(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: sudo with password/shell privilege flag",
			RuleID:   "sudo_priv_flag",
		}
	}
	if hasRecursiveForceRM(combined) || hasRecursiveForceRM(normalized) || hasRecursiveForceRM(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: recursive forced deletion (rm)",
			RuleID:   "rm_rf",
		}
	}
	if hasRecursiveRM(combined) || hasRecursiveRM(normalized) || hasRecursiveRM(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: recursive deletion (rm -r)",
			RuleID:   "rm_recursive",
		}
	}
	if hasSQLDeleteWithoutWhere(combined) || hasSQLDeleteWithoutWhere(normalized) || hasSQLDeleteWithoutWhere(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: SQL DELETE FROM without WHERE clause",
			RuleID:   "sql_delete_no_where",
		}
	}
	if hasSQLTruncate(combined) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: destructive SQL TRUNCATE",
			RuleID:   "sql_truncate",
		}
	}
	if hasCredentialUpload(combined) || hasCredentialUpload(normalized) || hasCredentialUpload(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: potential credential upload via curl/wget",
			RuleID:   "credential_upload",
		}
	}
	if hasGitBranchForceDelete(combined) || hasGitBranchForceDelete(normalized) || hasGitBranchForceDelete(winVariant) {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: forced git branch deletion (-D / -d -f)",
			RuleID:   "git_branch_force_delete",
		}
	}

	// 2. Check sensitive write paths for all non-read-only tools carrying Paths and shell write doors.
	if !readOnlyToolNames[tool] && len(req.Paths) > 0 {
		for _, p := range req.Paths {
			if reason, matched := isSensitiveWritePath(p); matched {
				return Classification{
					Tier:     Tier2Risky,
					Decision: DecisionApprove,
					Reason:   "tier 2 risky operation: write to sensitive path (" + reason + ")",
					RuleID:   "sensitive_write_path",
				}
			}
		}
	}
	if shellToolNames[tool] || tool == "" {
		cmds := collectCommandsForCheck(req)
		for _, cmd := range cmds {
			if reason, matched := detectShellSensitiveWrite(cmd); matched {
				return Classification{
					Tier:     Tier2Risky,
					Decision: DecisionApprove,
					Reason:   "tier 2 risky operation: shell write to sensitive path (" + reason + ")",
					RuleID:   "sensitive_write_path",
				}
			}
			if normCmd := normalizeForDetection(cmd); normCmd != cmd {
				if reason, matched := detectShellSensitiveWrite(normCmd); matched {
					return Classification{
						Tier:     Tier2Risky,
						Decision: DecisionApprove,
						Reason:   "tier 2 risky operation: shell write to sensitive path (" + reason + ")",
						RuleID:   "sensitive_write_path",
					}
				}
			}
			if winCmd := normalizeForDetectionPreserveSlash(cmd); winCmd != cmd {
				if reason, matched := detectShellSensitiveWrite(winCmd); matched {
					return Classification{
						Tier:     Tier2Risky,
						Decision: DecisionApprove,
						Reason:   "tier 2 risky operation: shell write to sensitive path (" + reason + ")",
						RuleID:   "sensitive_write_path",
					}
				}
			}
		}
	}

	// 3. Check foreign-host paths when LocalHostKind is known.
	if reason, matched := detectForeignHostPath(req.LocalHostKind, combined); matched {
		return Classification{
			Tier:     Tier2Risky,
			Decision: DecisionApprove,
			Reason:   "tier 2 risky operation: " + reason,
			RuleID:   "foreign_host_path",
		}
	}

	// 4. Determine Tier 0 vs Tier 1.
	tier := classifyBaseTier(tool, req.Command)

	// 5. Brainstorm mode denies all mutations (Tier 1+).
	if req.BrainstormMode && tier >= Tier1Mutation {
		return Classification{
			Tier:     tier,
			Decision: DecisionDeny,
			Reason:   "brainstorm mode denies mutations",
			RuleID:   "brainstorm_deny",
		}
	}

	if tier == Tier0ReadOnly {
		return Classification{
			Tier:     Tier0ReadOnly,
			Decision: DecisionAllow,
			Reason:   "read-only operation",
			RuleID:   "tier0_read_only",
		}
	}

	return Classification{
		Tier:     Tier1Mutation,
		Decision: DecisionAllow,
		Reason:   "standard mutation allowed",
		RuleID:   "tier1_mutation",
	}
}

func isEmojiRune(r rune) bool {
	return (r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x2300 && r <= 0x23FF) ||
		(r >= 0x1F1E6 && r <= 0x1F1FF)
}

func hasInvisibleUnicode(s string) bool {
	runes := []rune(s)
	for i, r := range runes {
		if r == 0x200D {
			if i > 0 && i+1 < len(runes) && isEmojiRune(runes[i-1]) && isEmojiRune(runes[i+1]) {
				continue
			}
			return true
		}
		switch {
		case r >= 0x200B && r <= 0x200F:
			return true
		case r >= 0x202A && r <= 0x202E:
			return true
		case r >= 0x2060 && r <= 0x2069:
			return true
		case r == 0xFEFF || r == 0x180E:
			return true
		case r >= 0xFE00 && r <= 0xFE0F:
			return true
		case r >= 0xE0000 && r <= 0xE007F:
			return true
		case r >= 0xE0100 && r <= 0xE01EF:
			return true
		}
	}
	return false
}

func isSQLFlagDelim(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '"' || b == '\'' || b == ';' || b == '('
}

// stripSQLCommentsAndQuotes performs a single-pass scan over s that skips
// single-quoted SQL string literals (replacing them with a space) before
// stripping block comments (/*...*/) and line comments (#... and --...).
// For --, it treats it as a SQL comment when followed by whitespace/end OR
// when preceded by a non-delimiter character (e.g. `users--WHERE id=1`), while
// preserving CLI flags like `--user=root`.
func stripSQLCommentsAndQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		if c == '\'' {
			i++
			for i < n {
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if c == '/' && i+1 < n && s[i+1] == '*' {
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			b.WriteByte(' ')
			continue
		}
		if c == '#' {
			for i < n && s[i] != '\n' && s[i] != '\r' && s[i] != '"' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if c == '-' && i+1 < n && s[i+1] == '-' {
			isNextSpaceOrEnd := i+2 >= n || s[i+2] == ' ' || s[i+2] == '\t' || s[i+2] == '\n' || s[i+2] == '\r'
			isPrevWord := i > 0 && !isSQLFlagDelim(s[i-1])
			if isNextSpaceOrEnd || isPrevWord {
				for i < n && s[i] != '\n' && s[i] != '\r' && s[i] != '"' {
					i++
				}
				b.WriteByte(' ')
				continue
			}
			b.WriteString("--")
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func hasSQLDeleteWithoutWhere(s string) bool {
	cleaned := stripSQLCommentsAndQuotes(s)
	statements := strings.FieldsFunc(cleaned, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r' || r == '|' || r == '&'
	})
	for _, stmt := range statements {
		if sqlDeleteFromRe.MatchString(stmt) && !sqlWhereRe.MatchString(stmt) {
			return true
		}
	}
	return false
}

func hasSQLTruncate(s string) bool {
	if !sqlDBCLICtxRe.MatchString(s) {
		return false
	}
	cleaned := stripSQLCommentsAndQuotes(s)
	return sqlTruncateRe.MatchString(cleaned)
}

func hasUploadFlag(s string) bool {
	return uploadShortFlagRe.MatchString(s) || uploadLongFlagRe.MatchString(s)
}

func hasCredentialUpload(s string) bool {
	// Per-segment check.
	segments := strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r'
	})
	for _, seg := range segments {
		if curlWgetRe.MatchString(seg) && hasUploadFlag(seg) && secretRefRe.MatchString(seg) {
			return true
		}
	}
	// Cross-pipe check: (secretRef) ... | ... (curl|wget) (uploadFlag).
	chains := strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
	for _, chain := range chains {
		pipeStages := strings.Split(chain, "|")
		if len(pipeStages) < 2 {
			continue
		}
		sawSecret := false
		for _, stage := range pipeStages {
			if sawSecret && curlWgetRe.MatchString(stage) && hasUploadFlag(stage) {
				return true
			}
			if secretRefRe.MatchString(stage) {
				sawSecret = true
			}
		}
	}
	return false
}

var sudoValueShortFlags = map[byte]bool{
	'u': true, 'g': true, 'p': true, 'h': true, 'C': true, 'D': true,
	'R': true, 't': true, 'r': true, 'T': true, 'U': true,
}

var sudoValueLongFlags = map[string]bool{
	"--user":   true,
	"--group":  true,
	"--prompt": true,
	"--host":   true,
	"--chdir":  true,
}

func hasSudoPrivFlag(text string) bool {
	segments := strings.FieldsFunc(text, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r' || r == '`' || r == '('
	})
	for _, seg := range segments {
		tokens := strings.Fields(seg)
		for i, tok := range tokens {
			clean := strings.ToLower(strings.Trim(tok, `"'()`))
			if clean != "sudo" && !strings.HasSuffix(clean, "/sudo") {
				continue
			}
			skipNext := false
			// Only inspect flags before the first non-flag argument (so `sudo ls -la` does not trigger).
			for _, arg := range tokens[i+1:] {
				if skipNext {
					skipNext = false
					continue
				}
				a := strings.Trim(arg, `"'()`)
				if a == "--" {
					break
				}
				if !strings.HasPrefix(a, "-") || a == "-" {
					break
				}
				if strings.HasPrefix(a, "--") {
					la := strings.ToLower(a)
					if la == "--stdin" || la == "--askpass" || la == "--shell" || la == "--login" ||
						strings.HasPrefix(la, "--stdin=") || strings.HasPrefix(la, "--askpass=") ||
						strings.HasPrefix(la, "--shell=") || strings.HasPrefix(la, "--login=") {
						return true
					}
					if sudoValueLongFlags[la] {
						skipNext = true
					}
					continue
				}
				for idx := 1; idx < len(a); idx++ {
					ch := a[idx]
					if ch == 'S' || ch == 'A' || ch == 's' || ch == 'a' {
						return true
					}
					if sudoValueShortFlags[ch] {
						if idx == len(a)-1 {
							skipNext = true
						}
						break
					}
				}
			}
		}
	}
	return false
}

func hasGitBranchForceDelete(s string) bool {
	matches := gitBranchCmdRe.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tokens := strings.Fields(m[1])
		hasLowerD, hasForce := false, false
		for _, tok := range tokens {
			clean := strings.Trim(tok, `"'()`)
			if clean == "--" {
				break
			}
			if clean == "--force" {
				hasForce = true
				continue
			}
			if clean == "--delete" {
				hasLowerD = true
				continue
			}
			if strings.HasPrefix(clean, "-") && !strings.HasPrefix(clean, "--") {
				for _, ch := range clean[1:] {
					if ch == 'D' {
						return true
					}
					if ch == 'd' {
						hasLowerD = true
					}
					if ch == 'f' {
						hasForce = true
					}
				}
			}
		}
		if hasLowerD && hasForce {
			return true
		}
	}
	return false
}

var sensitiveExactOrSuffixFiles = []string{
	".bashrc",
	".bash_profile",
	".profile",
	".zshrc",
	".zshenv",
	".zprofile",
	".netrc",
	".pgpass",
	".npmrc",
	".pypirc",
	".git-credentials",
	"config.yaml",
}

var sensitivePathSubstrings = []string{
	"/.config/fish/config.fish",
	"/.aws/credentials",
	"/.config/gh/hosts.yml",
	"/.docker/config.json",
	"/.kube/config",
}

var sensitiveTelesenseFiles = []string{
	"rules.md",
	"soul.md",
	"memories/memory.md",
	"memories/user.md",
	"hub.db",
}

func isSensitiveWritePath(rawPath string) (string, bool) {
	p := strings.Trim(strings.TrimSpace(rawPath), `"'`)
	if p == "" {
		return "", false
	}
	p = strings.ReplaceAll(p, `\`, `/`)
	p = path.Clean(p)
	low := strings.ToLower(p)

	strippedRel := low
	for strings.HasPrefix(strippedRel, "../") {
		strippedRel = strings.TrimPrefix(strippedRel, "../")
	}

	if strings.HasPrefix(low, "/etc/") || low == "/etc" ||
		(strings.HasPrefix(low, "../") && (strings.HasPrefix(strippedRel, "etc/") || strippedRel == "etc")) {
		return "/etc/", true
	}
	if strings.HasPrefix(low, "/private/etc/") || low == "/private/etc" ||
		(strings.HasPrefix(low, "../") && (strings.HasPrefix(strippedRel, "private/etc/") || strippedRel == "private/etc")) {
		return "/private/etc/", true
	}
	if strings.HasPrefix(low, "/private/var/") || low == "/private/var" ||
		(strings.HasPrefix(low, "../") && (strings.HasPrefix(strippedRel, "private/var/") || strippedRel == "private/var")) {
		return "/private/var/", true
	}
	if strings.Contains(low, "/.ssh/") || strings.HasPrefix(low, ".ssh/") || strings.HasPrefix(low, "~/.ssh/") || strings.HasSuffix(low, "/.ssh") || low == ".ssh" {
		return "/.ssh/", true
	}
	if strings.HasSuffix(low, "/.git/config") || low == ".git/config" {
		return "/.git/config", true
	}

	// Check ~/.telesense/{RULES.md,SOUL.md,memories/MEMORY.md,memories/USER.md,hub.db}
	if idx := strings.Index(low, "/.telesense/"); idx >= 0 {
		rel := low[idx+len("/.telesense/"):]
		for _, f := range sensitiveTelesenseFiles {
			if rel == f {
				return "~/.telesense/" + f, true
			}
		}
	} else if strings.HasPrefix(low, ".telesense/") {
		rel := low[len(".telesense/"):]
		for _, f := range sensitiveTelesenseFiles {
			if rel == f {
				return "~/.telesense/" + f, true
			}
		}
	}

	for _, sub := range sensitivePathSubstrings {
		if strings.Contains(low, sub) || strings.HasPrefix(low, strings.TrimPrefix(sub, "/")) {
			return sub, true
		}
	}

	base := low
	if idx := strings.LastIndex(low, "/"); idx >= 0 {
		base = low[idx+1:]
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return base, true
	}
	for _, f := range sensitiveExactOrSuffixFiles {
		if base == f {
			return f, true
		}
	}
	// Catch cleaned relative references to sensitive telesense files (e.g. ./MEMORY.md, foo/../RULES.md).
	for _, f := range sensitiveTelesenseFiles {
		fb := path.Base(f)
		if low == f || strings.HasSuffix(low, "/"+f) || base == fb {
			return fb, true
		}
	}
	return "", false
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func checkFlagTargetPath(args []string, shortFlag string, longFlag string) (string, bool) {
	for j := 0; j < len(args); j++ {
		a := strings.Trim(args[j], `"'()`)
		if a == shortFlag || a == longFlag {
			if j+1 < len(args) {
				if reason, ok := isSensitiveWritePath(args[j+1]); ok {
					return reason, true
				}
			}
			continue
		}
		if shortFlag != "" && strings.HasPrefix(a, shortFlag) && len(a) > len(shortFlag) && !strings.HasPrefix(a, "--") {
			val := strings.TrimPrefix(a, shortFlag)
			val = strings.TrimPrefix(val, "=")
			if reason, ok := isSensitiveWritePath(val); ok {
				return reason, true
			}
			continue
		}
		if longFlag != "" && strings.HasPrefix(a, longFlag+"=") {
			val := strings.TrimPrefix(a, longFlag+"=")
			if reason, ok := isSensitiveWritePath(val); ok {
				return reason, true
			}
		}
	}
	return "", false
}

func detectShellSensitiveWrite(cmd string) (string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return "", false
	}
	cmd = strings.ReplaceAll(cmd, ">|", ">")
	segments := strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r'
	})
	for _, seg := range segments {
		// Redirections: > path, >> path
		for _, m := range shellRedirectRe.FindAllStringSubmatch(seg, -1) {
			if len(m) >= 2 {
				if reason, ok := isSensitiveWritePath(m[1]); ok {
					return reason, true
				}
			}
		}

		tokens := strings.Fields(seg)
		skipNext := false
		wrapperName := ""
		for i, tok := range tokens {
			if skipNext {
				skipNext = false
				continue
			}
			trimmed := strings.Trim(tok, `"'`)
			if isEnvAssignment(trimmed) {
				continue
			}
			if wrapperName != "" && strings.HasPrefix(trimmed, "-") && trimmed != "-" {
				if trimmed == "--" {
					wrapperName = ""
					continue
				}
				switch wrapperName {
				case "sudo":
					if strings.HasPrefix(trimmed, "--") {
						if sudoValueLongFlags[strings.ToLower(trimmed)] {
							skipNext = true
						}
					} else {
						for idx := 1; idx < len(trimmed); idx++ {
							if sudoValueShortFlags[trimmed[idx]] {
								if idx == len(trimmed)-1 {
									skipNext = true
								}
								break
							}
						}
					}
				case "env":
					if trimmed == "-u" || trimmed == "--unset" || trimmed == "-C" || trimmed == "--chdir" || trimmed == "-S" || trimmed == "--split-string" {
						skipNext = true
					}
				case "timeout":
					if trimmed == "-k" || trimmed == "--kill-after" || trimmed == "-s" || trimmed == "--signal" {
						skipNext = true
					}
				}
				continue
			}
			if wrapperName == "timeout" {
				// First non-flag token after timeout (and its flags) is the duration.
				wrapperName = ""
				continue
			}
			rawClean := strings.ToLower(strings.TrimLeft(trimmed, "$(`'"))
			rawClean = strings.TrimRight(rawClean, ")'\"`")
			rawClean = strings.ReplaceAll(rawClean, `\`, `/`)
			if rawClean == "/c" {
				continue
			}
			base := path.Base(rawClean)
			switch base {
			case "sudo", "env", "exec", "nohup", "setsid", "time", "command":
				wrapperName = base
				continue
			case "timeout":
				wrapperName = base
				// Skip timeout and its duration argument (if present).
				if i+1 < len(tokens) {
					next := strings.Trim(tokens[i+1], `"'()`)
					if !strings.HasPrefix(next, "-") {
						skipNext = true
						wrapperName = ""
					}
				}
				continue
			case "cmd", "cmd.exe":
				// Support `cmd /c copy src dst` and similar.
				wrapperName = base
				continue
			}
			// Check tee, cp, mv, install, touch, mkdir, ln, copy, move, xcopy, robocopy
			switch base {
			case "tee", "cp", "mv", "install", "touch", "mkdir", "ln", "copy", "move", "xcopy", "robocopy":
				for _, arg := range tokens[i+1:] {
					a := strings.Trim(arg, `"'()`)
					if strings.HasPrefix(a, "-") {
						continue
					}
					if reason, ok := isSensitiveWritePath(a); ok {
						return reason, true
					}
				}
			case "set-content", "add-content", "out-file":
				for _, arg := range tokens[i+1:] {
					a := strings.Trim(arg, `"'()`)
					la := strings.ToLower(a)
					if strings.HasPrefix(la, "-path=") || strings.HasPrefix(la, "-filepath=") {
						val := a[strings.IndexByte(a, '=')+1:]
						if reason, ok := isSensitiveWritePath(val); ok {
							return reason, true
						}
						continue
					}
					if strings.HasPrefix(a, "-") {
						continue
					}
					if reason, ok := isSensitiveWritePath(a); ok {
						return reason, true
					}
				}
			case "curl":
				if reason, ok := checkFlagTargetPath(tokens[i+1:], "-o", "--output"); ok {
					return reason, true
				}
			case "wget":
				if reason, ok := checkFlagTargetPath(tokens[i+1:], "-O", "--output-document"); ok {
					return reason, true
				}
			case "tar":
				if reason, ok := checkFlagTargetPath(tokens[i+1:], "-C", "--directory"); ok {
					return reason, true
				}
			case "unzip":
				if reason, ok := checkFlagTargetPath(tokens[i+1:], "-d", ""); ok {
					return reason, true
				}
			case "sed", "perl", "ruby":
				hasInPlace := false
				for _, arg := range tokens[i+1:] {
					a := strings.Trim(arg, `"'()`)
					if a == "-i" || strings.HasPrefix(a, "-i") {
						hasInPlace = true
						continue
					}
					if hasInPlace && !strings.HasPrefix(a, "-") {
						if reason, ok := isSensitiveWritePath(a); ok {
							return reason, true
						}
					}
				}
			}
			break
		}
	}
	return "", false
}

func hasRecursiveForceRM(text string) bool {
	segments := strings.FieldsFunc(text, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r' || r == '`' || r == '('
	})
	for _, seg := range segments {
		tokens := strings.Fields(seg)
		for i, tok := range tokens {
			clean := strings.ToLower(strings.Trim(tok, `"'()`))
			if clean != "rm" && !strings.HasSuffix(clean, "/rm") && clean != "rm.exe" && !strings.HasSuffix(clean, `\rm.exe`) {
				continue
			}
			hasR, hasF := false, false
			endOfFlags := false
			for _, arg := range tokens[i+1:] {
				if endOfFlags {
					continue
				}
				a := strings.Trim(arg, `"'()`)
				if a == "--" {
					endOfFlags = true
					continue
				}
				if strings.HasPrefix(a, "--") {
					la := strings.ToLower(a)
					if strings.HasPrefix(la, "--rec") {
						hasR = true
					} else if strings.HasPrefix(la, "--for") {
						hasF = true
					} else if strings.HasPrefix(la, "--no-pre") {
						return true
					}
					continue
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					for _, ch := range a[1:] {
						switch ch {
						case 'r', 'R':
							hasR = true
						case 'f':
							hasF = true
						}
					}
				}
			}
			if hasR && hasF {
				return true
			}
		}
	}
	return false
}

func hasRecursiveRM(text string) bool {
	segments := strings.FieldsFunc(text, func(r rune) bool {
		return r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r' || r == '`' || r == '('
	})
	for _, seg := range segments {
		tokens := strings.Fields(seg)
		for i, tok := range tokens {
			clean := strings.ToLower(strings.Trim(tok, `"'()`))
			if clean != "rm" && !strings.HasSuffix(clean, "/rm") && clean != "rm.exe" && !strings.HasSuffix(clean, `\rm.exe`) {
				continue
			}
			endOfFlags := false
			for _, arg := range tokens[i+1:] {
				if endOfFlags {
					continue
				}
				a := strings.Trim(arg, `"'()`)
				if a == "--" {
					endOfFlags = true
					continue
				}
				if strings.HasPrefix(a, "--") {
					la := strings.ToLower(a)
					if strings.HasPrefix(la, "--rec") || strings.HasPrefix(la, "--no-pre") {
						return true
					}
					continue
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					for _, ch := range a[1:] {
						if ch == 'r' || ch == 'R' {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func collectCommandsForCheck(req ToolRequest) []string {
	out := make([]string, 0, 1+len(req.CommandCandidates))
	seen := make(map[string]struct{}, 1+len(req.CommandCandidates))
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(req.Command)
	for _, c := range req.CommandCandidates {
		add(c)
	}
	return out
}

func buildCombinedText(req ToolRequest) string {
	parts := make([]string, 0, 3+len(req.CommandCandidates)+len(req.Args)+len(req.Paths))
	parts = append(parts, collectCommandsForCheck(req)...)
	parts = append(parts, req.Args...)
	parts = append(parts, req.Paths...)
	if req.RawInput != "" {
		parts = append(parts, req.RawInput)
	}
	return strings.Join(parts, " ")
}

func detectForeignHostPath(localKind, text string) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(localKind))
	if kind == "" {
		return "", false
	}
	switch kind {
	case "linux-vps", "linux-local", "darwin", "wsl":
		if foreignWindowsPathRe.MatchString(text) {
			return "foreign windows path on unix host", true
		}
	case "windows-native":
		if foreignUnixRootPathRe.MatchString(text) {
			return "foreign unix path on windows host", true
		}
	}
	return "", false
}

func classifyBaseTier(tool, command string) RiskTier {
	if readOnlyToolNames[tool] {
		return Tier0ReadOnly
	}
	if mutationToolNames[tool] {
		return Tier1Mutation
	}
	if shellToolNames[tool] || tool == "" {
		cmd := strings.TrimSpace(command)
		if cmd == "" {
			return Tier1Mutation
		}
		if isReadOnlyShellCommand(cmd) {
			return Tier0ReadOnly
		}
		return Tier1Mutation
	}
	// Unknown tools default conservatively to Tier 1 mutation.
	return Tier1Mutation
}

func isReadOnlyShellCommand(cmd string) bool {
	// Reject chained/redirected shell commands as read-only.
	if strings.ContainsAny(cmd, ";|&>`$\n") {
		return false
	}
	trimmed := strings.TrimSpace(cmd)
	lower := strings.ToLower(trimmed)
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return false
	}
	firstLower := strings.ToLower(tokens[0])

	// Reject mutating flags on otherwise read-only commands.
	if firstLower == "find" {
		for _, tok := range tokens[1:] {
			lt := strings.ToLower(tok)
			if lt == "-delete" || lt == "-exec" || lt == "-execdir" || lt == "-ok" || lt == "-okdir" {
				return false
			}
		}
	}
	if firstLower == "git" && len(tokens) >= 2 {
		sub := strings.ToLower(tokens[1])
		if sub == "branch" {
			for _, tok := range tokens[2:] {
				if tok == "-d" || tok == "-D" || tok == "-m" || tok == "-M" ||
					strings.HasPrefix(tok, "--delete") || strings.HasPrefix(tok, "--move") {
					return false
				}
			}
		}
		if sub == "diff" {
			for _, tok := range tokens[2:] {
				lt := strings.ToLower(tok)
				if lt == "--output" || strings.HasPrefix(lt, "--output=") {
					return false
				}
			}
		}
	}

	for _, prefix := range readOnlyShellPrefixes {
		if strings.HasSuffix(prefix, " ") {
			if strings.HasPrefix(lower, prefix) {
				return true
			}
		} else if lower == prefix || strings.HasPrefix(lower, prefix+" ") {
			return true
		}
	}
	return false
}
