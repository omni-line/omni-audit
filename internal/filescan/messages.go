package filescan

import (
	"path"
	"strings"
)

// Severities mirror scan.Severity* without importing scan (avoids a cycle).
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Message describes a kind without quoting file contents.
func Message(kind string) string {
	switch kind {
	case KindHashIOC:
		return "file hash matches a known malicious indicator (SHA-256 IOC)"
	case KindSignature:
		return "file matches a known malware / webshell signature"
	case KindPHPWebshell:
		return "PHP file combines a dangerous sink with obfuscation or untrusted input"
	case KindPHPExec:
		return "PHP file runs a shell command fed from a request superglobal"
	case KindJSEval:
		return "JavaScript/TypeScript decodes a payload and evaluates or constructs a Function"
	case KindJSExfil:
		return "JavaScript/TypeScript reads credentials next to an outbound network call"
	case KindJSShell:
		return "JavaScript/TypeScript shells out next to a downloader or encoded payload"
	case KindPyExec:
		return "Python decodes or downloads a payload and executes it"
	case KindShellReverse:
		return "shell script looks like a reverse shell or interactive remote shell"
	case KindShellDownload:
		return "shell script downloads and pipes into an interpreter"
	case KindCIPersist:
		return "CI workflow or git hook runs a download-and-execute or reverse-shell pattern"
	case KindUploadScript:
		return "executable script placed under an upload or static asset directory"
	case KindMagicMismatch:
		return "file content magic bytes do not match the declared extension (possible disguise)"
	case KindTrojanSource:
		return "source contains bidirectional override or suspicious zero-width Unicode (Trojan Source)"
	case KindHighEntropy:
		return "high-entropy / long encoded line next to a dangerous sink (likely obfuscated payload)"
	default:
		return ""
	}
}

// Remediation is the default fix for a kind.
func Remediation(kind string) string {
	switch kind {
	case KindHashIOC, KindSignature, KindPHPWebshell, KindPHPExec, KindJSEval,
		KindJSExfil, KindJSShell, KindPyExec, KindShellReverse, KindShellDownload,
		KindCIPersist, KindUploadScript, KindMagicMismatch, KindHighEntropy:
		return "Quarantine the file, investigate how it arrived, and restore from a trusted source. Do not execute it."
	case KindTrojanSource:
		return "Remove bidirectional override and zero-width characters, or restore the file from a trusted source. Review surrounding code for logic that the invisible characters reorder."
	default:
		return ""
	}
}

// EcosystemFor returns a coarse ecosystem label for reporting.
func EcosystemFor(rel, kind string) string {
	switch kind {
	case KindMagicMismatch:
		return "binary"
	case KindTrojanSource:
		return "unicode"
	case KindCIPersist:
		return "ci"
	case KindUploadScript:
		return "web"
	}
	switch strings.ToLower(path.Ext(rel)) {
	case ".php", ".phtml", ".phar":
		return "php"
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx":
		return "javascript"
	case ".py":
		return "python"
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd":
		return "shell"
	case ".yml", ".yaml":
		return "ci"
	default:
		return "file"
	}
}
