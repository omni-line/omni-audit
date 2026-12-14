package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/omni-line/omni-audit/internal/installhook"
	"github.com/omni-line/omni-audit/internal/scan"
)

// SARIF 2.1.0 output for GitHub code scanning and other SAST dashboards.
// Only the subset of the schema that omni-audit populates is modeled.

const (
	sarifSchema          = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifRuleUnclaimed   = scan.RuleUnclaimed
	sarifRuleShadow      = scan.RuleShadowRegistry
	sarifRuleTyposquat   = scan.RuleTyposquat
	sarifRuleMalicious   = scan.RuleMalicious
	sarifRuleRegConfig   = scan.RuleConfig
	sarifRuleInstallHook = scan.RuleInstallHook
	sarifRuleFilesystem  = scan.RuleFilesystem
	sarifRuleIntegrity   = scan.RuleIntegrity
	toolInfoURI          = "https://github.com/omni-line/omni-audit"
	fingerprintK         = "omniAudit/v1"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifText       `json:"shortDescription"`
	FullDescription      sarifText       `json:"fullDescription"`
	Help                 sarifText       `json:"help"`
	HelpURI              string          `json:"helpUri"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func writeSARIF(w io.Writer, res *scan.Result, opts Options) error {
	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "omni-audit",
				Version:        strings.TrimPrefix(opts.Version, "v"),
				InformationURI: toolInfoURI,
				Rules:          []sarifRule{unclaimedRule(), shadowRule(), typosquatRule(), maliciousRule(), configRule(), installHookRule(), filesystemRule(), integrityRule()},
			}},
			Invocations: []sarifInvocation{invocation(res)},
			Results:     make([]sarifResult, 0, len(res.Findings)),
		}},
	}
	for _, f := range res.Findings {
		log.Runs[0].Results = append(log.Runs[0].Results, sarifFinding(f))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return fmt.Errorf("encode sarif: %w", err)
	}
	return nil
}

func unclaimedRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleUnclaimed,
		Name: "UnclaimedPackageName",
		ShortDescription: sarifText{
			Text: "Dependency name is unclaimed on its public registry",
		},
		FullDescription: sarifText{
			Text: "The dependency is not registered on the public registry for its ecosystem. " +
				"Anyone can publish a package with this name; a build that resolves it from the " +
				"public registry instead of your private source would install that code (dependency confusion).",
		},
		Help: sarifText{
			Text: "Claim the name (or its scope/vendor) on the public registry, and configure your " +
				"package manager so internal names resolve only from your private registry.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "dependency-confusion"},
			"security-severity": "8.1",
			"precision":         "high",
		},
	}
}

func shadowRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleShadow,
		Name: "UnexpectedPackageSource",
		ShortDescription: sarifText{
			Text: "Lockfile dependency resolves outside the expected registry proxy",
		},
		FullDescription: sarifText{
			Text: "A lockfile records a resolution URL on a public or unexpected registry host. " +
				"Installs that follow this URL bypass the internal registry proxy and its " +
				"security controls (shadow registry / broken proxy configuration).",
		},
		Help: sarifText{
			Text: "Configure the package manager to use your internal registry proxy, regenerate " +
				"the lockfile so resolved URLs use that host, or adopt Omni Line Virtual Registries.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "shadow-registry"},
			"security-severity": "7.5",
			"precision":         "high",
		},
	}
}

func typosquatRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleTyposquat,
		Name: "TyposquatPackageName",
		ShortDescription: sarifText{
			Text: "Dependency name is a near-miss of a popular package",
		},
		FullDescription: sarifText{
			Text: "The dependency name is 1–2 edits away from a high-download package (or a " +
				"peer in the same namespace). Attackers publish near-miss names so a typo in a " +
				"manifest installs malware.",
		},
		Help: sarifText{
			Text: "Confirm the package name is intentional. If it is a typo, correct it to the " +
				"suggested package. Proxy public registries and allow-list approved externals.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "typosquat"},
			"security-severity": "8.1",
			"precision":         "high",
		},
	}
}

func maliciousRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleMalicious,
		Name: "KnownMaliciousPackage",
		ShortDescription: sarifText{
			Text: "Dependency was published to a public registry as malware",
		},
		FullDescription: sarifText{
			Text: "The dependency matches an OpenSSF malicious-packages (MAL-) advisory for this " +
				"name, at this version or at every version. Malicious packages typically run " +
				"their payload in install scripts, so any machine that installed it may be compromised.",
		},
		Help: sarifText{
			Text: scan.RemediationMalicious,
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "malware"},
			"security-severity": "9.8",
			"precision":         "very-high",
		},
	}
}

func configRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleRegConfig,
		Name: "RiskyRegistryConfiguration",
		ShortDescription: sarifText{
			Text: "Package-manager configuration enables dependency confusion, leaks a credential, or disables TLS",
		},
		FullDescription: sarifText{
			Text: "A configuration file (.npmrc, .yarnrc.yml, pip.conf, requirements, pyproject.toml, " +
				"Pipfile, composer.json, auth.json, Gemfile, .cargo/config.toml, settings.xml, or a " +
				"build script) merges public and internal indexes, makes a repository non-canonical, " +
				"stores a registry credential in plain text, or reaches a registry without verified TLS.",
		},
		Help: sarifText{
			Text: "Use one registry URL that serves internal and public packages, keep credentials in " +
				"environment variables or user-level config, and use HTTPS with certificate checks.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "dependency-confusion", "configuration"},
			"security-severity": "7.5",
			"precision":         "high",
		},
	}
}

func installHookRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleInstallHook,
		Name: "SuspiciousInstallHook",
		ShortDescription: sarifText{
			Text: "Install script looks like a payload, or an installed package disagrees with the lockfile",
		},
		FullDescription: sarifText{
			Text: "An npm lifecycle script, the local file it runs, setup.py, a .pth file, or binding.gyp " +
				"shells out to a downloader, decodes a payload and executes it, or reads credentials and " +
				"opens a network connection. With --installed, an npm package on disk is also reported " +
				"when its name or version is not in the nearest lockfile.",
		},
		Help: sarifText{
			Text: installhook.Remediation(installhook.KindShell),
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "supply-chain", "malware", "install-script"},
			"security-severity": "8.5",
			"precision":         "high",
		},
	}
}

func filesystemRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleFilesystem,
		Name: "FilesystemMalwareOrInjection",
		ShortDescription: sarifText{
			Text: "Local file matches a malware signature, injection pattern, or anomaly heuristic",
		},
		FullDescription: sarifText{
			Text: "A file on disk matches a known IOC or webshell signature, combines obfuscation or " +
				"untrusted input with a dangerous sink, disguises executable or script content behind " +
				"another extension, contains Trojan Source Unicode, or pairs high entropy with a sink.",
		},
		Help: sarifText{
			Text: "Quarantine the file, investigate how it arrived, and restore from a trusted source. Do not execute it.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "malware", "injection", "filesystem"},
			"security-severity": "8.5",
			"precision":         "high",
		},
	}
}

func integrityRule() sarifRule {
	return sarifRule{
		ID:   sarifRuleIntegrity,
		Name: "IntegrityBaselineDrift",
		ShortDescription: sarifText{
			Text: "File added, modified, or deleted relative to the integrity baseline",
		},
		FullDescription: sarifText{
			Text: "A SHA-256 baseline of a trusted directory no longer matches the tree on disk. " +
				"Added, modified, or deleted files may indicate tampering on a deployed host.",
		},
		Help: sarifText{
			Text: "Investigate the drift, restore from a trusted release if unexpected, and regenerate the baseline only after review.",
		},
		HelpURI:              toolInfoURI + "#readme",
		DefaultConfiguration: sarifRuleConfig{Level: "error"},
		Properties: map[string]any{
			"tags":              []string{"security", "integrity", "filesystem"},
			"security-severity": "7.5",
			"precision":         "very-high",
		},
	}
}

func invocation(res *scan.Result) sarifInvocation {
	inv := sarifInvocation{ExecutionSuccessful: res.Complete()}
	for _, wn := range res.Warnings {
		msg := wn.Message
		if wn.Package != "" {
			msg = fmt.Sprintf("%s %s (%s): %s", wn.Ecosystem, wn.Package, wn.Manifest, wn.Message)
		} else if wn.Manifest != "" {
			msg = fmt.Sprintf("%s: %s", wn.Manifest, wn.Message)
		}
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
			Level:   "warning",
			Message: sarifText{Text: msg},
		})
	}
	return inv
}

func sarifFinding(f scan.Finding) sarifResult {
	uri := scan.ReportPath(f.Manifest)
	ruleID := scan.RuleID(f.Reason)
	msg := fmt.Sprintf("%s package %q is not registered on %s. Anyone can publish it.", f.Ecosystem, f.Package, registryLabel(f))
	switch f.Reason {
	case scan.ReasonShadowRegistry:
		msg = fmt.Sprintf("%s package %q resolves from %s instead of your expected registry proxy.", f.Ecosystem, f.Package, registryLabel(f))
		if f.ResolvedURL != "" {
			msg += " Resolved URL: " + f.ResolvedURL + "."
		}
	case scan.ReasonMalicious:
		msg = f.Message + "."
	case scan.ReasonConfig:
		msg = fmt.Sprintf("%s setting %q: %s.", f.Ecosystem, f.Package, f.Message)
	case scan.ReasonInstallHook:
		msg = fmt.Sprintf("%s package %q: %s.", f.Ecosystem, f.Package, f.Message)
	case scan.ReasonFilesystem, scan.ReasonIntegrity:
		msg = fmt.Sprintf("%s: %s.", f.Manifest, f.Message)
	case scan.ReasonTyposquat:
		switch {
		case f.Message != "":
			msg = f.Message + "."
		case len(f.Suggestions) > 0:
			msg = fmt.Sprintf("%s package %q looks like a typosquat of %q.", f.Ecosystem, f.Package, f.Suggestions[0])
		default:
			msg = fmt.Sprintf("%s package %q looks like a typosquat of a popular package.", f.Ecosystem, f.Package)
		}
	}
	if f.Remediation != "" {
		msg += " " + f.Remediation
	}
	loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}}}
	if f.Line > 0 {
		loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
	}
	props := map[string]string{"ecosystem": f.Ecosystem, "package": f.Package, "reason": f.Reason}
	if f.Version != "" {
		props["version"] = f.Version
	}
	if f.Group != "" {
		props["group"] = f.Group
	}
	if f.ResolvedURL != "" {
		props["resolved_url"] = f.ResolvedURL
	}
	if f.Kind != "" {
		props["kind"] = f.Kind
	}
	if f.Technique != "" {
		props["technique"] = f.Technique
	}
	if len(f.Suggestions) > 0 {
		props["suggestion"] = f.Suggestions[0]
	}
	sev := f.Severity
	if sev == "" {
		sev = scan.SeverityHigh
	}
	props["severity"] = sev
	if len(f.IDs) > 0 {
		props["ids"] = strings.Join(f.IDs, ", ")
	}
	if f.Campaign != "" {
		props["campaign"] = f.Campaign
	}
	if f.Namespace != "" {
		props["namespace"] = f.Namespace
	}
	if f.NamespaceStatus != "" {
		props["namespace_status"] = f.NamespaceStatus
	}
	level, secSev := sarifSeverity(sev)
	props["security-severity"] = secSev
	return sarifResult{
		RuleID:              ruleID,
		Level:               level,
		Message:             sarifText{Text: msg},
		Locations:           []sarifLocation{loc},
		PartialFingerprints: map[string]string{fingerprintK: scan.Fingerprint(f)},
		Properties:          props,
	}
}

func sarifSeverity(sev string) (level, securitySeverity string) {
	switch sev {
	case scan.SeverityCritical:
		return "error", "9.0"
	case scan.SeverityMedium:
		return "warning", "5.5"
	case scan.SeverityLow:
		return "warning", "3.1"
	default:
		return "error", "8.1"
	}
}

func registryLabel(f scan.Finding) string {
	if f.Registry != "" {
		return f.Registry
	}
	return "the public registry"
}
