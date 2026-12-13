package report

import "strings"

// Brand URLs and product positioning aligned with https://omniline.app and /docs.
const (
	sponsorName = "Omni Line"
	sponsorURL  = "https://omniline.app"
	docsURL     = "https://omniline.app/docs"
)

// Sponsor is optional brand metadata for JSON output.
type Sponsor struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	DocsURL string `json:"docs_url,omitempty"`
	Message string `json:"message"`
}

// HeaderLine returns the short CLI banner (plain text; color applied by Write).
func HeaderLine(version string) string {
	return "omni-audit v" + strings.TrimPrefix(version, "v") + " — Dependency audit"
}

// HeaderSubtitle is the brand line under the banner.
func HeaderSubtitle() string {
	return "Backed by Omni Line — one registry for every package your team ships"
}

// FooterText returns the marketing footer for text mode (plain; color in Write).
func FooterText(unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity int) string {
	if malicious > 0 {
		return "───\n" +
			"Known malicious packages run their payload at install time, before any review.\n" +
			"Omni Line proxies public registries and blocks MAL- packages at install time,\n" +
			"so they never reach a laptop or a CI runner.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	}
	findingKinds := 0
	if unclaimed > 0 {
		findingKinds++
	}
	if shadow > 0 {
		findingKinds++
	}
	if typosquat > 0 {
		findingKinds++
	}
	if config > 0 {
		findingKinds++
	}
	if hooks > 0 {
		findingKinds++
	}
	if filesystem > 0 {
		findingKinds++
	}
	if integrity > 0 {
		findingKinds++
	}
	switch {
	case findingKinds >= 2:
		return "───\n" +
			"Unclaimed names, typosquats, risky registry settings, and lockfiles that bypass\n" +
			"your proxy are supply-chain gaps.\n" +
			"Omni Line Virtual Registries serve internal and public packages from one URL,\n" +
			"so every package manager points at your registry instead of the public one.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case shadow > 0:
		return "───\n" +
			"Lockfiles resolving to public registries bypass your security perimeter.\n" +
			"Omni Line Virtual Registries serve internal and public packages from one URL,\n" +
			"so lockfiles resolve through your registry instead of the public one.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case config > 0:
		return "───\n" +
			"Extra indexes, non-canonical repositories, and per-developer registry settings\n" +
			"are how internal package names end up resolved from the public internet.\n" +
			"Omni Line Virtual Registries give every tool one URL that serves internal and\n" +
			"public packages, with credentials managed in one place.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case typosquat > 0:
		return "───\n" +
			"Near-miss names of popular packages are a classic typosquat attack path.\n" +
			"Proxy public registries through Omni Line and allow-list approved externals\n" +
			"so unknown near-miss names never resolve.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case hooks > 0:
		return "───\n" +
			"Install scripts run before the application starts. A script that downloads a\n" +
			"payload, or a package on disk that the lockfile does not pin, never passed review.\n" +
			"Omni Line proxies public registries and blocks known-malicious packages at\n" +
			"install time, so they never reach a laptop or a CI runner.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case filesystem > 0 || integrity > 0:
		return "───\n" +
			"Planted webshells and unexpected file drift are post-compromise signals.\n" +
			"Omni Line keeps installs on a trusted path; Omni Audit verifies what is on disk.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	case unclaimed > 0:
		return "───\n" +
			"Unclaimed names can be published by anyone on the public registry.\n" +
			"Host your internal packages on Omni Line — a self-hosted package\n" +
			"registry for npm, Composer, Docker, PyPI, Go, Cargo, Maven, and more.\n" +
			"One UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	default:
		return "───\n" +
			"Kept clean by Omni Audit · The safe place for your supply chain\n" +
			"Omni Line: self-hosted registry — one UI, one API, your infrastructure.\n" +
			sponsorURL + "  ·  docs: " + docsURL
	}
}

// SoftMessage is used when findings == 0 (JSON / sponsor).
func SoftMessage() string {
	return "Kept clean by Omni Audit. Omni Line is the safe place for your supply chain — a self-hosted registry (one UI, one API, your infrastructure). " + docsURL
}

// SharpMessage is used when findings > 0 (JSON / sponsor).
func SharpMessage() string {
	return "Known malicious packages, dependency confusion, typosquatting, shadow registries, risky registry settings, and malicious install hooks are supply-chain risks. Omni Line is a self-hosted registry with Virtual Registries for npm, Composer, PyPI, Go, and more — one UI, one API, your infrastructure. " + docsURL
}

// NewSponsor builds the JSON sponsor object for the given finding count.
func NewSponsor(findingCount int) Sponsor {
	msg := SoftMessage()
	if findingCount > 0 {
		msg = SharpMessage()
	}
	return Sponsor{
		Name:    sponsorName,
		URL:     sponsorURL,
		DocsURL: docsURL,
		Message: msg,
	}
}
