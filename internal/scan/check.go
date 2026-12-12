package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/omni-line/omni-audit/internal/ecosystem"
	"github.com/omni-line/omni-audit/internal/manifest"
	"github.com/omni-line/omni-audit/internal/registry"
)

// Check verifies proposed package names for one ecosystem. It does not walk a
// tree and does not audit lockfiles. Each name is compared to the embedded
// popular-package corpus and looked up on the public registry.
//
// An argument may pin an exact version when the ecosystem has SplitVersion
// (npm chalk@5.6.2, PyPI requests==2.32.3). The version is only used for the
// malicious-package check; the name checks are the same with or without it.
//
// An invalid name (one the registry would never accept) is returned as an
// error and is not sent over the network. A failed lookup is a warning; the
// caller decides allow, block, or unknown from the result.
func Check(ctx context.Context, eco ecosystem.Ecosystem, names []string, opts Options) (*Result, error) {
	start := time.Now()
	if err := eco.Validate(); err != nil {
		return nil, err
	}
	names, err := cleanNames(names)
	if err != nil {
		return nil, err
	}

	res := &Result{Findings: []Finding{}, Checks: nameCheckReasons(opts)}
	ecoPtr := &eco
	checks := make(map[checkKey]*check)
	var ordered []*check
	nsChecks := make(map[nsKey]*nsCheck)
	var nsOrdered []*nsCheck
	var occs []occurrence      // one per name: unclaimed and typosquat checks
	var versioned []occurrence // one per name and version: malicious check
	seenVersion := make(map[string]struct{})

	for _, arg := range names {
		name, ver, err := splitArg(eco, arg)
		if err != nil {
			return nil, err
		}
		res.Stats.Packages++
		key := checkKey{eco.Name, eco.Key(name)}
		if allowlisted(opts, name, key.name) {
			res.Stats.Skipped++
			continue
		}
		vk := key.name + "\x00" + ver
		if _, ok := seenVersion[vk]; !ok {
			seenVersion[vk] = struct{}{}
			versioned = append(versioned, occurrence{
				key: key,
				eco: ecoPtr,
				dep: manifest.Dependency{Name: name, Version: ver},
			})
		}
		if _, ok := checks[key]; ok {
			continue
		}
		c := &check{eco: ecoPtr, name: name, status: registry.Unknown, err: errNotChecked}
		checks[key] = c
		ordered = append(ordered, c)
		if eco.Namespace != nil && eco.NamespaceChecker != nil {
			if ns, ok := eco.Namespace(name); ok {
				nk := nsKey{eco.Name, ns}
				if _, seen := nsChecks[nk]; !seen {
					nc := &nsCheck{eco: ecoPtr, ns: ns, status: registry.Unknown, err: errNotChecked}
					nsChecks[nk] = nc
					nsOrdered = append(nsOrdered, nc)
				}
			}
		}
		occs = append(occs, occurrence{
			key: key,
			eco: ecoPtr,
			dep: manifest.Dependency{Name: name},
		})
	}
	res.Stats.UniquePackages = len(ordered)
	if opts.NoUnclaimed {
		ordered, nsOrdered = nil, nil
	}

	runChecks(ctx, ordered, opts.Concurrency)
	runNamespaceChecks(ctx, nsOrdered, opts.Concurrency)

	for _, c := range ordered {
		if errors.Is(c.err, registry.ErrInvalidName) {
			return nil, c.err
		}
	}

	addUnclaimed(res, occs, checks, nsChecks)
	addRegistryWarnings(res, ordered)
	addNamespaceWarnings(res, nsOrdered)

	typos, err := auditTyposquats(opts, occs)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, typos...)
	mal, err := auditMalicious(opts, versioned, nil)
	if err != nil {
		return nil, err
	}
	res.Findings = append(supersedeUnclaimed(res.Findings, mal), mal...)

	finish(res, start)
	return res, ctx.Err()
}

// nameCheckReasons lists the checks a name lookup actually runs. Shadow
// registry, registry-config, and install-hook audits need a tree, so they
// are omitted.
func nameCheckReasons(opts Options) []string {
	out := []string{}
	for _, reason := range enabledChecks(opts) {
		if reason == ReasonShadowRegistry || reason == ReasonConfig || reason == ReasonInstallHook {
			continue
		}
		out = append(out, reason)
	}
	return out
}

// splitArg reads one check argument as a name and, when the ecosystem allows
// it, an exact version. A pinned range (chalk@^5) is an error: the check
// cannot tell which version it would install.
func splitArg(eco ecosystem.Ecosystem, arg string) (name, version string, err error) {
	if eco.SplitVersion == nil {
		return arg, "", nil
	}
	name, version, ok := eco.SplitVersion(arg)
	if !ok {
		return arg, "", nil
	}
	if strings.TrimSpace(name) == "" || !exactVersion(version) {
		return "", "", fmt.Errorf("%q: pass a package name, or a name with an exact version", arg)
	}
	return name, version, nil
}

func cleanNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("missing package name")
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, errors.New("empty package name")
		}
		out = append(out, name)
	}
	return out, nil
}
