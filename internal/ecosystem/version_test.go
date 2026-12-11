package ecosystem_test

import (
	"testing"

	"github.com/omni-line/omni-audit/internal/ecosystem"
)

func TestSplitVersion(t *testing.T) {
	for _, tc := range []struct {
		eco           ecosystem.Ecosystem
		arg           string
		name, version string
		ok            bool
	}{
		{ecosystem.NPM(nil), "chalk", "chalk", "", false},
		{ecosystem.NPM(nil), "chalk@5.6.2", "chalk", "5.6.2", true},
		{ecosystem.NPM(nil), "@ctrl/tinycolor", "@ctrl/tinycolor", "", false},
		{ecosystem.NPM(nil), "@ctrl/tinycolor@4.1.0", "@ctrl/tinycolor", "4.1.0", true},
		{ecosystem.PyPI(nil), "requests==2.32.3", "requests", "2.32.3", true},
		{ecosystem.PyPI(nil), "requests", "requests", "", false},
		{ecosystem.Go(nil), "github.com/x/y@v1.2.3", "github.com/x/y", "v1.2.3", true},
		{ecosystem.Composer(nil), "monolog/monolog:3.7.0", "monolog/monolog", "3.7.0", true},
		{ecosystem.Maven(nil), "org.slf4j:slf4j-api", "org.slf4j:slf4j-api", "", false},
		{ecosystem.Maven(nil), "org.slf4j:slf4j-api:2.0.13", "org.slf4j:slf4j-api", "2.0.13", true},
	} {
		name, version, ok := tc.eco.SplitVersion(tc.arg)
		if name != tc.name || version != tc.version || ok != tc.ok {
			t.Errorf("%s %q: got (%q, %q, %v), want (%q, %q, %v)", tc.eco.Name, tc.arg, name, version, ok, tc.name, tc.version, tc.ok)
		}
	}
	for _, eco := range []ecosystem.Ecosystem{ecosystem.Docker(nil), ecosystem.Conan(nil)} {
		if eco.SplitVersion != nil {
			t.Errorf("%s: no malicious-package data, so no version syntax", eco.Name)
		}
	}
}
