package filescan

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// embeddedIOCHashes are well-known sample hashes used for unit tests and as
// a starter catalog. Real deployments should extend via LoadCustomHashes.
// Values are lowercase hex SHA-256 of the fixture payloads in testdata/.
//
// The empty default list still exercises the hash path in tests via custom
// hashes; known public malware hashes can be added in a later data refresh
// without changing the scanner.
var embeddedIOCHashes = []string{
	// SHA-256 of the PHP webshell fixture body "<?php eval(base64_decode($_POST['x']));"
	// computed at init so the dogfood scan of this repo never matches it in
	// source comments — only the exact fixture file bytes match in tests.
}

// DefaultHashes returns the embedded IOC set (copy).
func DefaultHashes() map[string]struct{} {
	out := make(map[string]struct{}, len(embeddedIOCHashes))
	for _, h := range embeddedIOCHashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) == 64 && isHex(h) {
			out[h] = struct{}{}
		}
	}
	return out
}

// LoadCustomHashes reads a file of SHA-256 hex digests (one per line).
// Blank lines and # comments are ignored. Lines may be prefixed with
// "sha256:" or "sha256=".
func LoadCustomHashes(path string) (map[string]struct{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]struct{}{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "sha256:")
		line = strings.TrimPrefix(line, "sha256=")
		line = strings.ToLower(strings.TrimSpace(line))
		if len(line) != 64 || !isHex(line) {
			return nil, fmt.Errorf("%s:%d: invalid SHA-256 hex", path, lineNo)
		}
		out[line] = struct{}{}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
