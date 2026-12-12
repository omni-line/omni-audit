package ecosystem

import "strings"

// splitLast returns a SplitVersion func for "name<sep>version" arguments.
// The separator is searched from the end and must come after the first byte,
// so an npm scope (@scope/name) is never read as a version.
func splitLast(sep string) func(string) (name, version string, ok bool) {
	return func(arg string) (string, string, bool) {
		i := strings.LastIndex(arg, sep)
		if i <= 0 {
			return arg, "", false
		}
		return arg[:i], arg[i+len(sep):], true
	}
}

// splitMaven reads group:artifact:version. group:artifact is a bare name.
func splitMaven(arg string) (name, version string, ok bool) {
	if strings.Count(arg, ":") != 2 {
		return arg, "", false
	}
	i := strings.LastIndex(arg, ":")
	return arg[:i], arg[i+1:], true
}
