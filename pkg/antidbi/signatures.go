package antidbi

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Signatures match whole names. A substring also hits legitimate software, for
// example "libpin" in libpinyin, and AntiAttach would exit that process.
var (
	// dbiFile is the file name of a Frida, DynamoRIO or Intel Pin module.
	dbiFile = regexp.MustCompile(`^(` +
		`(lib)?frida-?(agent|gadget|tracer)(-(32|64|arm|arm64))?\.(so|dylib)` +
		`|libdynamorio\.(so|dylib)(\.[0-9]+)*` +
		`|libpin(3[a-z]*|dwarf)\.so` +
		`|pinbin` +
		`|linjector-.*` +
		`)$`)

	// dbiSocket is the last element of a Frida or linjector socket name.
	dbiSocket = regexp.MustCompile(`^(frida-|linjector-|re\.frida\.)`)

	// Thread names carry the executable name by default, so only exact matches.
	// gmain and gdbus are absent: every GLib program has threads with those names.
	dbiThreads = []string{"frida", "gum-js-loop", "linjector", "pool-frida"}
)

func isDBIFile(name string) bool {
	name = strings.TrimSuffix(name, " (deleted)")
	name = strings.TrimPrefix(path.Base(name), "memfd:")
	return dbiFile.MatchString(strings.ToLower(name))
}

// mapsHaveDBI reports whether a /proc/<pid>/maps listing maps a DBI module.
func mapsHaveDBI(maps string) bool {
	for line := range strings.Lines(maps) {
		// The path is the only field that can hold a slash.
		if i := strings.IndexByte(line, '/'); i >= 0 && isDBIFile(strings.TrimRight(line[i:], "\n")) {
			return true
		}
	}
	return false
}

// unixSocketsHaveDBI reports whether a /proc/net/unix listing names a Frida socket.
func unixSocketsHaveDBI(table string) bool {
	// Num RefCount Protocol Flags Type St Inode Path
	const fields, pathField = 8, 7
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) < fields {
			continue
		}
		name := strings.TrimPrefix(f[pathField], "@")
		if dbiSocket.MatchString(path.Base(name)) {
			return true
		}
	}
	return false
}

// envHasDBI reports whether a variable value names a DBI module.
func envHasDBI(value string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(value, func(r rune) bool {
		return r == ':' || r == ' ' || r == '='
	}), isDBIFile)
}
