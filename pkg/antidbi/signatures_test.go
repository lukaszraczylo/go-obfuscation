package antidbi

import (
	"slices"
	"testing"
)

func TestDBIFileNames(t *testing.T) {
	for name, want := range map[string]bool{
		"/tmp/frida-1a2b/frida-agent-64.so":         true,
		"/memfd:frida-agent-64.so (deleted)":        true,
		"/opt/x/frida-gadget.so":                    true,
		"/opt/x/FridaGadget.dylib":                  true,
		"/opt/dr/lib64/libdynamorio.so.11.3":        true,
		"/opt/pin/intel64/lib/libpin3dwarf.so":      true,
		"/opt/pin/intel64/bin/pinbin":               true,
		"/usr/lib/x86_64-linux-gnu/libpinyin.so.13": false,
		"/usr/lib/libpinentry.so":                   false,
		"/usr/lib/libpinglib.so":                    false,
		"/home/frida/app":                           false,
		"/srv/frida-agent-docs/server":              false,
		"/usr/bin/frida-agent-scanner":              false,
		"/srv/dynamorio/report":                     false,
		"/usr/bin/pinbinder":                        false,
	} {
		if got := isDBIFile(name); got != want {
			t.Errorf("isDBIFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestUnixSocketNames(t *testing.T) {
	const prefix = "0000000000000000: 00000002 00000000 00010000 0001 01 1234 "
	for path, want := range map[string]bool{
		"@/frida-9c1b2d3e-aaaa":    true,
		"/tmp/x/linjector-42":      true,
		"@re.frida.server":         true,
		"/home/frida/app.sock":     false,
		"/run/fridayd/control":     false,
		"/run/user/1000/bus":       false,
		"/srv/linjectors/api.sock": false,
	} {
		if got := unixSocketsHaveDBI(prefix + path + "\n"); got != want {
			t.Errorf("unixSocketsHaveDBI(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestEnvValues(t *testing.T) {
	for value, want := range map[string]bool{
		"/usr/lib/libpinyin.so":            false,
		"-Dlock.pinning=true":              false,
		"/home/frida/lib":                  false,
		"/a/libc.so:/b/libdynamorio.so":    true,
		"-agentpath:/x/frida-agent.so=foo": true,
	} {
		if got := envHasDBI(value); got != want {
			t.Errorf("envHasDBI(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestThreadSignaturesSkipExecutableNames(t *testing.T) {
	for _, name := range []string{"gmain", "gdbus", "fridayreport", "frida-exporter"} {
		if slices.Contains(dbiThreads, name) {
			t.Errorf("%q is a thread signature", name)
		}
	}
}
