package transform

import (
	"path/filepath"
	"regexp"
	"testing"
)

// Declared names reach the symbol table, so they must not say what they do.
func TestGeneratedNamesAreNeutral(t *testing.T) {
	mod := newModule(t, "testdata/corpus")
	if err := New(DefaultConfig()).TransformDir(filepath.Join(mod, "src"), filepath.Join(mod, "out")); err != nil {
		t.Fatalf("transform: %v", err)
	}
	marker := regexp.MustCompile(`(?m)^(?:func|var|\t)\s*\(?\s*\w*(?i:decStr|mba_|blind|_call_|junk|_obf|buildID|_state_|_once|_pool)\w*`)
	if found := marker.FindAllString(goSource(t, filepath.Join(mod, "out")), 5); len(found) > 0 {
		t.Errorf("generated names give their purpose away: %q", found)
	}
}
