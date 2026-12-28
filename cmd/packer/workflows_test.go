// Workflow gate tests live here because `go test ./...` skips .github.
package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWorkflowsPinRefsAndNameSecrets(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.y*ml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:-\s+)?uses:\s*([^\s#]+)`)
	pinned := regexp.MustCompile(`@[0-9a-f]{40}$`)
	inherit := regexp.MustCompile(`(?m)^\s*secrets:\s*inherit\b`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if inherit.Match(data) {
			t.Errorf("%s: passes every secret with secrets: inherit", file)
		}
		for _, m := range uses.FindAllSubmatch(data, -1) {
			if ref := string(m[1]); !strings.HasPrefix(ref, "./") && !pinned.MatchString(ref) {
				t.Errorf("%s: %s is not pinned to a commit SHA", file, ref)
			}
		}
	}
}
