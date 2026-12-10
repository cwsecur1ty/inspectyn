package main

import (
	"os"
	"strings"
	"testing"
)

// Release archives ship the licences of everything linked into the executable.
func TestNoticesCoverEveryModule(t *testing.T) {
	module, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	notices, err := os.ReadFile("../../THIRD_PARTY_NOTICES.md")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(string(module), "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		if len(fields) < 2 || !strings.Contains(fields[0], ".") || !strings.HasPrefix(fields[1], "v") {
			continue
		}
		checked++
		if !strings.Contains(string(notices), "\n## "+fields[0]+" "+fields[1]+"\n") {
			t.Errorf("%s %s is missing; run go run ./scripts/notices.go", fields[0], fields[1])
		}
	}
	if checked < 2 {
		t.Fatalf("found %d modules in go.mod", checked)
	}
}
