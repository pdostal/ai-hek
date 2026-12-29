package workload

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveUserAnchorAndUnit(t *testing.T) {
	root := t.TempDir()
	anchor := "user.slice/user-1000.slice/user@1000.service/ai.slice/ai-hek.slice/ai-hek-workload.slice"
	if err := os.MkdirAll(filepath.Join(root, anchor, "workload.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Resolver{Root: root, Scope: "user", User: "workload", Slice: "ai-hek-workload.slice", Unit: "workload.service", LookupUID: func(string) (uint32, error) { return 1000, nil }}
	info, err := r.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if !info.AnchorExists || !info.UnitExists || info.Level != 6 || info.AnchorPath != anchor || info.UnitPath != anchor+"/workload.service" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestResolveMissingAnchorIsError(t *testing.T) {
	r := Resolver{Root: t.TempDir(), Scope: "system", Slice: "ai-hek-workload.slice", Unit: "workload.service"}
	if _, err := r.Resolve(); err == nil {
		t.Fatal("expected missing anchor error")
	}
}

func TestResolveMissingUnitIsNotFatal(t *testing.T) {
	root := t.TempDir()
	anchor := "system.slice/ai.slice/ai-hek.slice/ai-hek-workload.slice"
	if err := os.MkdirAll(filepath.Join(root, anchor), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Resolver{Root: root, Scope: "system", Slice: "ai-hek-workload.slice", Unit: "workload.service"}
	info, err := r.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if !info.AnchorExists || info.UnitExists {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestResolveRejectsBadSlice(t *testing.T) {
	r := Resolver{Scope: "system", Slice: "../escape.slice", Unit: "workload.service"}
	if _, err := r.Resolve(); err == nil {
		t.Fatal("expected invalid slice error")
	}
}
