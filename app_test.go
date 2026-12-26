package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mozziexwz/gameboost/internal/app"
	"github.com/mozziexwz/gameboost/internal/logx"
	"github.com/mozziexwz/gameboost/internal/store"
)

func TestImportSelectsNodeAfterDeletingCurrentConfig(t *testing.T) {
	layout := store.NewLayout(t.TempDir())
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	log, err := logx.New("", 0)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{layout: layout, ctl: app.New(app.Deps{Layout: layout, Log: log}), log: log}
	const link = "mierus://test:fixture@192.0.2.10?profile=test&port=443&protocol=TCP"
	orig, err := a.ImportLink("old", link, false)
	if err != nil || a.ctl.Status().Config != orig.Name {
		t.Fatalf("first import = %+v, %v", orig, err)
	}
	if err := a.DeleteConfig(orig.Name); err != nil {
		t.Fatal(err)
	}
	if s, err := layout.LoadSettings(); err != nil || s.CurrentConfig != "" || a.ctl.Status().Config != "" {
		t.Fatalf("old selection persisted: %+v, %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(layout.Configs, orig.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old config file: %v", err)
	}
	next, err := a.ImportLink("new", link, false)
	if err != nil || a.ctl.Status().Config != next.Name {
		t.Fatalf("new import = %+v, %v, state %+v", next, err, a.ctl.Status())
	}
}

type overviewSystem struct{ app.System }

func (overviewSystem) Elevated() bool            { return true }
func (overviewSystem) Conflicts() []app.Conflict { return nil }

func TestOverviewShowsUDPOnlyAndReturnsEmptyRuleLists(t *testing.T) {
	layout := store.NewLayout(t.TempDir())
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layout.Settings, []byte(`{"currentConfig":"udp.json","processes":null,"processFolders":null,"targets":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	log, _ := logx.New("", 0)
	a := &App{layout: layout, ctl: app.New(app.Deps{Layout: layout, Log: log, System: overviewSystem{}}), log: log}
	if _, err := a.ImportLink("udp", "mierus://test:fixture@192.0.2.10?profile=test&port=443&protocol=UDP", false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ImportLink("ipv6", "mierus://test:fixture@[2606:4700::1]?profile=test&port=443&protocol=TCP", false); err != nil {
		t.Fatal(err)
	}
	overview := a.Overview()
	if overview.Processes == nil || overview.ProcessFolders == nil || overview.Targets == nil {
		t.Fatalf("overview returned a null rule list: %+v", overview)
	}
	if len(overview.Configs) != 2 || overview.Configs[1].TCP || !overview.Configs[1].UDP || !overview.Configs[1].Current {
		t.Fatalf("expected a UDP-only node: %+v", overview.Configs)
	}
	if ipv6 := overview.Configs[0]; !ipv6.TCP || ipv6.Entrance != "[2606:4700::1]:443" {
		t.Fatalf("IPv6 entrance: %+v", ipv6)
	}
}

func TestSystemProxyOverview(t *testing.T) {
	layout := store.NewLayout(t.TempDir())
	a := &App{layout: layout, ctl: app.New(app.Deps{Layout: layout, System: overviewSystem{}})}
	if a.Overview().SystemProxy {
		t.Fatal("enabled by default")
	}
	if err := a.SetSystemProxy(true); err != nil {
		t.Fatal(err)
	}
	if o := a.Overview(); !o.SystemProxy || o.Status.LocalProxy != "" {
		t.Fatal(o)
	}
}

func TestGlobalOverview(t *testing.T) {
	layout := store.NewLayout(t.TempDir())
	a := &App{layout: layout, ctl: app.New(app.Deps{Layout: layout, System: overviewSystem{}})}
	if err := a.SetSystemProxy(true); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	if o := a.Overview(); o.SystemProxy || o.Mode != "global" || len(o.BuiltinDirectCIDRs) != 12 || o.ExcludedProcesses == nil || o.GlobalDirectCIDRs == nil || o.ExcludedFolders == nil {
		t.Fatal(o)
	}
	if _, err := a.SetGlobalRules([]string{"demo.exe"}, []string{"C:/Game"}, []string{"203.0.113.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetMode("ip"); err != nil {
		t.Fatal(err)
	}
	if o := a.Overview(); !o.SystemProxy || o.ExcludedProcesses[0] != "demo.exe" || o.GlobalDirectCIDRs[0] != "203.0.113.0/24" {
		t.Fatal(o)
	}
}
