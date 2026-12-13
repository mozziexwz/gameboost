package sysproxy

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInvalidBackupShowsPathAndPreservesFile(t *testing.T) {
	for name, data := range map[string]string{
		"syntax":  `{"private":"do-not-display",`,
		"missing": `{"version":1,"appliedServer":"127.0.0.1:8888","private":"do-not-display"}`,
		"address": `{"version":1,"appliedServer":"0.0.0.0:8888","previous":{},"private":"do-not-display"}`,
		"version": `{"version":2,"appliedServer":"127.0.0.1:8888","previous":{},"private":"do-not-display"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "系统代理 备份.json")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			m := Manager{path: path,
				read:  func() (SystemSnapshot, error) { t.Fatal("read registry"); return SystemSnapshot{}, nil },
				write: func(SystemSnapshot) error { t.Fatal("wrote registry"); return nil },
			}
			_, err := m.Restore()
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "未自动恢复") ||
				!strings.Contains(err.Error(), "Windows") || strings.Contains(err.Error(), "do-not-display") {
				t.Fatalf("unexpected diagnostic: %v", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != data {
				t.Fatalf("backup changed: %v", err)
			}
		})
	}
}

func TestProxyRecovery(t *testing.T) {
	one, zero := uint32(1), uint32(0)
	empty, old, pac := "", "127.0.0.1:8888", "https://example.test/pac"
	const address = "127.0.0.1:51000"
	for _, prev := range []SystemSnapshot{{}, {&zero, &empty, nil, &empty}, {&one, &old, &empty, &pac}} {
		for _, change := range []string{"none", "server", "disabled"} {
			cur := prev
			path := filepath.Join(t.TempDir(), "backup.json")
			manager := func() *Manager {
				return &Manager{path: path, read: func() (SystemSnapshot, error) { return cur, nil }, write: func(s SystemSnapshot) error {
					if _, err := os.Stat(path); err != nil {
						t.Fatal("no backup before mutation")
					}
					cur = s
					return nil
				}}
			}
			m := manager()
			if err := m.Apply(address); err != nil {
				t.Fatal(err)
			}
			if *cur.ProxyEnable != 1 || *cur.ProxyServer != address || *cur.ProxyOverride != defaultProxyBypass || cur.AutoConfigURL != nil {
				t.Fatal(cur)
			}
			if err := m.Apply(address); err == nil {
				t.Fatal("overwrote backup")
			}
			want := prev
			switch change {
			case "server":
				cur.ProxyServer = &old
				want = cur
			case "disabled":
				cur.ProxyEnable = &zero
				want = cur
			case "none":
				padded := " " + address + " "
				cur.ProxyServer = &padded
			}
			recovered := manager()
			if msg, err := recovered.Restore(); err != nil || msg == "" || !reflect.DeepEqual(cur, want) {
				t.Fatal(change, msg, err, cur)
			}
			if msg, err := recovered.Restore(); err != nil || msg != "" {
				t.Fatal(msg, err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

func TestApplyFailure(t *testing.T) {
	var cur SystemSnapshot
	failed := errors.New("refresh failed")
	m := Manager{path: filepath.Join(t.TempDir(), "backup"), read: func() (SystemSnapshot, error) { return cur, nil }, write: func(s SystemSnapshot) error {
		cur = s
		if s.ProxyServer != nil {
			return failed
		}
		return nil
	}}
	if err := m.Apply("0.0.0.0:12345"); err == nil {
		t.Fatal("non-loopback allowed")
	}
	if err := m.Apply("127.0.0.1:12345"); !errors.Is(err, failed) || cur != (SystemSnapshot{}) {
		t.Fatal(cur, err)
	}
	if _, err := os.Stat(m.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestRestoreUsesLiveSnapshotWhenBackupDisappears(t *testing.T) {
	var cur SystemSnapshot
	m := Manager{path: filepath.Join(t.TempDir(), "backup"), read: func() (SystemSnapshot, error) { return cur, nil }, write: func(v SystemSnapshot) error { cur = v; return nil }}
	if err := m.Apply("127.0.0.1:52000"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(m.path); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Restore(); err != nil || cur != (SystemSnapshot{}) {
		t.Fatal(err, cur)
	}
	if err := os.WriteFile(m.path, []byte(`{"version":1,"appliedServer":"127.0.0.1:52000"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Restore(); err == nil {
		t.Fatal("accepted missing snapshot")
	}
}

func TestProxyChangedDuringBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup")
	external := "127.0.0.1:7890"
	m := Manager{path: path, read: func() (SystemSnapshot, error) {
		if _, err := os.Stat(path); err == nil {
			return SystemSnapshot{ProxyServer: &external}, nil
		}
		return SystemSnapshot{}, nil
	}, write: func(SystemSnapshot) error { t.Fatal("overwrote external changes"); return nil }}
	if err := m.Apply("127.0.0.1:55555"); err == nil {
		t.Fatal("ignored external change")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply("127.0.0.1:55555"); err == nil {
		t.Fatal("replaced pending backup")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "pending" {
		t.Fatal(string(data), err)
	}
}
