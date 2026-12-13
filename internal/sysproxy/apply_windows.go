package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
const defaultProxyBypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;[::1];<local>"

// Nil denotes an absent registry value, including for empty strings.
type SystemSnapshot struct {
	ProxyEnable                               *uint32
	ProxyServer, ProxyOverride, AutoConfigURL *string
}

type backup struct {
	Version       int             `json:"version"`
	AppliedServer string          `json:"appliedServer"`
	Previous      *SystemSnapshot `json:"previous"`
}

// Manager is serialized by the controller's lifecycle lock.
type Manager struct {
	path   string
	read   func() (SystemSnapshot, error)
	write  func(SystemSnapshot) error
	active *backup // retain ownership even if the portable backup is removed mid-session
}

func NewManager(path string) *Manager {
	return &Manager{path: path, read: readSnapshot, write: writeSnapshot}
}

func validLocal(address string) bool {
	a, err := netip.ParseAddrPort(address)
	return err == nil && a.Addr() == netip.MustParseAddr("127.0.0.1") && a.Port() != 0
}

// Publish only a complete snapshot, without replacing a pending recovery.
func (m *Manager) saveBackup(b *backup) error {
	f, err := os.CreateTemp(filepath.Dir(m.path), ".sysproxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(b)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(m.path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
}

func (m *Manager) Apply(address string) error {
	if !validLocal(address) {
		return errors.New("系统代理必须使用本地 IPv4 地址")
	}
	if m.active != nil {
		return errors.New("系统代理已启用")
	}
	prev, err := m.read()
	if err != nil {
		return err
	}
	b := &backup{Version: 1, AppliedServer: address, Previous: &prev}
	if err = m.saveBackup(b); err != nil {
		return fmt.Errorf("无法备份系统代理，请先清理残留：%w", err)
	}
	// A disk flush can race another proxy client taking ownership.
	current, err := m.read()
	if err != nil || !reflect.DeepEqual(current, prev) {
		if err == nil {
			err = errors.New("系统代理已被外部修改，请确认后重试")
		}
		return errors.Join(err, os.Remove(m.path))
	}
	enabled, bypass := uint32(1), defaultProxyBypass
	if err = m.write(SystemSnapshot{&enabled, &address, &bypass, nil}); err != nil {
		// A partial write may not yet have enabled the proxy.
		cur, readErr := m.read()
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		if cur.ProxyServer != nil && *cur.ProxyServer == address {
			if rollback := m.write(prev); rollback != nil {
				return errors.Join(err, rollback)
			}
		}
		return errors.Join(err, os.Remove(m.path))
	}
	m.active = b
	return nil
}

func (m *Manager) Restore() (string, error) {
	b := m.active
	if b == nil {
		data, err := os.ReadFile(m.path)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if json.Unmarshal(data, &b) != nil || b == nil || b.Previous == nil || b.Version != 1 || !validLocal(b.AppliedServer) {
			return "", fmt.Errorf("备份无效，未自动恢复。请检查 Windows 系统代理设置。已保留原文件：%s", m.path)
		}
	}
	cur, err := m.read()
	if err != nil {
		return "", err
	}
	msg := "系统代理已被外部修改，保留当前设置"
	if cur.ProxyEnable != nil && *cur.ProxyEnable == 1 && cur.ProxyServer != nil && strings.EqualFold(strings.TrimSpace(*cur.ProxyServer), b.AppliedServer) {
		if err = m.write(*b.Previous); err != nil {
			return "", err
		}
		msg = "已恢复原系统代理"
	}
	m.active = nil
	err = os.Remove(m.path)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return msg, err
}

func readSnapshot() (s SystemSnapshot, err error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettings, registry.QUERY_VALUE)
	if err != nil {
		return s, err
	}
	defer k.Close()
	v, kind, err := k.GetIntegerValue("ProxyEnable")
	if err == nil {
		if kind != registry.DWORD {
			return s, registry.ErrUnexpectedType
		}
		enabled := uint32(v)
		s.ProxyEnable = &enabled
	} else if !errors.Is(err, registry.ErrNotExist) {
		return s, err
	}
	for name, dest := range map[string]**string{"ProxyServer": &s.ProxyServer, "ProxyOverride": &s.ProxyOverride, "AutoConfigURL": &s.AutoConfigURL} {
		value, kind, err := k.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return s, err
		}
		if kind != registry.SZ {
			return s, fmt.Errorf("%s 不是普通字符串，已取消修改", name)
		}
		*dest = &value
	}
	return s, nil
}

var internetSetOption = windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")

func writeSnapshot(s SystemSnapshot) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettings, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	remove := func(name string) error {
		err := k.DeleteValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	set := func(name string, v *string) error {
		if v == nil {
			return remove(name)
		}
		return k.SetStringValue(name, *v)
	}
	if err = set("ProxyServer", s.ProxyServer); err != nil {
		return err
	}
	if s.ProxyEnable == nil {
		err = remove("ProxyEnable")
	} else {
		err = k.SetDWordValue("ProxyEnable", *s.ProxyEnable)
	}
	if err != nil {
		return err
	}
	if err = set("ProxyOverride", s.ProxyOverride); err != nil {
		return err
	}
	if err = set("AutoConfigURL", s.AutoConfigURL); err != nil {
		return err
	}
	for _, option := range []uintptr{39, 37} {
		if ok, _, e := internetSetOption.Call(0, option, 0, 0); ok == 0 {
			return fmt.Errorf("刷新系统代理 (%d)：%w", option, e)
		}
	}
	return nil
}
