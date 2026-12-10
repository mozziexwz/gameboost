// Package engine embeds the mieru client. It loads a mieru client JSON
// configuration, builds the client multiplexer and serves a loopback-only
// SOCKS5 endpoint protected by per-session credentials. The wiring mirrors
// "mieru run", so proxied traffic takes the same code path as the standalone
// mieru client.
package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/enfein/mieru/v3/pkg/appctl"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/common"
	"google.golang.org/protobuf/proto"

	"github.com/mozziexwz/gameboost/internal/doh"
)

// Transports between the core and the node. A node that serves UDP lists a
// UDP binding next to its TCP one, on the same port.
const (
	TransportTCP = "tcp"
	TransportUDP = "udp"
)

var errInvalidIPv6Entrance = errors.New("不是可用的公网 IPv6 地址")

// Config is a validated mieru client configuration and its active profile.
type Config struct {
	Client  *appctlpb.ClientConfig
	Profile *appctlpb.ClientProfile
}

// LoadConfigFile reads and validates a mieru client JSON file, the same
// format accepted by "mieru replace config".
func LoadConfigFile(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败：%w", err)
	}
	return ParseConfig(b)
}

// ParseConfig validates a complete mieru client JSON configuration with the
// same rules mieru applies before replacing its stored configuration.
// Fields the launcher manages itself (socks5Port, socks5Authentication,
// httpProxyPort, rpcPort) are still validated but ignored at runtime.
func ParseConfig(b []byte) (*Config, error) {
	client := &appctlpb.ClientConfig{}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if !json.Valid(b) {
		return nil, errors.New("节点配置 JSON 格式无效")
	}
	if err := common.UnmarshalJSON(b, client); err != nil {
		return nil, fmt.Errorf("不是有效的 GAMEBOOST 节点配置：%w", err)
	}
	for _, profile := range client.GetProfiles() {
		for _, server := range profile.GetServers() {
			host := serverHost(server)
			if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && !doh.IsPublicIPv6Entrance(ip) {
				return nil, fmt.Errorf("节点入口 %s %w", host, errInvalidIPv6Entrance)
			}
		}
	}
	if err := appctl.ValidateFullClientConfig(client); err != nil {
		return nil, fmt.Errorf("配置校验失败：%w", err)
	}
	profile, err := appctl.GetActiveProfileFromConfig(client, client.GetActiveProfile())
	if err != nil {
		return nil, fmt.Errorf("找不到当前使用的配置方案：%w", err)
	}
	return &Config{Client: client, Profile: profile}, nil
}

func serverHost(server *appctlpb.ServerEndpoint) string {
	if host := strings.TrimSpace(server.GetDomainName()); host != "" {
		return host
	}
	return strings.TrimSpace(server.GetIpAddress())
}

// ParseConfigLink uses mieru's importer without modifying its own global
// config directory. Links can contain passwords, so parser errors stay local.
func ParseConfigLink(link string) (*Config, []byte, error) {
	link = strings.TrimSpace(link)
	if !strings.HasPrefix(link, "mierus://") {
		return nil, nil, errors.New("请粘贴以 mierus:// 开头的节点链接")
	}
	client, err := appctl.ParseURLClientConfig(link)
	if err != nil || len(client.GetProfiles()) != 1 {
		return nil, nil, errors.New("节点链接无效，请检查用户名、密码、主机、端口和协议")
	}
	client.ActiveProfile = proto.String(client.GetProfiles()[0].GetProfileName())
	// The launcher ignores the file's SOCKS port and creates a random
	// authenticated loopback listener. The JSON schema requires a valid port.
	client.Socks5Port = proto.Int32(1080)
	b, err := common.MarshalJSON(client)
	if err != nil {
		return nil, nil, errors.New("无法生成节点配置")
	}
	cfg, err := ParseConfig(b)
	if errors.Is(err, errInvalidIPv6Entrance) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, errors.New("节点链接校验失败")
	}
	return cfg, append(b, '\n'), nil
}

// Transports reports which transports the active profile has bindings for.
func (c *Config) Transports() (tcp, udp bool) {
	for _, s := range c.Profile.GetServers() {
		for _, b := range s.GetPortBindings() {
			switch b.GetProtocol() {
			case appctlpb.TransportProtocol_TCP:
				tcp = true
			case appctlpb.TransportProtocol_UDP:
				udp = true
			}
		}
	}
	return tcp, udp
}

// ForTransport returns a copy whose active profile keeps only the bindings
// of one transport. mieru picks a random binding for every underlying
// connection, so a profile with both would mix them. c is not changed.
func (c *Config) ForTransport(transport string) (*Config, error) {
	want := appctlpb.TransportProtocol_TCP
	if transport == TransportUDP {
		want = appctlpb.TransportProtocol_UDP
	}
	profile := proto.Clone(c.Profile).(*appctlpb.ClientProfile)
	var servers []*appctlpb.ServerEndpoint
	for _, s := range profile.GetServers() {
		var kept []*appctlpb.PortBinding
		for _, b := range s.GetPortBindings() {
			if b.GetProtocol() == want {
				kept = append(kept, b)
			}
		}
		if len(kept) > 0 {
			s.PortBindings = kept
			servers = append(servers, s)
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("节点配置里没有 %s 端口", want)
	}
	profile.Servers = servers
	return &Config{Client: c.Client, Profile: profile}, nil
}
