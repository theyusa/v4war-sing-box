//go:build with_lite_protocols

package include_test

import (
	"slices"
	"testing"

	"github.com/sagernet/sing-box/include"
)

func TestLiteRegistry(t *testing.T) {
	inbounds := include.InboundRegistry()
	for _, kept := range []string{"tun", "mixed", "socks", "http", "direct", "redirect", "tproxy"} {
		if _, ok := inbounds.CreateOptions(kept); !ok {
			t.Fatalf("expected lite inbound %q to be registered", kept)
		}
	}
	for _, stripped := range []string{"hysteria", "hysteria2", "tuic", "naive", "anytls", "shadowtls", "snell"} {
		if _, ok := inbounds.CreateOptions(stripped); ok {
			t.Fatalf("expected inbound %q to be stripped in lite build", stripped)
		}
	}

	outbounds := include.OutboundRegistry()
	for _, kept := range []string{
		"socks", "http", "trojan", "vless", "vmess", "shadowsocks",
		"hysteria", "hysteria2", "tuic", "shadowtls", "anytls", "ssh",
		"direct", "block", "selector", "urltest", "masque", "snell",
		"trusttunnel", "chain",
	} {
		if _, ok := outbounds.CreateOptions(kept); !ok {
			t.Fatalf("expected lite outbound %q to be registered", kept)
		}
	}
	for _, stripped := range []string{"naive", "tor"} {
		if _, ok := outbounds.CreateOptions(stripped); ok {
			t.Fatalf("expected outbound %q to be stripped in lite build", stripped)
		}
	}

	endpoints := include.EndpointRegistry()
	for _, kept := range []string{"wireguard", "openvpn-client", "openconnect"} {
		if _, ok := endpoints.CreateOptions(kept); !ok {
			t.Fatalf("expected lite endpoint %q to be registered", kept)
		}
	}
	for _, stripped := range []string{"tailscale"} {
		if _, ok := endpoints.CreateOptions(stripped); ok {
			t.Fatalf("expected endpoint %q to be stripped in lite build", stripped)
		}
	}

	dnsTransports := include.DNSTransportRegistry()
	for _, kept := range []string{"adblock", "mdns", "fakeip", "group", "openvpn", "openconnect"} {
		if !slices.Contains(dnsTransports.OptionTypes(), kept) {
			t.Fatalf("expected %q DNS transport to be registered", kept)
		}
	}
}
