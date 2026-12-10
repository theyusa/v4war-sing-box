//go:build with_lite_protocols

package include_test

import (
	"slices"
	"testing"

	"github.com/sagernet/sing-box/include"
)

func TestLiteRegistry(t *testing.T) {
	inbounds := include.InboundRegistry()
	for _, kept := range []string{"tun", "mixed", "socks", "http", "direct"} {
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
	for _, kept := range []string{"socks", "trojan", "vless", "vmess", "shadowsocks", "masque", "direct", "block", "selector", "urltest"} {
		if _, ok := outbounds.CreateOptions(kept); !ok {
			t.Fatalf("expected lite outbound %q to be registered", kept)
		}
	}
	for _, stripped := range []string{"naive", "ssh", "hysteria", "hysteria2", "tuic", "anytls", "shadowtls", "snell", "tor"} {
		if _, ok := outbounds.CreateOptions(stripped); ok {
			t.Fatalf("expected outbound %q to be stripped in lite build", stripped)
		}
	}

	endpoints := include.EndpointRegistry()
	for _, stripped := range []string{"openvpn", "openconnect", "tailscale"} {
		if _, ok := endpoints.CreateOptions(stripped); ok {
			t.Fatalf("expected endpoint %q to be stripped in lite build", stripped)
		}
	}

	dnsTransports := include.DNSTransportRegistry()
	if !slices.Contains(dnsTransports.OptionTypes(), "adblock") {
		t.Fatal("expected adblock DNS transport to be registered")
	}
}
