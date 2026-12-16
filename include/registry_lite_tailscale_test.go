//go:build with_lite_protocols && with_tailscale

package include_test

import (
	"slices"
	"testing"

	"github.com/sagernet/sing-box/include"
)

func TestLiteRegistryWithTailscale(t *testing.T) {
	endpoints := include.EndpointRegistry()
	if _, ok := endpoints.CreateOptions("tailscale"); !ok {
		t.Fatalf("expected lite endpoint %q to be registered when with_tailscale is set", "tailscale")
	}

	dnsTransports := include.DNSTransportRegistry()
	if !slices.Contains(dnsTransports.OptionTypes(), "tailscale") {
		t.Fatalf("expected %q DNS transport to be registered when with_tailscale is set", "tailscale")
	}
}
