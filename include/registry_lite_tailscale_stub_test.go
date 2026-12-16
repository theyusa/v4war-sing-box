//go:build with_lite_protocols && !with_tailscale

package include_test

import (
	"testing"

	"github.com/sagernet/sing-box/include"
)

func TestLiteRegistryTailscaleStrippedWithoutTag(t *testing.T) {
	endpoints := include.EndpointRegistry()
	if _, ok := endpoints.CreateOptions("tailscale"); ok {
		t.Fatalf("expected endpoint %q to be stripped when with_tailscale is unset", "tailscale")
	}
}
