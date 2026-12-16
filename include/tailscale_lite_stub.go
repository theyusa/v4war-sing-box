//go:build (!with_tailscale) && with_lite_protocols

package include

import (
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/dns"
)

func registerTailscaleEndpoint(_ *endpoint.Registry) {}

func registerTailscaleTransport(_ *dns.TransportRegistry) {}
