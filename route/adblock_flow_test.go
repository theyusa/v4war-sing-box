package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

type adblockLegacyTracker struct {
	adapter.ConnectionTracker
}

type adblockFlowPolicyTracker struct {
	adapter.ConnectionTracker
	blocked bool
	calls   int
}

func (t *adblockFlowPolicyTracker) RejectFlow(metadata adapter.InboundContext) bool {
	t.calls++
	return t.blocked
}

func TestAdblockFlowPolicyIntegration(t *testing.T) {
	cases := []struct {
		name           string
		rules          string
		final          string
		blocked        bool
		want           adapter.PreMatchAction
		policyRejected bool
		calls          int
	}{
		{"final-blocked", `[]`, "wg-v4", true, ffReject, true, 1},
		{"final-allowed", `[]`, "wg-v4", false, ffFlowed, false, 1},
		{"route-blocked", `[{"outbound":"wg-v4"}]`, "direct-out", true, ffReject, true, 1},
		{"route-allowed", `[{"outbound":"wg-v4"}]`, "direct-out", false, ffFlowed, false, 1},
		{"bypass-blocked", `[{"action":"bypass","outbound":"wg-v4"}]`, "direct-out", true, ffReject, true, 1},
		{"bypass-allowed", `[{"action":"bypass","outbound":"wg-v4"}]`, "direct-out", false, ffBypass, false, 1},
		{"legacy-outbound-reject", `[]`, "bridge-out", true, ffReject, false, 0},
		{"legacy-bypass-reject", `[{"action":"bypass","outbound":"bridge-out"}]`, "direct-out", true, ffBypass, false, 0},
		{"non-flow-outbound", `[]`, "vless-node", true, ffContinue, false, 0},
		{"explicit-reject", `[{"action":"reject"}]`, "wg-v4", true, ffReject, false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
				t.Run(network, func(t *testing.T) {
					router, _ := newFastFailRouterLx(
						t, option.LXFastFailResolved{}, tc.final, tc.rules,
					)

					policy := &adblockFlowPolicyTracker{
						blocked: tc.blocked,
					}

					router.AppendTracker(&adblockLegacyTracker{})
					router.AppendTracker(policy)

					result := ffPreMatch(router, network, ffV4, nil)

					if result.Action != tc.want {
						t.Fatalf("action = %v, want %v", result.Action, tc.want)
					}
					if result.PolicyRejected != tc.policyRejected {
						t.Fatalf("PolicyRejected = %v, want %v",
							result.PolicyRejected, tc.policyRejected)
					}
					if policy.calls != tc.calls {
						t.Fatalf("policy calls = %d, want %d",
							policy.calls, tc.calls)
					}
				})
			}
		})
	}
}
