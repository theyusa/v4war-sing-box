package masque

import (
	"context"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"testing"
	"time"
)

func TestV4WarMASQUEIdleOverride(t *testing.T) {
	positive := 30 * time.Second
	zero := time.Duration(0)
	negative := -time.Second
	cases := []struct {
		name     string
		override *time.Duration
		want     time.Duration
	}{
		{"unset", nil, 0},
		{"positive", &positive, positive},
		{"zero", &zero, 0},
		{"negative", &negative, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idle := newIdleLx(context.Background(), nil, nil, false, tc.override)
			if tc.want == 0 {
				if idle != nil {
					t.Fatal("expected disabled")
				}
				return
			}
			if idle == nil {
				t.Fatal("expected enabled")
			}
			if idle.timeout != tc.want {
				t.Fatalf("timeout = %v, want %v", idle.timeout, tc.want)
			}
		})
	}
}

func TestV4WarMASQUEIdleGlobalPriority(t *testing.T) {
	global := 5 * time.Minute
	positive := 30 * time.Second
	zero := time.Duration(0)
	negative := -time.Second
	ctx := service.ContextWithPtr(context.Background(), &option.LXResolved{MASQUE: option.LXMASQUEResolved{IdleTimeout: global}})
	cases := []struct {
		name     string
		override *time.Duration
		want     time.Duration
	}{
		{"inherit_global", nil, global},
		{"override_global", &positive, positive},
		{"disable_zero", &zero, 0},
		{"disable_negative", &negative, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idle := newIdleLx(ctx, nil, nil, false, tc.override)
			if tc.want == 0 {
				if idle != nil {
					t.Fatal("expected disabled")
				}
				return
			}
			if idle == nil {
				t.Fatal("expected enabled")
			}
			if idle.timeout != tc.want {
				t.Fatalf("timeout = %v, want %v", idle.timeout, tc.want)
			}
		})
	}
}
