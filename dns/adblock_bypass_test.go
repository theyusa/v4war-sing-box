package dns

import (
	"context"
	"testing"
)

type legacyBypassTestHook struct{}

func (*legacyBypassTestHook) CheckDomain(string) AdblockDecision {
	return AdblockDecision{Blocked: true, Reason: "ad"}
}

func (*legacyBypassTestHook) RecordQuery(string, bool, string, int64) {}

type packageBypassTestHook struct {
	legacyBypassTestHook
}

func (*packageBypassTestHook) IsPackageBypassed(packages []string) bool {
	if len(packages) == 0 {
		return false
	}
	for _, pkg := range packages {
		if pkg != "com.example.exempt" {
			return false
		}
	}
	return true
}

func TestAdblockHookPackageBypass(t *testing.T) {
	hook := &packageBypassTestHook{}
	ctx := ContextWithAdblockHook(context.Background(), hook)

	tests := []struct {
		name     string
		packages []string
		bypass   bool
	}{
		{"exempt", []string{"com.example.exempt"}, true},
		{"normal", []string{"com.example.normal"}, false},
		{"unknown", nil, false},
		{"empty", []string{}, false},
		{"shared-partial", []string{
			"com.example.exempt",
			"com.example.normal",
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := adblockHookForPackages(ctx, tt.packages)
			if (got == nil) != tt.bypass {
				t.Fatalf("unexpected bypass decision: %v", got == nil)
			}
		})
	}
}

func TestAdblockHookLegacyCompatibility(t *testing.T) {
	hook := &legacyBypassTestHook{}
	ctx := ContextWithAdblockHook(context.Background(), hook)

	if adblockHookForPackages(ctx, []string{"com.example.exempt"}) != hook {
		t.Fatal("legacy hook was not preserved")
	}
}

func TestAdblockHookPackageBypassDisabledContext(t *testing.T) {
	hook := &packageBypassTestHook{}
	ctx := ContextWithAdblockHook(context.Background(), hook)
	ctx = ContextWithoutAdblock(ctx)

	if adblockHookForPackages(ctx, nil) != nil {
		t.Fatal("disabled context unexpectedly returned a hook")
	}
}
