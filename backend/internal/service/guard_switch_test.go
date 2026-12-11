package service

import (
	"context"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/guard"
)

func TestGuardBridgeSwitchesProxyOAuthAndTerminal(t *testing.T) {
	ctx := context.Background()
	old := guard.Default()
	defer guard.SetDefault(old)
	for _, mode := range []string{"nil", "global", "anthropic", "openai", "antigravity", "kimi", "gemini"} {
		t.Run(mode, func(t *testing.T) {
			platform := mode
			if mode == "global" || mode == "nil" {
				platform = "anthropic"
			}
			if mode == "nil" {
				guard.SetDefault(nil)
			} else {
				cfg := guard.DefaultConfig("test")
				cfg.Enabled = true
				r := guard.New(cfg, guard.NewStore(nil), nil)
				p := guard.PresetPolicy("balanced")
				if mode == "global" {
					p.Enabled = false
				} else if pp := p.Platforms[mode]; pp != nil {
					pp.Enabled = false
				}
				if _, err := r.Store.SavePolicy(ctx, p, 1, "stop now", "test"); err != nil {
					t.Fatal(err)
				}
				guard.SetDefault(r)
			}
			id := int64(1)
			a := &Account{ID: 8, Platform: platform, ProxyID: &id}
			if err := guardProxy(ctx, a, ""); err != nil {
				t.Fatal(err)
			}
			if url, err := guardOAuthProxy(ctx, a, nil); err != nil || url != "" {
				t.Fatal(url, err)
			}
			if guardTerminal(ctx, a, 403, []byte(`{"error":{"code":"account_deactivated"}}`)) {
				t.Fatal("disabled terminal intercepted")
			}
		})
	}
	cfg := guard.DefaultConfig("test")
	cfg.Enabled = true
	r := guard.New(cfg, guard.NewStore(nil), nil)
	guard.SetDefault(r)
	id := int64(1)
	a := &Account{ID: 8, Platform: "anthropic", ProxyID: &id}
	if guardProxy(ctx, a, "") == nil {
		t.Fatal("active proxy allowed missing configuration")
	}
	if _, err := guardOAuthProxy(ctx, a, nil); err == nil {
		t.Fatal("active OAuth allowed missing proxy")
	}
	if !guardTerminal(ctx, a, 403, []byte(`{"error":{"code":"account_deactivated"}}`)) {
		t.Fatal("active terminal bypassed")
	}
}
