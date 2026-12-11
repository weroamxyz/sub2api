package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/roamguard"
)

func guardAccount(a *Account) roamguard.Account {
	if a == nil {
		return roamguard.Account{}
	}
	out := roamguard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform, ProxyID: a.ProxyID}
	if a.Proxy != nil {
		out.ProxyName = a.Proxy.Name
		out.ProxyURL = a.Proxy.URL()
	}
	return out
}
func guardTerminal(ctx context.Context, a *Account, status int, body []byte) bool {
	r := roamguard.Default()
	if r == nil || !r.Config.Enabled || a == nil {
		return false
	}
	for _, signal := range roamguard.Decode(body, status) {
		if signal.Terminal {
			r.Observe(ctx, guardAccount(a), status, "", signal)
			return true
		}
	}
	return false
}
func guardProxy(a *Account, url string) error {
	if a == nil {
		return nil
	}
	if a.ProxyID != nil && (a.Proxy == nil || a.Proxy.Host == "" || a.Proxy.Port < 1) {
		return fmt.Errorf("account %d configured proxy missing: direct egress refused", a.ID)
	}
	return roamguard.ValidateProxy(a.ProxyID != nil, url)
}
func guardWSObserve(ctx context.Context, id int64, body []byte) {
	r := roamguard.Default()
	if r == nil || r.ResolveAccount == nil {
		return
	}
	r.MarkWSCompletion(ctx, body)
	status := 200
	var frame map[string]any
	_ = json.Unmarshal(body, &frame)
	if frame["type"] == "error" {
		status = 401
	}
	signals := roamguard.Decode(body, status)
	if len(signals) == 0 {
		return
	}
	a, err := r.ResolveAccount(ctx, id)
	if err != nil {
		return
	}
	for _, s := range signals {
		r.Observe(ctx, a, status, "", s)
	}
}
func guardWSPrecheck(ctx context.Context, value any) error {
	r := roamguard.Default()
	scope := roamguard.FromContext(ctx)
	if r == nil || scope == nil {
		return nil
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return r.CheckWSOutbound(ctx, b)
}
