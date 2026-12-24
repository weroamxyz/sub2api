package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

func guardAccount(a *Account) guard.Account {
	if a == nil {
		return guard.Account{}
	}
	out := guard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform, ProxyID: a.ProxyID}
	if a.Proxy != nil {
		out.ProxyName = a.Proxy.Name
		out.ProxyURL = a.Proxy.URL()
	}
	return out
}

// GuardAccountForModel preserves loaded scheduling metadata without further DB lookups.
func GuardAccountForModel(ctx context.Context, a *Account, model string) guard.Account {
	out := guardAccount(a)
	if a == nil {
		return out
	}
	out.Concurrency = a.Concurrency
	proxyValid := a.ProxyID == nil || (a.Proxy != nil && a.Proxy.Host != "" && a.Proxy.Port > 0)
	if a.GuardProxyAvailable != nil {
		proxyValid = *a.GuardProxyAvailable
	}
	out.Availability = &guard.AccountAvailability{Global: a.IsSchedulable() && proxyValid, Model: a.IsSchedulableForModelWithContext(ctx, model)}
	return out
}
func withGuardEligibleCandidates(ctx context.Context, accounts []*Account, model string) context.Context {
	if guard.FromContext(ctx) == nil {
		return ctx
	}
	out := make([]guard.Account, 0, len(accounts))
	for _, a := range accounts {
		if a != nil {
			out = append(out, GuardAccountForModel(ctx, a, model))
		}
	}
	return guard.WithEligibleCandidates(ctx, out)
}
func guardTerminal(ctx context.Context, a *Account, status int, body []byte) bool {
	r := guard.Default()
	if a == nil || !r.PlatformActive(ctx, a.Platform) {
		return false
	}
	for _, signal := range guard.Decode(body, status) {
		if signal.Terminal {
			r.Observe(ctx, guardAccount(a), status, "", signal)
			return true
		}
	}
	return false
}
func guardProxy(ctx context.Context, a *Account, url string) error {
	if a == nil || !guard.Default().PlatformActive(ctx, a.Platform) {
		return nil
	}
	if a.ProxyID != nil && (a.Proxy == nil || a.Proxy.Host == "" || a.Proxy.Port < 1) {
		return fmt.Errorf("account %d configured proxy missing: direct egress refused", a.ID)
	}
	return guard.ValidateProxy(a.ProxyID != nil, url)
}
func guardWSObserve(ctx context.Context, id int64, body []byte) {
	r := guard.Default()
	if (!r.PlatformActive(ctx, "openai") && !r.PlatformActive(ctx, "antigravity")) || r.ResolveAccount == nil {
		return
	}
	r.MarkWSCompletion(ctx, body)
	status := 200
	var frame map[string]any
	_ = json.Unmarshal(body, &frame)
	if frame["type"] == "error" {
		status = 401
	}
	signals := guard.Decode(body, status)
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
	r := guard.Default()
	scope := guard.FromContext(ctx)
	if (!r.PlatformActive(ctx, "openai") && !r.PlatformActive(ctx, "antigravity")) || scope == nil {
		return nil
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return r.CheckWSOutbound(ctx, b)
}

// GuardPlatformResolver defers ambiguous composite requests until a real account
// is selected. Repository failures never cause another platform's text rules.
func GuardPlatformResolver(groups GroupRepository, routes CompositeModelRouteRepository) func(context.Context, *int64, string, string, string) string {
	return func(ctx context.Context, groupID *int64, model, protocol, path string) string {
		if forced, ok := ctx.Value(ctxkey.ForcePlatform).(string); ok && forced != "" {
			return forced
		}
		if groupID != nil && groups != nil {
			g, err := groups.GetByIDLite(ctx, *groupID)
			if err != nil || g == nil {
				return ""
			}
			if g.Platform == PlatformAnthropic || g.Platform == PlatformGemini {
				return ""
			} // Mixed scheduling admits Antigravity only after actual-account selection.
			if g.Platform != "composite" {
				return g.Platform
			}
			endpoint := CompositeRouteEndpointMessages
			if protocol == "gemini" {
				endpoint = CompositeRouteEndpointGemini
			}
			if protocol == "responses" {
				endpoint = "responses"
			}
			if protocol == "chat" {
				endpoint = "chat_completions"
			}
			decision, err := NewCompositeRouteResolver(routes).Resolve(ctx, *groupID, model, endpoint)
			if err != nil {
				return ""
			}
			if decision.Matched {
				if decision.TargetPlatform == "anthropic" || decision.TargetPlatform == "openai" || decision.TargetPlatform == "antigravity" {
					return decision.TargetPlatform
				}
				return ""
			}
			return "" // unknown aliases and multi-platform pools require account-level admission
		}
		if model == "" {
			return ""
		} // Do not guess a provider before ingress has read its model.
		return guard.InferPlatform(model, protocol, path)
	}
}

// Match the upstream proxy lookup when Guard is disabled, enforcing the extra
// fail-closed check only for an active supported platform.
func guardOAuthProxy(ctx context.Context, a *Account, repo ProxyRepository) (string, error) {
	if a == nil || a.ProxyID == nil {
		return "", nil
	}
	active := guard.Default().PlatformActive(ctx, a.Platform)
	if repo == nil {
		if active {
			return "", fmt.Errorf("configured proxy repository unavailable")
		}
		return "", nil
	}
	proxy, err := repo.GetByID(ctx, *a.ProxyID)
	if active && (err != nil || proxy == nil || proxy.Host == "" || proxy.Port < 1) {
		return "", fmt.Errorf("configured proxy unavailable: direct egress refused")
	}
	if err == nil && proxy != nil {
		return proxy.URL(), nil
	}
	return "", nil
}

// A fresh sticky record may be absent from a stale pool snapshot. Refresh only
// that selected entry while retaining all filtered alternatives.
func withGuardSelectedAccount(ctx context.Context, account *Account, model string) context.Context {
	if guard.FromContext(ctx) == nil || account == nil {
		return ctx
	}
	candidates, supplied := guard.EligibleCandidates(ctx)
	if !supplied {
		return ctx
	}
	out := make([]guard.Account, 0, len(candidates)+1)
	for _, a := range candidates {
		if a.ID != account.ID {
			out = append(out, a)
		}
	}
	out = append(out, GuardAccountForModel(ctx, account, model))
	return guard.WithEligibleCandidates(ctx, out)
}

// A policy/coordination failure terminates selection; another account cannot
// make an unavailable security dependency safe to bypass.
func isGuardAdmissionFailure(err error) bool {
	var denied *guard.DeniedError
	return errors.Is(err, guard.ErrUnavailable) || errors.As(err, &denied)
}

// Legacy cache projections omitted proxy information. Upgrade their metadata in
// one batch until normal snapshot publication supplies the non-secret health bit.
func guardHydrateLegacyProxyAvailability(ctx context.Context, accounts []Account, repo AccountRepository) ([]Account, error) {
	if guard.FromContext(ctx) == nil {
		return accounts, nil
	}
	ids := make([]int64, 0, len(accounts))
	for i := range accounts {
		if accounts[i].GuardProxyAvailable == nil {
			ids = append(ids, accounts[i].ID)
		}
	}
	if len(ids) == 0 {
		return accounts, nil
	}
	if repo == nil {
		return nil, guard.ErrUnavailable
	}
	rows, err := repo.GetByIDs(ctx, ids)
	if err != nil {
		return nil, guard.ErrUnavailable
	}
	loaded := make(map[int64]*Account, len(rows))
	for _, a := range rows {
		if a != nil {
			loaded[a.ID] = a
		}
	}
	for i := range accounts {
		if accounts[i].GuardProxyAvailable != nil {
			continue
		}
		a := loaded[accounts[i].ID]
		available := false
		if a != nil {
			available = a.ProxyID == nil || (a.Proxy != nil && a.Proxy.Host != "" && a.Proxy.Port > 0)
			accounts[i].Schedulable = accounts[i].Schedulable && a.IsSchedulable()
		} else {
			accounts[i].Schedulable = false
		}
		accounts[i].GuardProxyAvailable = &available
	}
	return accounts, nil
}
func rememberGuardAccountMetadata(ctx context.Context, accounts []Account, model string) {
	if guard.FromContext(ctx) == nil {
		return
	}
	metadata := make([]guard.Account, 0, len(accounts))
	for i := range accounts {
		metadata = append(metadata, GuardAccountForModel(ctx, &accounts[i], model))
	}
	guard.RememberAccountMetadata(ctx, metadata)
}
