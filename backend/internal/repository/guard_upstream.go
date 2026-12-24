package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/redis/go-redis/v9"
)

// ProvideGuardHTTPUpstream is the only DI bridge. The guard leaf package has
// no knowledge of AccountRepository, the scheduler or billing.
func ProvideGuardHTTPUpstream(cfg *config.Config, db *sql.DB, rdb *redis.Client, accounts service.AccountRepository, proxies service.ProxyRepository, groups service.GroupRepository, routes service.CompositeModelRouteRepository) service.HTTPUpstream {
	secret := cfg.JWT.Secret
	rt := guard.New(guard.DefaultConfig(secret), guard.NewStore(db), rdb)
	rt.ResolveAccount = func(ctx context.Context, id int64) (guard.Account, error) {
		a, err := accounts.GetByID(ctx, id)
		if errors.Is(err, service.ErrAccountNotFound) || (err == nil && a == nil) {
			return guard.Account{}, guard.ErrAccountUnavailable
		}
		if err != nil {
			return guard.Account{}, guard.ErrUnavailable
		}
		model := ""
		if scope := guard.FromContext(ctx); scope != nil {
			model = scope.Model
		}
		out := service.GuardAccountForModel(ctx, a, model)
		if out.Availability != nil && a.ProxyID != nil && (a.Proxy == nil || a.Proxy.Host == "" || a.Proxy.Port < 1) && rt.PlatformActive(ctx, a.Platform) {
			return out, guard.ErrAccountUnavailable
		}
		return out, nil
	}
	rt.ResolveAccounts = func(ctx context.Context, ids []int64, model string) ([]guard.Account, error) {
		rows, err := accounts.GetByIDs(ctx, ids)
		if err != nil {
			return nil, guard.ErrUnavailable
		}
		out := make([]guard.Account, 0, len(rows))
		for _, a := range rows {
			if a != nil {
				out = append(out, service.GuardAccountForModel(ctx, a, model))
			}
		}
		return out, nil
	}
	rt.AccountSchedulable = func(ctx context.Context, id int64) (bool, error) {
		a, err := accounts.GetByID(ctx, id)
		if errors.Is(err, service.ErrAccountNotFound) {
			return false, nil
		}
		if err != nil {
			return false, guard.ErrUnavailable
		}
		return a != nil && a.IsSchedulable(), nil
	}
	rt.AccountSchedulableForModel = func(ctx context.Context, id int64, model string) (bool, error) {
		a, err := accounts.GetByID(ctx, id)
		if errors.Is(err, service.ErrAccountNotFound) {
			return false, nil
		}
		if err != nil {
			return false, guard.ErrUnavailable
		}
		return a != nil && a.IsSchedulableForModelWithContext(ctx, model), nil
	}
	rt.PoolCandidates = func(ctx context.Context, platform string, groupID *int64, model string) ([]guard.Account, error) {
		var rows []service.Account
		var err error
		if groupID != nil {
			rows, err = accounts.ListSchedulableByGroupIDAndPlatform(ctx, *groupID, platform)
		} else if cfg.UsesSharedSimpleModePool() {
			rows, err = accounts.ListSchedulableByPlatform(ctx, platform)
		} else {
			rows, err = accounts.ListSchedulableUngroupedByPlatform(ctx, platform)
		}
		if err != nil {
			return nil, guard.ErrUnavailable
		}
		out := make([]guard.Account, 0, len(rows))
		for i := range rows {
			a := &rows[i]
			// Preserve global metadata even for unhealthy rows, so ownerCounts never
			// treats a known unavailable account as another tenant's extra healthy slot.
			item := service.GuardAccountForModel(ctx, a, model)
			if model != "" && !a.IsModelSupported(model) {
				item.Availability.Model = false
			}
			out = append(out, item)
		}
		return out, nil
	}

	rt.ResolvePlatform = service.GuardPlatformResolver(groups, routes)
	selfURLs := []string{
		cfg.Server.FrontendURL, cfg.MCP.PublicURL, cfg.Gateway.GrokMedia.SignedContentURL.PublicBaseURL,
		cfg.LinuxDo.RedirectURL, cfg.WeChat.RedirectURL, cfg.OIDC.RedirectURL,
		cfg.DingTalk.RedirectURL, cfg.GitHubOAuth.RedirectURL, cfg.GoogleOAuth.RedirectURL,
	}
	rt.Analyzer = guard.NewAnalyzer(rt.Store, []byte(cfg.JWT.Secret), append(selfURLs, cfg.WebAuthn.RPOrigins...), cfg.Server.TrustedProxies...)
	startCtx, startCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := rt.Leases.Start(startCtx); err != nil {
		slog.Warn("guard lease lifecycle starting unavailable")
	}
	startCancel()
	rt.Analyzer.Start()
	guard.SetDefault(rt)
	// Lifecycle matches the server process. Retention never touches usage logs.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = rt.Store.Prune(ctx)
			cancel()
		}
	}()
	return &guardUpstream{next: NewHTTPUpstream(cfg), guard: rt}
}

type guardUpstream struct {
	next  service.HTTPUpstream
	guard *guard.Runtime
}

func (u *guardUpstream) Do(req *http.Request, proxyURL string, id int64, cap int) (*http.Response, error) {
	return u.do(req, proxyURL, id, cap, nil, false)
}
func (u *guardUpstream) DoWithTLS(req *http.Request, proxyURL string, id int64, cap int, p *tlsfingerprint.Profile) (*http.Response, error) {
	return u.do(req, proxyURL, id, cap, p, true)
}
func (u *guardUpstream) do(req *http.Request, proxyURL string, id int64, cap int, p *tlsfingerprint.Profile, tls bool) (*http.Response, error) {
	var release = func() {}
	var account guard.Account
	for key := range req.Header {
		if strings.HasPrefix(strings.ToLower(key), "x-sub2api-") {
			delete(req.Header, key)
		}
	}
	active := id > 0 && u.guard.GlobalActive(req.Context())
	if id > 0 && active {
		var err error
		account, err = u.guard.ResolveAccount(req.Context(), id)
		if err != nil {
			return nil, err
		}
		active = u.guard.PlatformActive(req.Context(), account.Platform)
		if active {
			release, err = u.guard.BeforeHTTP(req.Context(), account, proxyURL)
			if err != nil {
				u.guard.LeaseBlocked(req.Context(), err, account)
				status := 503
				if errors.Is(err, guard.ErrBusy) {
					status = 429
				}
				var denied *guard.DeniedError
				if errors.As(err, &denied) {
					status = denied.Status
				}
				message := err.Error()
				code := "guard_blocked"
				marker := "1"
				if denied != nil && denied.Category != "" {
					code = denied.Category
					marker = denied.Category
				}
				bodyBytes, marshalErr := json.Marshal(map[string]any{"error": map[string]any{"type": "guard_policy", "code": code, "message": message}})
				if marshalErr != nil {
					return nil, marshalErr
				}
				header := make(http.Header)
				header.Set("Content-Type", "application/json")
				header.Set(guard.LocalGuardDeniedHeader, marker)
				if denied != nil && denied.RetryAfter > 0 {
					header.Set("Retry-After", strconv.Itoa(denied.RetryAfter))
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(bodyBytes))), Request: req}, nil
			}
		}
	}
	var resp *http.Response
	var err error
	if tls {
		resp, err = u.next.DoWithTLS(req, proxyURL, id, cap, p)
	} else {
		resp, err = u.next.Do(req, proxyURL, id, cap)
	}
	if err != nil {
		release()
		return resp, err
	}
	if !active || resp == nil || resp.Body == nil {
		release()
		return resp, nil
	}
	providerID := resp.Header.Get("request-id")
	if providerID == "" {
		providerID = resp.Header.Get("x-request-id")
	}
	tap := guard.NewTap(resp.Body, resp.Header.Get("Content-Type"), resp.StatusCode, func(s guard.Signal) { u.guard.Observe(req.Context(), account, resp.StatusCode, providerID, s) })
	resp.Body = &guardResponseBody{ReadCloser: tap, release: release}
	return resp, nil
}

type guardResponseBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *guardResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}
func (b *guardResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.once.Do(b.release)
	}
	return n, err
}
