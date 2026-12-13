package repository

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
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
		if err != nil {
			return guard.Account{}, err
		}
		if a == nil {
			return guard.Account{}, errors.New("upstream account missing")
		}
		out := guard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform, Concurrency: a.Concurrency, ProxyID: a.ProxyID}
		if a.ProxyID != nil && rt.PlatformActive(ctx, a.Platform) {
			if proxies == nil {
				return out, errors.New("configured proxy repository unavailable")
			}
			p, e := proxies.GetByID(ctx, *a.ProxyID)
			if e != nil || p == nil || p.Host == "" || p.Port < 1 {
				return out, errors.New("configured proxy missing: direct egress refused")
			}
			out.ProxyName = p.Name
			out.ProxyURL = p.URL()
		}
		return out, nil
	}
	rt.AccountSchedulable = func(ctx context.Context, id int64) bool {
		a, e := accounts.GetByID(ctx, id)
		return e == nil && a != nil && a.IsSchedulable()
	}
	rt.AccountSchedulableForModel = func(ctx context.Context, id int64, model string) bool {
		a, err := accounts.GetByID(ctx, id)
		return err == nil && a != nil && a.IsSchedulable() && a.IsSchedulableForModelWithContext(ctx, model)
	}
	rt.PoolCandidates = func(ctx context.Context, platform string, groupID *int64, model string) ([]guard.Account, error) {
		var rows []service.Account
		var err error
		if groupID != nil {
			rows, err = accounts.ListSchedulableByGroupIDAndPlatform(ctx, *groupID, platform)
		} else {
			rows, err = accounts.ListSchedulableUngroupedByPlatform(ctx, platform)
		}
		if err != nil {
			return nil, err
		}
		out := []guard.Account{}
		for i := range rows {
			a := &rows[i]
			if a.IsSchedulable() && a.IsSchedulableForModelWithContext(ctx, model) {
				out = append(out, guard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform, Concurrency: a.Concurrency})
			}
		}
		return out, nil
	}
	rt.ResolvePlatform = service.GuardPlatformResolver(groups, routes)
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
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}, "Retry-After": []string{"3"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"type":"guard_blocked","message":"gateway policy or lease unavailable"}}`)), Request: req}, nil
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
