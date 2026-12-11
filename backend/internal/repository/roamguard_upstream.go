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
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/Wei-Shaw/sub2api/internal/roamguard"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/redis/go-redis/v9"
)

// ProvideRoamGuardHTTPUpstream is the only DI bridge. The guard leaf package has
// no knowledge of AccountRepository, the scheduler or billing.
func ProvideRoamGuardHTTPUpstream(cfg *config.Config, db *sql.DB, rdb *redis.Client, accounts service.AccountRepository, proxies service.ProxyRepository) service.HTTPUpstream {
	secret := cfg.JWT.Secret
	guard := roamguard.New(roamguard.DefaultConfig(secret), roamguard.NewStore(db), rdb)
	guard.ResolveAccount = func(ctx context.Context, id int64) (roamguard.Account, error) {
		a, err := accounts.GetByID(ctx, id)
		if err != nil {
			return roamguard.Account{}, err
		}
		if a == nil {
			return roamguard.Account{}, errors.New("upstream account missing")
		}
		out := roamguard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform, ProxyID: a.ProxyID}
		if a.ProxyID != nil {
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
	guard.AccountSchedulable = func(ctx context.Context, id int64) bool {
		a, e := accounts.GetByID(ctx, id)
		return e == nil && a != nil && a.IsSchedulable()
	}
	guard.PoolCandidates = func(ctx context.Context, platform string, groupID *int64, model string) ([]roamguard.Account, error) {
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
		out := []roamguard.Account{}
		for i := range rows {
			a := &rows[i]
			if a.IsSchedulableForModelWithContext(ctx, model) {
				out = append(out, roamguard.Account{ID: a.ID, Name: a.Name, Platform: a.Platform})
			}
		}
		return out, nil
	}
	roamguard.SetDefault(guard)
	// Lifecycle matches the server process. Retention never touches usage logs.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = guard.Store.Prune(ctx)
			cancel()
		}
	}()
	return &roamGuardUpstream{next: NewHTTPUpstream(cfg), guard: guard}
}

type roamGuardUpstream struct {
	next  service.HTTPUpstream
	guard *roamguard.Runtime
}

func (u *roamGuardUpstream) Do(req *http.Request, proxyURL string, id int64, cap int) (*http.Response, error) {
	return u.do(req, proxyURL, id, cap, nil, false)
}
func (u *roamGuardUpstream) DoWithTLS(req *http.Request, proxyURL string, id int64, cap int, p *tlsfingerprint.Profile) (*http.Response, error) {
	return u.do(req, proxyURL, id, cap, p, true)
}
func (u *roamGuardUpstream) do(req *http.Request, proxyURL string, id int64, cap int, p *tlsfingerprint.Profile, tls bool) (*http.Response, error) {
	var release = func() {}
	var account roamguard.Account
	for key := range req.Header {
		if strings.HasPrefix(strings.ToLower(key), "x-sub2api-") {
			delete(req.Header, key)
		}
	}
	if id > 0 {
		var err error
		account, err = u.guard.ResolveAccount(req.Context(), id)
		if err != nil {
			return nil, err
		}
		release, err = u.guard.BeforeHTTP(req.Context(), account, proxyURL)
		if err != nil {
			u.guard.LeaseBlocked(req.Context(), err, account)
			status := 503
			if errors.Is(err, roamguard.ErrBusy) {
				status = 429
			}
			var denied *roamguard.DeniedError
			if errors.As(err, &denied) {
				status = denied.Status
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}, "Retry-After": []string{"3"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"type":"roamguard_blocked","message":"gateway policy or lease unavailable"}}`)), Request: req}, nil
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
	if resp == nil || resp.Body == nil {
		release()
		return resp, nil
	}
	providerID := resp.Header.Get("request-id")
	if providerID == "" {
		providerID = resp.Header.Get("x-request-id")
	}
	tap := roamguard.NewTap(resp.Body, resp.Header.Get("Content-Type"), resp.StatusCode, func(s roamguard.Signal) { u.guard.Observe(req.Context(), account, resp.StatusCode, providerID, s) })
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
