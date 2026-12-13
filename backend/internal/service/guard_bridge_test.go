package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/stretchr/testify/require"
)

func TestGuardPlatformResolverSingleAndComposite(t *testing.T) {
	ctx := context.Background()
	id := int64(1)
	for _, platform := range []string{"openai", "antigravity"} {
		repo := &genericPoolTestGroupRepo{group: &Group{Platform: platform}}
		if got := GuardPlatformResolver(repo, nil)(ctx, &id, "alias", "anthropic", "/v1/messages"); got != platform {
			t.Fatal(got)
		}
	}
	composite := &genericPoolTestGroupRepo{group: &Group{Platform: "composite"}}
	routes := compositeRouteRepoStub{routes: []CompositeModelRoute{{GroupID: 1, PublicModel: "my-alias", TargetPlatform: "antigravity", MatchType: "exact", Endpoint: "any", Enabled: true}}}
	if got := GuardPlatformResolver(composite, routes)(ctx, &id, "my-alias", "anthropic", "/v1/messages"); got != "antigravity" {
		t.Fatal(got)
	}
	if got := GuardPlatformResolver(composite, nil)(ctx, &id, "unknown-private-alias", "anthropic", "/v1/messages"); got != "" {
		t.Fatal("ambiguous model was guessed", got)
	}
	if got := GuardPlatformResolver(nil, nil)(ctx, nil, "gemini-2.5-pro", "gemini", "/v1beta/models/gemini-2.5-pro:generateContent"); got != "antigravity" {
		t.Fatal(got)
	}
}

func TestGuardPlatformResolverForcedAndMixedGroups(t *testing.T) {
	id := int64(1)
	for _, platform := range []string{PlatformGemini, PlatformAnthropic} {
		resolver := GuardPlatformResolver(&genericPoolTestGroupRepo{group: &Group{Platform: platform}}, nil)
		require.Empty(t, resolver(context.Background(), &id, "gemini-4-neon", "gemini", "/v1beta/models/gemini-4-neon/generateContent"))
		ctx := context.WithValue(context.Background(), ctxkey.ForcePlatform, PlatformAntigravity)
		require.Equal(t, PlatformAntigravity, resolver(ctx, &id, "gemini-4-neon", "gemini", "/antigravity/v1beta/models/gemini-4-neon/streamGenerateContent"))
	}
}

func TestGuardSchedulerUsesFilteredPoolAndReusesOwnedCapacity(t *testing.T) {
	for _, engine := range []string{"gateway_load", "gateway_legacy", "openai_load", "openai_legacy", "openai_advanced"} {
		for _, scenario := range []string{"excluded_alternative", "unsupported_model_alternative", "reuse_owned_spare", "coordination_unavailable"} {
			t.Run(engine+"/"+scenario, func(t *testing.T) {
				cfg := guard.DefaultConfig("scheduler-guard")
				cfg.Enabled = true
				cfg.WaitTimeout = 2 * time.Second
				runtime := guard.New(cfg, guard.NewStore(nil), nil)
				guard.SetDefault(runtime)
				t.Cleanup(func() { guard.SetDefault(nil) })
				runtime.Leases.DynamicMaxAccounts = func(string) int { return 2 }
				platform, model, path := "anthropic", "claude-sonnet-4-6", "/v1/messages"
				if strings.HasPrefix(engine, "openai") {
					platform, model, path = "openai", "gpt-5.5", "/v1/responses"
				}
				groupID := int64(1)
				group := &Group{ID: groupID, Platform: platform, Status: StatusActive, Hydrated: true}
				accounts := []Account{
					genericPoolTestAccount(1, platform, groupID, 0, map[string]any{"model_mapping": map[string]any{model: model}}, nil),
					genericPoolTestAccount(2, platform, groupID, 10, map[string]any{"model_mapping": map[string]any{model: model}}, nil),
				}
				accounts[0].Concurrency = 2
				accounts[1].Concurrency = 2
				if scenario == "unsupported_model_alternative" {
					accounts[0].Credentials = map[string]any{"model_mapping": map[string]any{"other-model": "other-model"}}
				}
				runtime.ResolveAccount = func(ctx context.Context, id int64) (guard.Account, error) {
					for i := range accounts {
						if accounts[i].ID == id {
							return GuardAccountForModel(ctx, &accounts[i], model), nil
						}
					}
					return guard.Account{}, guard.ErrAccountUnavailable
				}
				now := time.Now()
				runtime.Leases.Now = func() time.Time { return now }
				scope := runtime.Begin(http.Header{"X-Sub2api-Tenant-Id": []string{"A"}}, []byte(`{"model":"`+model+`","messages":[{"role":"user","content":"normal question"}]}`), 1, "key", path)
				ctx := guard.WithScope(context.WithValue(context.Background(), ctxkey.ForcePlatform, platform), scope)
				runtime.Leases.Prepare = nil
				owner := guard.Tenant{Key: "other"}
				if scenario == "reuse_owned_spare" {
					owner = scope.Tenant
				}
				held, err := runtime.Leases.Acquire(ctx, owner, []guard.Account{GuardAccountForModel(ctx, &accounts[1], model)})
				require.NoError(t, err)
				if scenario == "reuse_owned_spare" {
					defer func() { require.NoError(t, runtime.Leases.Release(ctx, held)) }()
				} else {
					require.NoError(t, runtime.Leases.Release(ctx, held))
					now = now.Add(cfg.ReclaimIdle)
				}
				runtime.Leases.Prepare = nil // Runtime.TrySlot builds the admission exactly once.
				excluded := map[int64]struct{}{}
				if scenario == "excluded_alternative" {
					excluded[1] = struct{}{}
				}
				serviceConfig := &config.Config{}
				serviceConfig.Gateway.Scheduling.LoadBatchEnabled = strings.HasSuffix(engine, "load")
				if scenario == "coordination_unavailable" {
					db, mock, err := sqlmock.New()
					require.NoError(t, err)
					mock.ExpectClose()
					require.NoError(t, db.Close())
					runtime.Store.DB = db
				}
				callCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
				var selection *AccountSelectionResult
				if strings.HasPrefix(engine, "gateway") {
					svc, _ := newGenericPoolTestService(accounts, group, &compositePoolTestCache{}, serviceConfig)
					svc.concurrencyService = NewConcurrencyService(schedulerTestConcurrencyCache{})
					selection, err = svc.SelectAccountWithLoadAwareness(callCtx, &groupID, "", model, excluded, "", 0)
				} else {
					svc := newCompositePoolTestService(accounts, &compositePoolTestCache{})
					svc.cfg = serviceConfig
					if engine == "openai_advanced" {
						selection, _, err = newDefaultOpenAIAccountScheduler(svc, nil).Select(callCtx, OpenAIAccountScheduleRequest{GroupID: &groupID, Platform: platform, RequestedModel: model, ExcludedIDs: excluded})
					} else {
						selection, err = svc.SelectAccountWithLoadAwareness(callCtx, &groupID, "", model, excluded)
					}
				}
				if scenario == "coordination_unavailable" {
					require.Error(t, err)
					require.Nil(t, selection)
					require.False(t, guard.Busy(ctx), "dependency errors must remain 503 rather than lease 429")
					return
				}
				require.NoError(t, err)
				require.NotNil(t, selection)
				require.NotNil(t, selection.Account)
				require.Equal(t, int64(2), selection.Account.ID)
				require.True(t, selection.Acquired, "a rejected alternative must not produce a wait plan")
				require.NotNil(t, selection.ReleaseFunc)
				selection.ReleaseFunc()
				if scenario == "reuse_owned_spare" {
					require.False(t, guard.Busy(ctx))
					if engine != "openai_advanced" {
						require.True(t, guard.SkippedCandidate(ctx, 1))
					}
				}
			})
		}
	}
}

type guardLegacyMetadataRepo struct {
	AccountRepository
	rows  []*Account
	calls int
	err   error
}

func (r *guardLegacyMetadataRepo) GetByIDs(context.Context, []int64) ([]*Account, error) {
	r.calls++
	return r.rows, r.err
}
func TestGuardLegacySchedulerProxyMetadataIsBatchedAndFailsClosed(t *testing.T) {
	runtime := guard.New(guard.DefaultConfig("legacy-proxy"), guard.NewStore(nil), nil)
	scope := runtime.Begin(http.Header{}, []byte(`{"model":"test"}`), 1, "key", "/v1/messages")
	ctx := guard.WithScope(context.Background(), scope)
	proxyID := int64(4)
	repo := &guardLegacyMetadataRepo{rows: []*Account{
		{ID: 1, Status: StatusActive, Schedulable: true, ProxyID: &proxyID},
		{ID: 2, Status: StatusActive, Schedulable: true},
	}}
	rows := []Account{{ID: 1, Status: StatusActive, Schedulable: true}, {ID: 2, Status: StatusActive, Schedulable: true}, {ID: 3, Status: StatusActive, Schedulable: true}}
	upgraded, err := guardHydrateLegacyProxyAvailability(ctx, rows, repo)
	require.NoError(t, err)
	require.Equal(t, 1, repo.calls)
	require.False(t, *upgraded[0].GuardProxyAvailable)
	require.True(t, *upgraded[1].GuardProxyAvailable)
	require.False(t, *upgraded[2].GuardProxyAvailable)
	require.False(t, upgraded[2].Schedulable)
	_, err = guardHydrateLegacyProxyAvailability(ctx, upgraded, repo)
	require.NoError(t, err)
	require.Equal(t, 1, repo.calls, "current projections require no extra query")
	repo.err = errors.New("database offline")
	_, err = guardHydrateLegacyProxyAvailability(ctx, []Account{{ID: 9}}, repo)
	require.ErrorIs(t, err, guard.ErrUnavailable)
}

type guardFreshStickyAccountRepo struct {
	*compositePoolTestRepo
	fresh *Account
}

func (r *guardFreshStickyAccountRepo) GetByID(context.Context, int64) (*Account, error) {
	copyAccount := *r.fresh
	return &copyAccount, nil
}

func TestGuardOpenAILoadStickyUsesFreshCapacity(t *testing.T) {
	cfg := guard.DefaultConfig("fresh-sticky")
	cfg.Enabled = true
	cfg.WaitTimeout = time.Millisecond
	runtime := guard.New(cfg, guard.NewStore(nil), nil)
	guard.SetDefault(runtime)
	t.Cleanup(func() { guard.SetDefault(nil) })
	groupID := int64(1)
	stale := genericPoolTestAccount(1, PlatformOpenAI, groupID, 0, nil, nil)
	stale.Concurrency = 1
	available := true
	stale.GuardProxyAvailable = &available
	fresh := stale
	fresh.Concurrency = 2
	runtime.ResolveAccount = func(ctx context.Context, id int64) (guard.Account, error) {
		return GuardAccountForModel(ctx, &fresh, "gpt-5.5"), nil
	}
	scope := runtime.Begin(http.Header{}, []byte(`{"model":"gpt-5.5","input":"ordinary question"}`), 1, "key", "/v1/responses")
	ctx := guard.WithScope(context.WithValue(context.Background(), ctxkey.ForcePlatform, PlatformOpenAI), scope)
	runtime.Leases.Prepare = nil
	held, err := runtime.Leases.Acquire(ctx, scope.Tenant, []guard.Account{GuardAccountForModel(ctx, &fresh, "gpt-5.5")})
	require.NoError(t, err)
	defer func() { require.NoError(t, runtime.Leases.Release(ctx, held)) }()
	svc := newCompositePoolTestService([]Account{stale}, &compositePoolTestCache{})
	svc.cfg.Gateway.Scheduling.LoadBatchEnabled = true
	accountRepo, ok := svc.accountRepo.(*compositePoolTestRepo)
	require.True(t, ok)
	svc.accountRepo = &guardFreshStickyAccountRepo{compositePoolTestRepo: accountRepo, fresh: &fresh}
	require.NoError(t, svc.BindStickySession(ctx, &groupID, "sticky", fresh.ID))
	selection, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sticky", "gpt-5.5", nil)
	require.NoError(t, err)
	require.NotNil(t, selection)
	require.True(t, selection.Acquired, "fresh capacity has a spare slot; a stale snapshot must not turn sticky reuse into a wait plan")
	require.Equal(t, 2, selection.Account.Concurrency)
	require.NotNil(t, selection.ReleaseFunc)
	selection.ReleaseFunc()
}
