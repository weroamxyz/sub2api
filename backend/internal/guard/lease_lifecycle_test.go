package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func lifecyclePool(t *testing.T, distributed bool) *LeasePool {
	t.Helper()
	var client *redis.Client
	if distributed {
		addr := os.Getenv("GUARD_TEST_REDIS_ADDR")
		if addr == "" {
			t.Skip("set GUARD_TEST_REDIS_ADDR for real Redis lifecycle tests")
		}
		client = redis.NewClient(&redis.Options{Addr: addr})
		require.NoError(t, client.Ping(context.Background()).Err())
		require.NoError(t, client.Del(context.Background(), leaseKey).Err())
		t.Cleanup(func() { require.NoError(t, client.Close()) })
	}
	pool := NewLeasePool(testConfig(), client)
	t.Cleanup(pool.Stop)
	return pool
}
func lifecycleRecord(t *testing.T, p *LeasePool, id int64) leaseRecord {
	t.Helper()
	if p.Redis != nil {
		raw, err := p.Redis.HGet(context.Background(), leaseKey, strconv.FormatInt(id, 10)).Result()
		require.NoError(t, err)
		var result leaseRecord
		require.NoError(t, json.Unmarshal([]byte(raw), &result))
		return result
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.leases[id]
	require.NotNil(t, l)
	tokens := leaseTokens{}
	for key, token := range l.Tokens {
		tokens[key] = token
	}
	return leaseRecord{AccountID: id, Platform: l.Platform, Inflight: l.Inflight, Last: l.LastActivityAt.UnixMilli(), Tokens: tokens}
}
func seedLifecycleRecord(t *testing.T, p *LeasePool, record leaseRecord) {
	t.Helper()
	if p.Redis != nil {
		raw, err := p.Redis.HGet(context.Background(), leaseKey, strconv.FormatInt(record.AccountID, 10)).Result()
		require.NoError(t, err)
		var current map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &current))
		current["tokens"] = record.Tokens
		current["last"] = record.Last
		current["inflight"] = record.Inflight
		b, err := json.Marshal(current)
		require.NoError(t, err)
		require.NoError(t, p.Redis.HSet(context.Background(), leaseKey, strconv.FormatInt(record.AccountID, 10), b).Err())
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.leases[record.AccountID]
	if l == nil {
		l = &Lease{AccountID: record.AccountID, Platform: record.Platform, TenantKey: "alice", Epoch: 1}
		p.leases[record.AccountID] = l
	}
	l.Tokens = record.Tokens
	l.Inflight = record.Inflight
	l.LastActivityAt = time.UnixMilli(record.Last)
}

func TestLeaseOrphanLifecycleParity(t *testing.T) {
	for _, distributed := range []bool{false, true} {
		t.Run(strconv.FormatBool(distributed), func(t *testing.T) {
			for _, mode := range []string{"graceful", "hard-expiry", "mixed-live-owner", "legacy", "release-retry", "empty-token-map"} {
				t.Run(mode, func(t *testing.T) {
					ctx := context.Background()
					a := lifecyclePool(t, distributed)
					require.NoError(t, a.Start(ctx))
					account := Account{ID: 41, Name: "main", Platform: "openai", Concurrency: 3}
					ticket, err := a.try(ctx, Tenant{Key: "alice", Trust: "T1"}, []Account{account}, "old")
					require.NoError(t, err)
					old := lifecycleRecord(t, a, 41)
					old.Last = time.Now().Add(-20 * time.Minute).UnixMilli()
					seedLifecycleRecord(t, a, old)
					if distributed {
						ttl, err := a.Redis.PTTL(ctx, instancePrefix+a.instanceID).Result()
						require.NoError(t, err)
						assert.Greater(t, ttl, 30*time.Second)
						assert.LessOrEqual(t, ttl, instanceTTL)
					}
					if mode == "release-retry" {
						if !distributed {
							require.NoError(t, a.Release(ctx, ticket))
							assert.Zero(t, lifecycleRecord(t, a, 41).Inflight)
							return
						}
						cancelled, cancel := context.WithCancel(ctx)
						cancel()
						require.ErrorIs(t, a.Release(cancelled, ticket), ErrUnavailable)
						assert.Equal(t, 1, lifecycleRecord(t, a, 41).Inflight)
						require.NoError(t, a.ReapOrphans(ctx))
						assert.Zero(t, lifecycleRecord(t, a, 41).Inflight)
						return
					}
					if mode == "empty-token-map" {
						require.NoError(t, a.Release(ctx, ticket))
						again, err := a.try(ctx, Tenant{Key: "alice"}, []Account{account}, "again")
						require.NoError(t, err)
						assert.Equal(t, 1, lifecycleRecord(t, a, 41).Inflight)
						require.NoError(t, a.Release(ctx, again))
						require.NoError(t, a.Release(ctx, again))
						assert.Zero(t, lifecycleRecord(t, a, 41).Inflight)
						return
					}
					b := NewLeasePool(testConfig(), a.Redis)
					t.Cleanup(b.Stop)
					if !distributed {
						seedLifecycleRecord(t, b, old)
					}
					if mode == "mixed-live-owner" || mode == "legacy" {
						require.NoError(t, b.Start(ctx))
						live, err := b.try(ctx, Tenant{Key: "alice"}, []Account{account}, "live")
						require.NoError(t, err)
						record := lifecycleRecord(t, b, 41)
						record.Last = old.Last
						if mode == "legacy" {
							record.Tokens["old"] = leaseToken{}
						}
						seedLifecycleRecord(t, b, record)
						// A living generation's long stream must survive arbitrary activity age.
						require.NoError(t, b.ReapOrphans(ctx))
						expected := 2
						if mode == "legacy" {
							expected = 1
						}
						assert.Equal(t, expected, lifecycleRecord(t, b, 41).Inflight)
						a.Stop()
						require.NoError(t, b.ReapOrphans(ctx))
						after := lifecycleRecord(t, b, 41)
						assert.Equal(t, 1, after.Inflight)
						assert.Contains(t, after.Tokens, "live")
						assert.Equal(t, old.Last, after.Last)
						require.NoError(t, b.Release(ctx, live))
						return
					}
					if mode == "hard-expiry" {
						// Model a killed process: its worker cannot renew the remaining TTL.
						a.cancel()
						<-a.done
						if distributed {
							// Shorten the otherwise 45s TTL to simulate an expired crashed
							// generation without a long wall-clock wait in the suite.
							require.NoError(t, a.Redis.PExpire(ctx, instancePrefix+a.instanceID, time.Millisecond).Err())
							require.Eventually(t, func() bool {
								n, err := a.Redis.Exists(ctx, instancePrefix+a.instanceID).Result()
								return err == nil && n == 0
							}, time.Second, time.Millisecond)
						} else {
							memoryInstances.Lock()
							delete(memoryInstances.live, a.instanceID)
							memoryInstances.Unlock()
						}
					} else {
						a.Stop()
					}
					require.NoError(t, b.Start(ctx))
					after := lifecycleRecord(t, b, 41)
					assert.Zero(t, after.Inflight)
					assert.Equal(t, old.Last, after.Last)
					next, err := b.try(ctx, Tenant{Key: "bob"}, []Account{account}, "next")
					require.NoError(t, err)
					assert.Greater(t, next.Epoch, ticket.Epoch)
					require.NoError(t, a.Release(ctx, ticket)) // late old-generation release is harmless
					assert.Equal(t, 1, lifecycleRecord(t, b, 41).Inflight)
				})
			}
		})
	}
}

func TestLegacyTokenJSONAndExactRecount(t *testing.T) {
	for _, raw := range []string{`{}`, `[]`, `{"legacy":true}`, `{"modern":{"owner":"alive","at":123}}`} {
		var tokens leaseTokens
		require.NoError(t, json.Unmarshal([]byte(raw), &tokens))
	}
	for _, distributed := range []bool{false, true} {
		t.Run(strconv.FormatBool(distributed), func(t *testing.T) {
			ctx := context.Background()
			p := lifecyclePool(t, distributed)
			account := Account{ID: 60, Platform: "anthropic", Concurrency: 3}
			ticket, err := p.try(ctx, Tenant{Key: "alice"}, []Account{account}, "legacy")
			require.NoError(t, err)
			record := lifecycleRecord(t, p, 60)
			record.Inflight = 99
			record.Tokens["legacy"] = leaseToken{}
			record.Tokens["new"] = leaseToken{Owner: p.instanceID, At: time.Now().UnixMilli()}
			record.Last = time.Now().UnixMilli()
			seedLifecycleRecord(t, p, record)
			if distributed {
				raw, err := p.Redis.HGet(ctx, leaseKey, "60").Result()
				require.NoError(t, err)
				raw = strings.Replace(raw, `"legacy":{"owner":"","at":0}`, `"legacy":true`, 1)
				require.NoError(t, p.Redis.HSet(ctx, leaseKey, "60", raw).Err())
			}
			require.NoError(t, p.ReapOrphans(ctx))
			assert.Equal(t, 2, lifecycleRecord(t, p, 60).Inflight) // recent legacy token survives
			require.NoError(t, p.Release(ctx, ticket))
			assert.Equal(t, 1, lifecycleRecord(t, p, 60).Inflight)
		})
	}
}

func TestRequestScopeReleaseOnErrorAndPanic(t *testing.T) {
	for _, panicExit := range []bool{false, true} {
		t.Run(strconv.FormatBool(panicExit), func(t *testing.T) {
			r := testRuntime()
			ctx, scope := scopeFor(r, "alice", "ordinary request")
			releases := 0
			func() {
				defer func() { _ = recover() }()
				defer ReleaseRequest(ctx)
				TrackRelease(ctx, func() { panic("cleanup failed") })
				release := TrackRelease(ctx, func() { releases++ })
				ticket, err := r.Leases.try(ctx, scope.Tenant, []Account{{ID: 41, Platform: "openai"}}, "held")
				require.NoError(t, err)
				tracked := TrackRelease(ctx, func() { require.NoError(t, r.Leases.Release(ctx, ticket)) })
				if panicExit {
					panic("upstream panic")
				}
				tracked()
				release()
				release()
			}()
			assert.Equal(t, 1, releases)
			assert.Zero(t, lifecycleRecord(t, r.Leases, 41).Inflight)
			ReleaseRequest(ctx)
			assert.Equal(t, 1, releases)
			TrackRelease(ctx, func() { releases++ })
			assert.Equal(t, 2, releases)
			r.Leases.Stop()
		})
	}
}

func TestAdminLeaseReleaseRedisPostgres(t *testing.T) {
	for _, postgres := range []bool{false, true} {
		t.Run(strconv.FormatBool(postgres), func(t *testing.T) {
			store := phase1QuotaStore(t, postgres)
			p := lifecyclePool(t, postgres)
			r := New(testConfig(), store, p.Redis)
			r.Leases = p
			SetDefault(r)
			t.Cleanup(func() { SetDefault(nil) })
			gin.SetMode(gin.TestMode)
			router := gin.New()
			router.Use(func(c *gin.Context) {
				if c.GetHeader("Test-Restricted") == "yes" {
					c.Request = c.Request.WithContext(adminaccess.WithPrincipal(c.Request.Context(), &adminaccess.Principal{}))
				}
			})
			NewAdminHandler().Register(router.Group("/api/v1/admin/guard"))
			invoke := func(id, body string, restricted bool) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/guard/leases/"+id+"/release", strings.NewReader(body))
				if restricted {
					req.Header.Set("Test-Restricted", "yes")
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				return w
			}
			assert.Equal(t, 403, invoke("41", `{"reason":"operator recovery"}`, true).Code)
			for _, tc := range []struct{ id, body string }{{"-1", `{"reason":"valid"}`}, {"bad", `{}`}, {"41", `{"reason":"no"}`}, {"41", `{"reason":"` + strings.Repeat("a", 1001) + `"}`}} {
				assert.Equal(t, 400, invoke(tc.id, tc.body, false).Code)
			}
			assert.Equal(t, 404, invoke("999", `{"reason":"operator recovery"}`, false).Code)
			ctx := context.Background()
			account := Account{ID: 41, Platform: "openai"}
			old, err := p.try(ctx, Tenant{Key: "alice"}, []Account{account}, "old")
			require.NoError(t, err)
			w := invoke("41", `{"reason":"operator recovery"}`, false)
			require.Equal(t, 200, w.Code, w.Body.String())
			assert.JSONEq(t, `{"code":0,"message":"success","data":{"released":true,"account_id":41}}`, w.Body.String())
			assert.Zero(t, lifecycleRecord(t, p, 41).Inflight)
			fresh, err := p.try(ctx, Tenant{Key: "bob"}, []Account{account}, "fresh")
			require.NoError(t, err)
			assert.Greater(t, fresh.Epoch, old.Epoch)
			require.NoError(t, p.Release(ctx, old))
			assert.Equal(t, 1, lifecycleRecord(t, p, 41).Inflight)
			if postgres {
				var actor, reason string
				require.NoError(t, store.DB.QueryRow(`SELECT actor,reason FROM guard_admin_actions WHERE action='lease_released' AND target_id='41'`).Scan(&actor, &reason))
				assert.Equal(t, "operator recovery", reason)
				assert.Contains(t, actor, "admin:")
				// An unavailable audit sink must fail before the Redis reset.
				_, err = store.DB.Exec(`DROP TABLE guard_admin_actions`)
				require.NoError(t, err)
				assert.Equal(t, 503, invoke("41", `{"reason":"operator recovery"}`, false).Code)
				assert.Equal(t, 1, lifecycleRecord(t, p, 41).Inflight)
			}
		})
	}
}

func TestLeaseLifecycleRecoversCoordinationFailures(t *testing.T) {
	ctx := context.Background()
	p := lifecyclePool(t, true)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, p.Start(canceled), ErrUnavailable)
	account := Account{ID: 41, Platform: "openai", Concurrency: 1}
	_, err := p.try(ctx, Tenant{Key: "alice"}, []Account{account}, "before-heartbeat")
	require.ErrorIs(t, err, ErrUnavailable)
	require.NoError(t, p.lifecycleStep(ctx, true))
	ticket, err := p.try(ctx, Tenant{Key: "alice"}, []Account{account}, "after-recovery")
	require.NoError(t, err)
	require.NoError(t, p.Release(ctx, ticket))
	p.Stop()
	exists, err := p.Redis.Exists(ctx, instancePrefix+p.instanceID).Result()
	require.NoError(t, err)
	assert.Zero(t, exists)
	_, err = p.try(ctx, Tenant{Key: "alice"}, []Account{account}, "stopped")
	assert.ErrorIs(t, err, ErrUnavailable)
	// Exercise operation recovery without racing the worker's clock reads.
	q := lifecyclePool(t, false)
	q.Now = func() time.Time { panic("reaper failure") }
	require.ErrorIs(t, q.lifecycleStep(ctx, false), ErrUnavailable)
	q.Now = time.Now
	require.NoError(t, q.lifecycleStep(ctx, true))
	require.NoError(t, q.lifecycleStep(ctx, false))
}

func TestLeaseReapRepairsNullTokensRedis(t *testing.T) {
	ctx := context.Background()
	pool := lifecyclePool(t, true)
	account := Account{ID: 61, Platform: "openai", Concurrency: 3}
	_, err := pool.try(ctx, Tenant{Key: "alice"}, []Account{account}, "lost")
	require.NoError(t, err)
	raw, err := pool.Redis.HGet(ctx, leaseKey, "61").Result()
	require.NoError(t, err)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &record))
	record["tokens"] = nil
	record["inflight"] = 0
	rawBytes, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, pool.Redis.HSet(ctx, leaseKey, "61", rawBytes).Err())
	require.NoError(t, pool.ReapOrphans(ctx))
	assert.Zero(t, lifecycleRecord(t, pool, account.ID).Inflight)
	// Repaired metadata must also remain usable by the ordinary acquisition Lua.
	ticket, err := pool.try(ctx, Tenant{Key: "alice"}, []Account{account}, "next")
	require.NoError(t, err)
	assert.Equal(t, 1, lifecycleRecord(t, pool, account.ID).Inflight)
	require.NoError(t, pool.Release(ctx, ticket))
}
