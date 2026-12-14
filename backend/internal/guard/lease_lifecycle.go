package guard

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const instanceTTL = 45 * time.Second
const legacyOrphanAge = 15 * time.Minute
const instancePrefix = "guard:v1:instance:"

type leaseToken struct {
	Owner string `json:"owner"`
	At    int64  `json:"at"`
}
type leaseTokens map[string]leaseToken

// Redis cjson represents an emptied map as []; legacy token values were true.
func (t *leaseTokens) UnmarshalJSON(raw []byte) error {
	var values map[string]json.RawMessage
	if string(raw) == "[]" || string(raw) == "null" {
		*t = leaseTokens{}
		return nil
	}
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	result := leaseTokens{}
	for key, value := range values {
		var token leaseToken
		if string(value) != "true" {
			if err := json.Unmarshal(value, &token); err != nil {
				return err
			}
		}
		result[key] = token
	}
	*t = result
	return nil
}

// Memory instances share only liveness metadata, never account ownership.
var memoryInstances = struct {
	sync.Mutex
	live map[string]bool
}{live: map[string]bool{}}

// ensureHeartbeat also supports direct pool users without a lifecycle goroutine.
// Server instances always call Start, so long streams renew independently of traffic.
func (p *LeasePool) ensureHeartbeat(ctx context.Context) error {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	if p.stopped {
		return ErrUnavailable
	}
	if p.cancel != nil {
		if time.Since(p.heartbeatAt) >= instanceTTL-5*time.Second {
			return ErrUnavailable
		}
		return nil
	}
	return p.refreshHeartbeat(ctx)
}
func (p *LeasePool) refreshHeartbeat(ctx context.Context) error {
	if p.Redis != nil {
		if err := p.Redis.Set(ctx, instancePrefix+p.instanceID, "alive", instanceTTL).Err(); err != nil {
			return ErrUnavailable
		}
	} else {
		memoryInstances.Lock()
		memoryInstances.live[p.instanceID] = true
		memoryInstances.Unlock()
	}
	p.heartbeatAt = time.Now()
	return nil
}

// Start publishes liveness before inspecting old tokens. Redis errors never fall
// back to a process-local ownership decision.
func (p *LeasePool) Start(ctx context.Context) error {
	p.lifecycleMu.Lock()
	defer p.lifecycleMu.Unlock()
	if p.stopped {
		return ErrUnavailable
	}
	if p.cancel != nil {
		return nil
	}
	err := p.refreshHeartbeat(ctx)
	if err == nil {
		err = p.ReapOrphans(ctx)
	}
	workerCtx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})
	go p.runLifecycle(workerCtx, p.done)
	return err
}
func (p *LeasePool) runLifecycle(ctx context.Context, done chan struct{}) {
	defer close(done)
	defer func() {
		if recover() != nil {
			slog.Error("guard lease lifecycle panic")
		}
	}()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	reaper := time.NewTicker(30 * time.Second)
	defer reaper.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if p.lifecycleStep(ctx, true) != nil {
				slog.Warn("guard heartbeat unavailable")
			}
		case <-reaper.C:
			if p.lifecycleStep(ctx, false) != nil {
				slog.Warn("guard orphan reaper unavailable")
			}
		}
	}
}

// A failed or panicking operation must not terminate future heartbeats or leave
// lifecycleMu locked. The outer worker also contains unexpected loop failures.
func (p *LeasePool) lifecycleStep(ctx context.Context, heartbeat bool) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	timeout := 5 * time.Second
	if heartbeat {
		timeout = 3 * time.Second
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if heartbeat {
		p.lifecycleMu.Lock()
		defer p.lifecycleMu.Unlock()
		return p.refreshHeartbeat(opCtx)
	}
	return p.ReapOrphans(opCtx)
}

// Stop is idempotent. After server draining, deleting this generation's heartbeat
// lets the next instance reclaim interrupted streams without waiting for TTL.
func (p *LeasePool) Stop() {
	p.lifecycleMu.Lock()
	if p.stopped {
		p.lifecycleMu.Unlock()
		return
	}
	p.stopped = true
	cancel, done := p.cancel, p.done
	if cancel != nil {
		cancel()
	}
	p.lifecycleMu.Unlock()
	if done != nil {
		<-done
	}
	if p.Redis != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if p.Redis.Del(ctx, instancePrefix+p.instanceID).Err() != nil {
			slog.Warn("guard heartbeat cleanup unavailable")
		}
	} else {
		memoryInstances.Lock()
		delete(memoryInstances.live, p.instanceID)
		memoryInstances.Unlock()
	}
}

type leaseRecord struct {
	AccountID int64       `json:"account_id"`
	Platform  string      `json:"platform"`
	Inflight  int         `json:"inflight"`
	Last      int64       `json:"last"`
	Tokens    leaseTokens `json:"tokens"`
}

var reapLeaseOrphans = redis.NewScript(`
local dead=cjson.decode(ARGV[1]);local cutoff=tonumber(ARGV[2]);local result={}
local rows=redis.call('HGETALL',KEYS[1])
for i=1,#rows,2 do
 local l=cjson.decode(rows[i+1]);local removed=0;local count=0
 local repairTokens=type(l.tokens)~='table'
 local tokens=not repairTokens and l.tokens or {};l.tokens=tokens
 for token,meta in pairs(tokens) do
  local owner=type(meta)=='table' and meta.owner or nil
  if (owner and owner~='' and dead[owner]) or ((not owner or owner=='') and l.last<=cutoff) then
   l.tokens[token]=nil;removed=removed+1
  else count=count+1 end
 end
 if repairTokens or removed>0 or l.inflight~=count then
  l.inflight=count;redis.call('HSET',KEYS[1],rows[i],cjson.encode(l))
 end
 if removed>0 then table.insert(result,{account_id=l.account_id,platform=l.platform,reaped_count=removed}) end
end
return cjson.encode(result)`)

// ReapOrphans checks distinct heartbeats in Go, then modifies only the lease hash
// in Lua. Heartbeats may live on different Redis Cluster slots.
func (p *LeasePool) ReapOrphans(ctx context.Context) error {
	if err := p.retryReleases(ctx); err != nil {
		return err
	}
	cutoff := p.Now().Add(-legacyOrphanAge)
	if p.Redis == nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		memoryInstances.Lock()
		defer memoryInstances.Unlock()
		for _, l := range p.leases {
			reaped := 0
			for token, meta := range l.Tokens {
				if (meta.Owner != "" && meta.Owner != p.instanceID && !memoryInstances.live[meta.Owner]) || (meta.Owner == "" && !l.LastActivityAt.After(cutoff)) {
					delete(l.Tokens, token)
					reaped++
				}
			}
			l.Inflight = len(l.Tokens)
			if reaped > 0 {
				slog.Warn("guard orphan tokens reaped", "account_id", l.AccountID, "platform", l.Platform, "reaped_count", reaped)
			}
		}
		return nil
	}
	rows, err := p.Redis.HVals(ctx, leaseKey).Result()
	if err != nil {
		return ErrUnavailable
	}
	owners := map[string]bool{}
	for _, raw := range rows {
		var record leaseRecord
		if json.Unmarshal([]byte(raw), &record) != nil {
			return ErrUnavailable
		}
		if record.Inflight <= 0 {
			continue
		}
		for _, token := range record.Tokens {
			if token.Owner != "" && token.Owner != p.instanceID {
				owners[token.Owner] = true
			}
		}
	}
	dead := map[string]bool{}
	for owner := range owners {
		exists, err := p.Redis.Exists(ctx, instancePrefix+owner).Result()
		if err != nil {
			return ErrUnavailable
		}
		if exists == 0 {
			dead[owner] = true
		}
	}
	b, _ := json.Marshal(dead)
	out, err := reapLeaseOrphans.Run(ctx, p.Redis, []string{leaseKey}, string(b), cutoff.UnixMilli()).Text()
	if err != nil {
		return ErrUnavailable
	}
	var reaped []struct {
		AccountID int64  `json:"account_id"`
		Platform  string `json:"platform"`
		Count     int    `json:"reaped_count"`
	}
	// Redis cjson emits {} for an empty result table.
	if out == "{}" {
		return nil
	}
	if json.Unmarshal([]byte(out), &reaped) != nil {
		return ErrUnavailable
	}
	for _, r := range reaped {
		slog.Warn("guard orphan tokens reaped", "account_id", r.AccountID, "platform", r.Platform, "reaped_count", r.Count)
	}
	return nil
}

var resetLease = redis.NewScript(`
local raw=redis.call('HGET',KEYS[1],ARGV[1]);if not raw then return 0 end
local l=cjson.decode(raw);l.tokens={};l.inflight=0;l.last=0;l.epoch=l.epoch+1
redis.call('HSET',KEYS[1],ARGV[1],cjson.encode(l));return 1`)

// Reset preserves the fencing generation; a late Release cannot affect a new lease.
func (p *LeasePool) Reset(ctx context.Context, id int64) error {
	if p.Redis != nil {
		n, err := resetLease.Run(ctx, p.Redis, []string{leaseKey}, strconv.FormatInt(id, 10)).Int()
		if err != nil {
			return ErrUnavailable
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.leases[id]
	if l == nil {
		return ErrNotFound
	}
	l.Tokens = leaseTokens{}
	l.Inflight = 0
	l.LastActivityAt = time.UnixMilli(0)
	l.Epoch++
	return nil
}

// A transient Redis failure on a completed request must not leave its token
// permanently attributed to this still-running process.
func (p *LeasePool) retryReleases(ctx context.Context) error {
	if p.Redis == nil {
		return nil
	}
	p.releaseMu.Lock()
	pending := make([]LeaseTicket, 0, len(p.pendingReleases))
	for _, ticket := range p.pendingReleases {
		pending = append(pending, ticket)
	}
	p.releaseMu.Unlock()
	for _, ticket := range pending {
		if _, err := releaseLease.Run(ctx, p.Redis, []string{leaseKey}, ticket.AccountID, ticket.Epoch, ticket.Token, p.Now().UnixMilli()).Result(); err != nil {
			return ErrUnavailable
		}
		p.releaseMu.Lock()
		delete(p.pendingReleases, ticket.Token)
		p.releaseMu.Unlock()
	}
	return nil
}
