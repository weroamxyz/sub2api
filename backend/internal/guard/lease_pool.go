package guard

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrBusy = errors.New("tenant lease pool busy")
var errSkipCandidate = errors.New("try another lease candidate")
var ErrAccountUnavailable = errors.New("upstream account or configured proxy unavailable")
var ErrUnavailable = errors.New("guard coordination unavailable")

type Lease struct {
	AccountID      int64       `json:"account_id"`
	AccountName    string      `json:"account_name"`
	Platform       string      `json:"platform"`
	TenantKey      string      `json:"tenant_key"`
	TenantLabel    string      `json:"tenant_label"`
	TenantTrust    string      `json:"tenant_trust"`
	Inflight       int         `json:"inflight"`
	Epoch          int64       `json:"epoch"`
	AcquiredAt     time.Time   `json:"acquired_at"`
	LastActivityAt time.Time   `json:"last_activity_at"`
	IdleExpiresAt  time.Time   `json:"idle_expires_at"`
	Reclaimable    bool        `json:"reclaimable"`
	Tokens         leaseTokens `json:"-"`
}
type LeaseTicket struct {
	AccountID int64
	Epoch     int64
	Token     string
}
type LeasePool struct {
	releaseMu          sync.Mutex
	pendingReleases    map[string]LeaseTicket
	instanceID         string
	lifecycleMu        sync.Mutex
	cancel             context.CancelFunc
	done               chan struct{}
	stopped            bool
	heartbeatAt        time.Time
	mu                 sync.Mutex
	leases             map[int64]*Lease
	Redis              *redis.Client
	DynamicCap         func(string) int
	DynamicMaxAccounts func(string) int
	Prepare            func(context.Context, Tenant, []Account) (leaseAdmission, error)
	DynamicTiming      func(string) (time.Duration, time.Duration)
	Config             Config
	Now                func() time.Time
}

func NewLeasePool(c Config, r *redis.Client) *LeasePool {
	return &LeasePool{instanceID: newID(), leases: map[int64]*Lease{}, Config: c, Redis: r, Now: time.Now}
}

// All distributed transitions use the same Redis hash slot. If Redis was
// configured, failures fail closed; independent process-local pools would let
// two replicas hand the same account to different tenants.
const leaseKey = "guard:{leases}:accounts"

// Admission metadata is request/model specific. Ownership and counters are read
// atomically below; this snapshot never grants access to another tenant's slot.
type leaseAdmission struct {
	OwnedCapacities map[string]int  `json:"owned_capacities"`
	PoolCandidates  map[string]int  `json:"pool_candidates"`
	Ignore          map[string]bool `json:"ignore"`
	Expire          map[string]bool `json:"expire"`
}
type leaseAdmissionKey struct{}

var acquireLease = redis.NewScript(`
local now=tonumber(ARGV[1]);local ttl=tonumber(ARGV[2]);local reclaim=tonumber(ARGV[3]);local cap=tonumber(ARGV[4]);local tenant=ARGV[5];local token=ARGV[6];local candidates=cjson.decode(ARGV[7]);local meta=cjson.decode(ARGV[8]);local platform=ARGV[11];local maxAccounts=tonumber(ARGV[12]);local admission=cjson.decode(ARGV[13])
local leases={};local ownerCounts={};local count=0;local healthy=0;local spare=false
local rows=redis.call('HGETALL',KEYS[1])
for i=1,#rows,2 do
 local key=rows[i];local l=cjson.decode(rows[i+1]);leases[key]=l
 if l.platform==platform then
  if l.tenant_key==tenant and admission.expire[key] and l.inflight==0 then l.last=now-ttl;redis.call('HSET',KEYS[1],key,cjson.encode(l)) end
  local active=l.inflight>0 or now-l.last<ttl
  if active and not admission.expire[key] then ownerCounts[l.tenant_key]=(ownerCounts[l.tenant_key] or 0)+1 end
  if l.tenant_key==tenant then
   count=count+l.inflight
   if active and not admission.ignore[key] then
    healthy=healthy+1
    local capacity=admission.owned_capacities[key]
    if capacity and (capacity<=0 or l.inflight<capacity) then spare=true end
   end
  end
 end
end
if count>=cap then return '' end
local owned=nil;local free=nil;local victim=nil;local victimExtra=false;local hasOwnedCandidate=false;local betterAlternative=false
for _,id in ipairs(candidates) do
 local key=tostring(id);local l=leases[key]
 if l and l.tenant_key==tenant and (l.inflight>0 or now-l.last<ttl) then hasOwnedCandidate=true end
 local capacity=admission.pool_candidates[key] or meta[key].capacity
 if not admission.ignore[key] and (not l or capacity<=0 or l.inflight<capacity) then
  if l and l.tenant_key==tenant and (l.inflight>0 or now-l.last<ttl) then owned=owned or {id,l}
  elseif not l or (l.inflight==0 and now-l.last>=ttl) then free=free or {id,l}
  elseif l.tenant_key~=tenant and l.inflight==0 and now-l.last>=reclaim then
   local extra=(ownerCounts[l.tenant_key] or 0)>1
   if not victim or (extra and not victimExtra) or (extra==victimExtra and (l.last<victim[2].last or (l.last==victim[2].last and id<victim[1]))) then victim={id,l};victimExtra=extra end
  end
 end
end
-- A single-candidate scheduler call must respect alternatives atomically too.
if victim then
 for key,capacity in pairs(admission.pool_candidates) do
  local id=tonumber(key);local l=leases[key]
  if not admission.ignore[key] and id~=victim[1] then
   if not l or (l.inflight==0 and now-l.last>=ttl) then victim=nil;betterAlternative=true;break end
   if l.tenant_key~=tenant and l.inflight==0 and now-l.last>=reclaim then
    local extra=(ownerCounts[l.tenant_key] or 0)>1
    if (extra and not victimExtra) or (extra==victimExtra and (l.last<victim[2].last or (l.last==victim[2].last and id<victim[1]))) then victim=nil;betterAlternative=true;break end
   end
  end
 end
end
local chosen=owned
if not chosen and not spare and healthy<maxAccounts then chosen=free;if not chosen and healthy==0 then chosen=victim end end
if not chosen then if betterAlternative or (healthy>0 and not hasOwnedCandidate) then return 'skip' end;return '' end
local id=chosen[1];local old=chosen[2];local epoch=1
if old then epoch=old.epoch;if old.tenant_key~=tenant or (old.inflight==0 and now-old.last>=ttl) then epoch=epoch+1 end end
local l=old
if not l or l.tenant_key~=tenant or (l.inflight==0 and now-l.last>=ttl) then l={tenant_key=tenant,epoch=epoch,inflight=0,tokens={},acquired=now,last=now,account_id=id,account_name=meta[tostring(id)].name,platform=platform,tenant_label=ARGV[9],tenant_trust=ARGV[10]} end
l.tokens=l.tokens or {};l.tokens[token]={owner=ARGV[14],at=now};l.inflight=0;for _ in pairs(l.tokens) do l.inflight=l.inflight+1 end;l.last=now
redis.call('HSET',KEYS[1],tostring(id),cjson.encode(l));return cjson.encode({account_id=id,epoch=epoch,token=token})`)
var releaseLease = redis.NewScript(`local raw=redis.call('HGET',KEYS[1],ARGV[1]);if not raw then return 0 end;local l=cjson.decode(raw);if l.epoch~=tonumber(ARGV[2]) or not l.tokens[ARGV[3]] then return 0 end;l.tokens[ARGV[3]]=nil;l.inflight=0;for _ in pairs(l.tokens) do l.inflight=l.inflight+1 end;l.last=tonumber(ARGV[4]);redis.call('HSET',KEYS[1],ARGV[1],cjson.encode(l));return 1`)

func (p *LeasePool) Acquire(ctx context.Context, t Tenant, accounts []Account) (LeaseTicket, error) {
	deadline := time.NewTimer(p.Config.WaitTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	token := newID()
	for {
		ticket, err := p.try(ctx, t, accounts, token)
		if err == nil {
			return ticket, nil
		}
		if errors.Is(err, errSkipCandidate) {
			return ticket, ErrBusy
		}
		if !errors.Is(err, ErrBusy) {
			return ticket, err
		}
		select {
		case <-ctx.Done():
			return ticket, ctx.Err()
		case <-deadline.C:
			return ticket, ErrBusy
		case <-tick.C:
		}
	}
}
func (p *LeasePool) try(ctx context.Context, t Tenant, accounts []Account, token string) (LeaseTicket, error) {
	if err := p.ensureHeartbeat(ctx); err != nil {
		return LeaseTicket{}, err
	}
	platform := "anthropic"
	if len(accounts) > 0 {
		platform = accounts[0].Platform
	}
	for _, a := range accounts {
		if a.Platform != platform {
			return LeaseTicket{}, ErrUnavailable
		}
	}
	admission, ok := ctx.Value(leaseAdmissionKey{}).(leaseAdmission)
	if !ok && p.Prepare != nil {
		var err error
		admission, err = p.Prepare(ctx, t, accounts)
		if err != nil {
			return LeaseTicket{}, err
		}
		ok = true
	}
	if !ok {
		admission = leaseAdmission{OwnedCapacities: map[string]int{}, PoolCandidates: map[string]int{}, Ignore: map[string]bool{}, Expire: map[string]bool{}}
		for _, a := range accounts {
			admission.PoolCandidates[strconv.FormatInt(a.ID, 10)] = a.Concurrency
			admission.OwnedCapacities[strconv.FormatInt(a.ID, 10)] = a.Concurrency
		}
	}
	maxAccounts := 1
	if p.DynamicMaxAccounts != nil {
		maxAccounts = p.DynamicMaxAccounts(platform)
	}
	now := p.Now()
	idleTTL, reclaimIdle := p.timing(platform)
	if p.Redis != nil {
		ids := []int64{}
		meta := map[string]any{}
		for _, a := range accounts {
			ids = append(ids, a.ID)
			meta[strconv.FormatInt(a.ID, 10)] = map[string]any{"name": a.Name, "platform": a.Platform, "capacity": a.Concurrency}
		}
		b, _ := json.Marshal(ids)
		m, _ := json.Marshal(meta)
		admissionJSON, _ := json.Marshal(admission)
		out, err := acquireLease.Run(ctx, p.Redis, []string{leaseKey}, now.UnixMilli(), idleTTL.Milliseconds(), reclaimIdle.Milliseconds(), p.tenantCap(platform), t.Key, token, string(b), string(m), t.Label, t.Trust, platform, maxAccounts, string(admissionJSON), p.instanceID).Text()
		if err != nil {
			return LeaseTicket{}, ErrUnavailable
		}
		if out == "skip" {
			return LeaseTicket{}, errSkipCandidate
		}
		if out == "" {
			return LeaseTicket{}, ErrBusy
		}
		var r struct {
			AccountID int64  `json:"account_id"`
			Epoch     int64  `json:"epoch"`
			Token     string `json:"token"`
		}
		if json.Unmarshal([]byte(out), &r) != nil {
			return LeaseTicket{}, ErrUnavailable
		}
		return LeaseTicket{r.AccountID, r.Epoch, r.Token}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	count, healthy := 0, 0
	spare := false
	ownerCounts := map[string]int{}
	for id, l := range p.leases {
		if l.Platform != platform {
			continue
		}
		key := strconv.FormatInt(id, 10)
		if l.TenantKey == t.Key && admission.Expire[key] && l.Inflight == 0 {
			l.LastActivityAt = now.Add(-idleTTL)
		}
		active := l.Inflight > 0 || now.Sub(l.LastActivityAt) < idleTTL
		if active && !admission.Expire[key] {
			ownerCounts[l.TenantKey]++
		}
		if l.TenantKey == t.Key {
			count += l.Inflight
			if active && !admission.Ignore[key] {
				healthy++
				if capacity, ok := admission.OwnedCapacities[key]; ok && (capacity <= 0 || l.Inflight < capacity) {
					spare = true
				}
			}
		}
	}
	if count >= p.tenantCap(platform) {
		return LeaseTicket{}, ErrBusy
	}
	var owned, free, victim *Account
	victimExtra := false
	hasOwnedCandidate, betterAlternative := false, false
	for i := range accounts {
		a := &accounts[i]
		key := strconv.FormatInt(a.ID, 10)
		l := p.leases[a.ID]
		if l != nil && l.TenantKey == t.Key && (l.Inflight > 0 || now.Sub(l.LastActivityAt) < idleTTL) {
			hasOwnedCandidate = true
		}
		capacity, ok := admission.PoolCandidates[key]
		if !ok {
			capacity = a.Concurrency
		}
		if admission.Ignore[key] || (l != nil && capacity > 0 && l.Inflight >= capacity) {
			continue
		}
		if l != nil && l.TenantKey == t.Key && (l.Inflight > 0 || now.Sub(l.LastActivityAt) < idleTTL) {
			if owned == nil {
				owned = a
			}
		} else if l == nil || (l.Inflight == 0 && now.Sub(l.LastActivityAt) >= idleTTL) {
			if free == nil {
				free = a
			}
		} else if l.TenantKey != t.Key && l.Inflight == 0 && now.Sub(l.LastActivityAt) >= reclaimIdle {
			extra := ownerCounts[l.TenantKey] > 1
			if victim == nil || (extra && !victimExtra) || (extra == victimExtra && (l.LastActivityAt.Before(p.leases[victim.ID].LastActivityAt) || (l.LastActivityAt.Equal(p.leases[victim.ID].LastActivityAt) && a.ID < victim.ID))) {
				victim = a
				victimExtra = extra
			}
		}
	}
	// Reject an inferior pressure victim even when the scheduler supplies one ID.
	if victim != nil {
		current := p.leases[victim.ID]
		for key := range admission.PoolCandidates {
			id, _ := strconv.ParseInt(key, 10, 64)
			l := p.leases[id]
			if admission.Ignore[key] || id == victim.ID {
				continue
			}
			if l == nil || (l.Inflight == 0 && now.Sub(l.LastActivityAt) >= idleTTL) {
				victim = nil
				betterAlternative = true
				break
			}
			if l.TenantKey != t.Key && l.Inflight == 0 && now.Sub(l.LastActivityAt) >= reclaimIdle {
				extra := ownerCounts[l.TenantKey] > 1
				if (extra && !victimExtra) || (extra == victimExtra && (l.LastActivityAt.Before(current.LastActivityAt) || (l.LastActivityAt.Equal(current.LastActivityAt) && id < current.AccountID))) {
					victim = nil
					betterAlternative = true
					break
				}
			}
		}
	}
	chosen := owned
	if chosen == nil && !spare && healthy < maxAccounts {
		chosen = free
		if chosen == nil && healthy == 0 {
			chosen = victim
		}
	}
	if chosen == nil {
		if betterAlternative || (healthy > 0 && !hasOwnedCandidate) {
			return LeaseTicket{}, errSkipCandidate
		}
		return LeaseTicket{}, ErrBusy
	}
	l := p.leases[chosen.ID]
	if l == nil {
		l = &Lease{AccountID: chosen.ID, AccountName: chosen.Name, Platform: chosen.Platform}
		p.leases[chosen.ID] = l
	}
	if l.TenantKey != t.Key || (l.Inflight == 0 && now.Sub(l.LastActivityAt) >= idleTTL) {
		l.Epoch++
		l.TenantKey = t.Key
		l.TenantLabel = t.Label
		l.TenantTrust = t.Trust
		l.AcquiredAt = now
		l.Tokens = leaseTokens{}
	}
	if l.Tokens == nil {
		l.Tokens = leaseTokens{}
	}
	l.Tokens[token] = leaseToken{Owner: p.instanceID, At: now.UnixMilli()}
	l.Inflight = len(l.Tokens)
	l.LastActivityAt = now
	return LeaseTicket{l.AccountID, l.Epoch, token}, nil
}
func (p *LeasePool) Release(ctx context.Context, t LeaseTicket) error {
	if p.Redis != nil {
		if _, err := releaseLease.Run(ctx, p.Redis, []string{leaseKey}, t.AccountID, t.Epoch, t.Token, p.Now().UnixMilli()).Result(); err != nil {
			p.releaseMu.Lock()
			if p.pendingReleases == nil {
				p.pendingReleases = map[string]LeaseTicket{}
			}
			p.pendingReleases[t.Token] = t
			p.releaseMu.Unlock()
			return ErrUnavailable
		}
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.leases[t.AccountID]; l != nil && l.Epoch == t.Epoch {
		if _, exists := l.Tokens[t.Token]; !exists {
			return nil
		}
		delete(l.Tokens, t.Token)
		l.Inflight = len(l.Tokens)
		l.LastActivityAt = p.Now()
	}
	return nil
}
func (p *LeasePool) Snapshot(ctx context.Context) ([]Lease, error) {
	out := []Lease{}
	now := p.Now()
	if p.Redis != nil {
		rows, err := p.Redis.HVals(ctx, leaseKey).Result()
		if err != nil {
			return nil, ErrUnavailable
		}
		for _, raw := range rows {
			var r struct {
				Lease
				Acquired int64 `json:"acquired"`
				Last     int64 `json:"last"`
			}
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				return nil, err
			}
			r.AcquiredAt = time.UnixMilli(r.Acquired)
			r.LastActivityAt = time.UnixMilli(r.Last)
			out = append(out, r.Lease)
		}
	} else {
		p.mu.Lock()
		for _, l := range p.leases {
			out = append(out, *l)
		}
		p.mu.Unlock()
	}
	active := out[:0]
	for _, l := range out {
		idleTTL, reclaimIdle := p.timing(l.Platform)
		l.IdleExpiresAt = l.LastActivityAt.Add(idleTTL)
		l.Reclaimable = l.Inflight == 0 && now.Sub(l.LastActivityAt) >= reclaimIdle
		if l.Inflight > 0 || l.IdleExpiresAt.After(now) {
			active = append(active, l)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].AccountID < active[j].AccountID })
	return active, nil
}

// Eligible checks ownership only. Capacity, model health, borrowing limits and
// pressure priority are enforced by try; this advisory check never pins one ID.
func (p *LeasePool) Eligible(ctx context.Context, t Tenant, id int64) bool {
	leases, err := p.Snapshot(ctx)
	if err != nil {
		return false
	}
	for _, l := range leases {
		if l.AccountID == id {
			return l.TenantKey == t.Key || l.Reclaimable
		}
	}
	return true
}

func (p *LeasePool) tenantCap(platforms ...string) int {
	platform := "anthropic"
	if len(platforms) > 0 {
		platform = platforms[0]
	}
	if p.DynamicCap != nil {
		return p.DynamicCap(platform)
	}
	return p.Config.TenantCap
}

func (p *LeasePool) timing(platform string) (time.Duration, time.Duration) {
	if p.DynamicTiming != nil {
		idle, reclaim := p.DynamicTiming(platform)
		if idle > 0 && reclaim > 0 && reclaim <= idle {
			return idle, reclaim
		}
	}
	return p.Config.IdleTTL, p.Config.ReclaimIdle
}
