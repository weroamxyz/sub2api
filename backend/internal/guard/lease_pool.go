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
var ErrUnavailable = errors.New("guard coordination unavailable")

type Lease struct {
	AccountID      int64           `json:"account_id"`
	AccountName    string          `json:"account_name"`
	Platform       string          `json:"platform"`
	TenantKey      string          `json:"tenant_key"`
	TenantLabel    string          `json:"tenant_label"`
	TenantTrust    string          `json:"tenant_trust"`
	Inflight       int             `json:"inflight"`
	Epoch          int64           `json:"epoch"`
	AcquiredAt     time.Time       `json:"acquired_at"`
	LastActivityAt time.Time       `json:"last_activity_at"`
	IdleExpiresAt  time.Time       `json:"idle_expires_at"`
	Reclaimable    bool            `json:"reclaimable"`
	Tokens         map[string]bool `json:"-"`
}
type LeaseTicket struct {
	AccountID int64
	Epoch     int64
	Token     string
}
type LeasePool struct {
	mu            sync.Mutex
	leases        map[int64]*Lease
	Redis         *redis.Client
	DynamicCap    func(string) int
	DynamicTiming func(string) (time.Duration, time.Duration)
	Config        Config
	Now           func() time.Time
}

func NewLeasePool(c Config, r *redis.Client) *LeasePool {
	return &LeasePool{leases: map[int64]*Lease{}, Config: c, Redis: r, Now: time.Now}
}

// All distributed transitions use the same Redis hash slot. If Redis was
// configured, failures fail closed; independent process-local pools would let
// two replicas hand the same account to different tenants.
const leaseKey = "guard:{leases}:accounts"

var acquireLease = redis.NewScript(`
local now=tonumber(ARGV[1]);local ttl=tonumber(ARGV[2]);local reclaim=tonumber(ARGV[3]);local cap=tonumber(ARGV[4]);local tenant=ARGV[5];local token=ARGV[6];local candidates=cjson.decode(ARGV[7]);local meta=cjson.decode(ARGV[8]);local count=0;local owned=nil;local free=nil;local victim=nil
local pinned={}
for _,raw in ipairs(redis.call('HVALS',KEYS[1])) do local l=cjson.decode(raw);if l.tenant_key==tenant and l.platform==ARGV[11] then count=count+l.inflight;if l.inflight>0 or now-l.last<ttl then pinned[l.platform]=l.account_id end end end
local filtered={};for _,id in ipairs(candidates) do local platform=meta[tostring(id)].platform;if not pinned[platform] or pinned[platform]==id then table.insert(filtered,id) end end;candidates=filtered
if count>=cap then return '' end
for _,id in ipairs(candidates) do
 local raw=redis.call('HGET',KEYS[1],tostring(id));local l=nil;if raw then l=cjson.decode(raw) end
 if l and l.tenant_key==tenant then owned={id,l};break end
 if not l then free=free or {id,nil} elseif l.inflight==0 and now-l.last>=ttl then free=free or {id,l} elseif l.inflight==0 and now-l.last>=reclaim then if not victim or l.last<victim[2].last then victim={id,l} end end
end
local chosen=owned or free or victim;if not chosen then return '' end
local id=chosen[1];local old=chosen[2];local epoch=1;if old then epoch=old.epoch;if old.tenant_key~=tenant then epoch=epoch+1 end end
local l=old;if not l or l.tenant_key~=tenant then l={tenant_key=tenant,epoch=epoch,inflight=0,tokens={},acquired=now,last=now,account_id=id,account_name=meta[tostring(id)].name,platform=meta[tostring(id)].platform,tenant_label=ARGV[9],tenant_trust=ARGV[10]} end
l.tokens[token]=true;l.inflight=l.inflight+1;l.last=now
redis.call('HSET',KEYS[1],tostring(id),cjson.encode(l));return cjson.encode({account_id=id,epoch=epoch,token=token})`)
var releaseLease = redis.NewScript(`local raw=redis.call('HGET',KEYS[1],ARGV[1]);if not raw then return 0 end;local l=cjson.decode(raw);if l.epoch~=tonumber(ARGV[2]) or not l.tokens[ARGV[3]] then return 0 end;l.tokens[ARGV[3]]=nil;l.inflight=math.max(0,l.inflight-1);l.last=tonumber(ARGV[4]);redis.call('HSET',KEYS[1],ARGV[1],cjson.encode(l));return 1`)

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
	platform := "anthropic"
	if len(accounts) > 0 {
		platform = accounts[0].Platform
	}
	for _, a := range accounts {
		if a.Platform != platform {
			return LeaseTicket{}, ErrUnavailable
		}
	}
	now := p.Now()
	idleTTL, reclaimIdle := p.timing(platform)
	if p.Redis != nil {
		ids := []int64{}
		meta := map[string]any{}
		for _, a := range accounts {
			ids = append(ids, a.ID)
			meta[strconv.FormatInt(a.ID, 10)] = map[string]string{"name": a.Name, "platform": a.Platform}
		}
		b, _ := json.Marshal(ids)
		m, _ := json.Marshal(meta)
		out, err := acquireLease.Run(ctx, p.Redis, []string{leaseKey}, now.UnixMilli(), idleTTL.Milliseconds(), reclaimIdle.Milliseconds(), p.tenantCap(platform), t.Key, token, string(b), string(m), t.Label, t.Trust, platform).Text()
		if err != nil {
			return LeaseTicket{}, ErrUnavailable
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
	count := 0
	pinned := map[string]int64{}
	for _, l := range p.leases {
		if l.TenantKey == t.Key && l.Platform == platform {
			count += l.Inflight
			if l.Inflight > 0 || now.Sub(l.LastActivityAt) < idleTTL {
				pinned[l.Platform] = l.AccountID
			}
		}
	}
	if count >= p.tenantCap(platform) {
		return LeaseTicket{}, ErrBusy
	}
	filtered := make([]Account, 0, len(accounts))
	for _, a := range accounts {
		if id := pinned[a.Platform]; id == 0 || id == a.ID {
			filtered = append(filtered, a)
		}
	}
	accounts = filtered
	var owned, free, victim *Lease
	var newAccount *Account
	for i := range accounts {
		a := &accounts[i]
		l := p.leases[a.ID]
		if l != nil && l.TenantKey == t.Key {
			owned = l
			break
		}
		if l == nil {
			if free == nil && newAccount == nil {
				newAccount = a
			}
		} else if l.Inflight == 0 && now.Sub(l.LastActivityAt) >= idleTTL {
			if free == nil {
				free = l
			}
		} else if l.Inflight == 0 && now.Sub(l.LastActivityAt) >= reclaimIdle {
			if victim == nil || l.LastActivityAt.Before(victim.LastActivityAt) {
				victim = l
			}
		}
	}
	l := owned
	if l == nil {
		l = free
	}
	if l == nil && newAccount != nil {
		l = &Lease{AccountID: newAccount.ID, AccountName: newAccount.Name, Platform: newAccount.Platform}
		p.leases[l.AccountID] = l
	}
	if l == nil {
		l = victim
	}
	if l == nil {
		return LeaseTicket{}, ErrBusy
	}
	if l.TenantKey != t.Key {
		l.Epoch++
		l.TenantKey = t.Key
		l.TenantLabel = t.Label
		l.TenantTrust = t.Trust
		l.AcquiredAt = now
		l.Tokens = map[string]bool{}
	}
	l.Tokens[token] = true
	l.Inflight++
	l.LastActivityAt = now
	return LeaseTicket{l.AccountID, l.Epoch, token}, nil
}
func (p *LeasePool) Release(ctx context.Context, t LeaseTicket) error {
	if p.Redis != nil {
		if _, err := releaseLease.Run(ctx, p.Redis, []string{leaseKey}, t.AccountID, t.Epoch, t.Token, p.Now().UnixMilli()).Result(); err != nil {
			return ErrUnavailable
		}
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.leases[t.AccountID]; l != nil && l.Epoch == t.Epoch && l.Tokens[t.Token] {
		delete(l.Tokens, t.Token)
		l.Inflight--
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

// Eligible is advisory scheduling; Acquire is the atomic dispatch fence.
func (p *LeasePool) Eligible(ctx context.Context, t Tenant, id int64) bool {
	leases, err := p.Snapshot(ctx)
	if err != nil {
		return false
	}
	platform := ""
	for _, l := range leases {
		if l.AccountID == id {
			platform = l.Platform
			break
		}
	}
	owned := int64(0)
	for _, l := range leases {
		if l.TenantKey == t.Key && l.Platform == platform {
			owned = l.AccountID
			break
		}
	}
	if owned != 0 {
		return owned == id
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
