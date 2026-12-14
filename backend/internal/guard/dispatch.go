package guard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"
)

// Dispatch fences all account traffic, including callers which bypass the
// normal account-concurrency service. The release function is idempotent.
func (r *Runtime) Dispatch(ctx context.Context, a Account) (func(), error) {
	if !r.PlatformActive(ctx, a.Platform) || FromContext(ctx) == nil {
		if s := FromContext(ctx); s != nil {
			s.setPlatform(a.Platform)
		}
		return func() {}, nil
	}
	s := FromContext(ctx)
	r.Evaluate(ctx, s, a.Platform)
	if err := r.PrecheckForPlatform(ctx, a.Platform); err != nil {
		return nil, err
	}
	if s.noReplay.Load() {
		return nil, &DeniedError{"no_replay", 400, 0}
	}
	blocked, err := r.AccountQuarantined(ctx, a.ID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if blocked {
		s.noReplay.Store(true)
		return nil, &DeniedError{"account_quarantined", 503, 30}
	}
	if !r.ExclusiveLeaseActive(ctx, a.Platform) {
		available, err := r.accountSchedulable(ctx, a, s.Model)
		s.busy.Store(false)
		if err != nil {
			return nil, err
		}
		if !available {
			return nil, &DeniedError{"account_unavailable", 503, 5}
		}
		return func() {}, nil
	}
	ticket, err := r.Leases.Acquire(ctx, s.Tenant, []Account{a})
	if err != nil {
		s.busy.Store(errors.Is(err, ErrBusy))
		return nil, err
	}
	s.busy.Store(false)
	var once sync.Once
	return TrackRelease(ctx, func() {
		once.Do(func() {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := r.Leases.Release(releaseCtx, ticket); e != nil {
				r.logError("lease release", e)
			}
		})
	}), nil
}
func (r *Runtime) TrySlot(ctx context.Context, id int64) (func(), bool, error) {
	if !r.GlobalActive(ctx) || FromContext(ctx) == nil || r.ResolveAccount == nil {
		return func() {}, true, nil
	}
	s := FromContext(ctx)
	s.setSkipped(id, false)
	var a Account
	var err error
	found := false
	if candidates, ok := EligibleCandidates(ctx); ok {
		for _, candidate := range candidates {
			if candidate.ID == id {
				a = candidate
				found = true
				break
			}
		}
	}
	if !found {
		a, err = r.ResolveAccount(ctx, id)
	}
	if errors.Is(err, ErrAccountUnavailable) {
		s.setSkipped(id, true)
		return nil, false, nil
	}
	if err != nil {
		s.busy.Store(false)
		return nil, false, ErrUnavailable
	}
	if !r.PlatformActive(ctx, a.Platform) {
		s.setPlatform(a.Platform)
		return func() {}, true, nil
	}
	r.Evaluate(ctx, s, a.Platform)
	if err := r.PrecheckForPlatform(ctx, a.Platform); err != nil {
		s.busy.Store(false)
		return nil, false, err
	}
	if s.noReplay.Load() {
		s.busy.Store(false)
		return nil, false, &DeniedError{"no_replay", 400, 0}
	}
	if !r.ExclusiveLeaseActive(ctx, a.Platform) {
		s.busy.Store(false)
		blocked, err := r.AccountQuarantined(ctx, id)
		if err != nil {
			return nil, false, ErrUnavailable
		}
		if blocked {
			s.setSkipped(id, true)
			return nil, false, nil
		}
		available, err := r.accountSchedulable(ctx, a, s.Model)
		if err != nil {
			return nil, false, err
		}
		if !available {
			s.setSkipped(id, true)
			return nil, false, nil
		}
		s.mu.Lock()
		s.active[id]++
		s.mu.Unlock()
		var once sync.Once
		return TrackRelease(ctx, func() {
			once.Do(func() {
				s.mu.Lock()
				s.active[id]--
				s.mu.Unlock()
			})
		}), true, nil
	}
	admission, err := r.leaseAdmission(ctx, s.Tenant, []Account{a})
	if err != nil {
		s.busy.Store(false)
		return nil, false, err
	}
	if admission.Ignore[strconv.FormatInt(id, 10)] {
		s.setSkipped(id, true)
		return nil, false, nil
	}
	ctx = context.WithValue(ctx, leaseAdmissionKey{}, admission)
	token := newID()
	ticket, err := r.Leases.try(ctx, s.Tenant, []Account{a}, token)
	if errors.Is(err, ErrBusy) {
		s.mu.Lock()
		if s.waitUntil.IsZero() {
			s.waitUntil = time.Now().Add(r.Config.WaitTimeout)
		}
		until := s.waitUntil
		s.mu.Unlock()
		for errors.Is(err, ErrBusy) && time.Now().Before(until) {
			timer := time.NewTimer(25 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, false, ctx.Err()
			case <-timer.C:
			}
			ticket, err = r.Leases.try(ctx, s.Tenant, []Account{a}, token)
		}
	}
	if errors.Is(err, ErrBusy) || errors.Is(err, errSkipCandidate) {
		s.setSkipped(id, errors.Is(err, errSkipCandidate))
		s.busy.Store(true)
		return nil, false, nil
	}
	if err != nil {
		s.busy.Store(false)
		return nil, false, err
	}
	s.busy.Store(false)
	s.mu.Lock()
	s.active[id]++
	s.mu.Unlock()
	var once sync.Once
	return TrackRelease(ctx, func() {
		once.Do(func() {
			s.mu.Lock()
			s.active[id]--
			s.mu.Unlock()
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := r.Leases.Release(releaseCtx, ticket); e != nil {
				r.logError("lease release", e)
			}
		})
	}), true, nil
}
func (r *Runtime) BeforeHTTP(ctx context.Context, a Account, proxyURL string) (func(), error) {
	if !r.PlatformActive(ctx, a.Platform) {
		if s := FromContext(ctx); s != nil {
			s.setPlatform(a.Platform)
		}
		return func() {}, nil
	}
	if s := FromContext(ctx); s != nil {
		s.setPlatform(a.Platform)
	}
	if err := ValidateProxy(a.ProxyID != nil, proxyURL); err != nil {
		if s := FromContext(ctx); s != nil {
			s.noReplay.Store(true)
		}
		return nil, err
	}
	if r == nil || !r.Config.Enabled {
		return func() {}, nil
	}
	s := FromContext(ctx)
	if s != nil {
		r.Evaluate(ctx, s, a.Platform)
		if err := r.PrecheckForPlatform(ctx, a.Platform); err != nil {
			return nil, err
		}
	}
	if s != nil && s.noReplay.Load() {
		return nil, &DeniedError{"no_replay", 400, 0}
	}
	blocked, err := r.AccountQuarantined(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, &DeniedError{"account_quarantined", 503, 30}
	}
	if s == nil {
		return func() {}, nil
	}
	s.mu.Lock()
	active := s.active[a.ID] > 0
	s.mu.Unlock()
	if active {
		return func() {}, nil
	}
	return r.Dispatch(ctx, a)
}
func Busy(ctx context.Context) bool {
	s := FromContext(ctx)
	return s != nil && s.runtime.ExclusiveLeaseActive(ctx, s.platform()) && s.busy.Load()
}
func (r *Runtime) LeaseBlocked(ctx context.Context, err error, accounts ...Account) {
	s := FromContext(ctx)
	if s == nil {
		return
	}
	platform := s.platform()
	if len(accounts) > 0 {
		platform = accounts[0].Platform
	}
	if !r.PlatformActive(ctx, platform) {
		return
	}
	category := "guard_unavailable"
	stage := "egress"
	status := 503
	decision := "block_request"
	var denied *DeniedError
	if errors.Is(err, ErrBusy) {
		category = "lease_busy"
		stage = "lease"
		status = 429
		decision = "throttle"
	} else if errors.As(err, &denied) {
		if denied.Category == "no_replay" {
			return
		}
		category = denied.Category
		status = denied.Status
	}
	s.noReplay.Store(true)
	s.mu.Lock()
	key := "dispatch:" + category
	if s.seen[key] {
		s.mu.Unlock()
		return
	}
	s.seen[key] = true
	s.mu.Unlock()
	var a Account
	if len(accounts) > 0 {
		a = accounts[0]
	}
	e, _ := r.record(ctx, s, a, Signal{Category: category, Reason: fmt.Sprint(err)}, stage, category, decision, status, nil)
	e.HTTPStatusUpstream = 0
	e.HTTPStatusClient = status
	if e2 := r.Store.SaveEvent(ctx, e); e2 != nil {
		r.logError("dispatch event", e2)
	}
}

// Availability metadata comes from the scheduler's loaded records. Only owned
// leases absent from that pool require a bounded batch lookup.
func (r *Runtime) leaseAdmission(ctx context.Context, t Tenant, selected []Account) (leaseAdmission, error) {
	out := leaseAdmission{OwnedCapacities: map[string]int{}, PoolCandidates: map[string]int{}, Ignore: map[string]bool{}, Expire: map[string]bool{}}
	if len(selected) == 0 {
		return out, nil
	}
	platform := selected[0].Platform
	s := FromContext(ctx)
	model := ""
	if s != nil {
		model = s.Model
	}
	candidates, supplied := EligibleCandidates(ctx)
	if !supplied {
		candidates = selected
		if r.PoolCandidates != nil {
			var err error
			var groupID *int64
			if s != nil {
				groupID = s.GroupID
			}
			candidates, err = r.PoolCandidates(ctx, platform, groupID, model)
			if err != nil {
				return out, ErrUnavailable
			}
		}
	}
	loaded := map[int64]Account{}
	if s != nil {
		s.mu.Lock()
		for _, a := range s.accountMetadata {
			if a.Platform == platform {
				loaded[a.ID] = a
			}
		}
		s.mu.Unlock()
	}
	for _, a := range candidates {
		if a.Platform == platform {
			loaded[a.ID] = a
			out.PoolCandidates[strconv.FormatInt(a.ID, 10)] = a.Concurrency
		}
	}
	for _, a := range selected {
		loaded[a.ID] = a
		out.PoolCandidates[strconv.FormatInt(a.ID, 10)] = a.Concurrency
	}
	leases, err := r.Leases.Snapshot(ctx)
	if err != nil {
		return out, ErrUnavailable
	}
	quarantines, err := r.Store.Controls(ctx, "quarantine")
	if err != nil {
		return out, ErrUnavailable
	}
	for _, q := range quarantines {
		key := strconv.FormatInt(q.AccountID, 10)
		out.Ignore[key] = true
		out.Expire[key] = true
	}
	// Resolve unknown entries of multi-lease owners before reclaim ranking.
	// Deleted or disabled entries must not make a sole healthy primary look surplus.
	missing := []int64{}
	ownerCounts := map[string]int{}
	for _, l := range leases {
		if l.Platform == platform {
			ownerCounts[l.TenantKey]++
		}
	}
	for _, l := range leases {
		if l.Platform == platform && (l.TenantKey == t.Key || ownerCounts[l.TenantKey] > 1) {
			if supplied && l.TenantKey == t.Key {
				key := strconv.FormatInt(l.AccountID, 10)
				if _, ok := out.PoolCandidates[key]; !ok {
					out.Ignore[key] = true
				}
			}
			if _, ok := loaded[l.AccountID]; !ok {
				missing = append(missing, l.AccountID)
			}
		}
	}
	if len(missing) > 0 && r.ResolveAccounts != nil {
		rows, e := r.ResolveAccounts(ctx, missing, model)
		if e != nil {
			return out, ErrUnavailable
		}
		for _, a := range rows {
			loaded[a.ID] = a
		}
		for _, id := range missing {
			if _, ok := loaded[id]; !ok {
				key := strconv.FormatInt(id, 10)
				out.Ignore[key] = true
				out.Expire[key] = true
			}
		}
	} else {
		for _, id := range missing {
			if r.ResolveAccount == nil {
				return out, ErrUnavailable
			}
			a, e := r.ResolveAccount(ctx, id)
			if errors.Is(e, ErrAccountUnavailable) {
				key := strconv.FormatInt(id, 10)
				out.Ignore[key] = true
				out.Expire[key] = true
				continue
			}
			if e != nil {
				return out, ErrUnavailable
			}
			loaded[id] = a
		}
	}
	for id, a := range loaded {
		key := strconv.FormatInt(id, 10)
		global, modelOK := true, true
		if a.Availability != nil {
			global, modelOK = a.Availability.Global, a.Availability.Model
		} else {
			if r.AccountSchedulable != nil {
				global, err = r.AccountSchedulable(ctx, id)
				if err != nil {
					return out, ErrUnavailable
				}
			}
			if r.AccountSchedulableForModel != nil {
				modelOK, err = r.AccountSchedulableForModel(ctx, id, model)
				if err != nil {
					return out, ErrUnavailable
				}
			}
		}
		out.OwnedCapacities[key] = a.Concurrency
		if !global || !modelOK {
			out.Ignore[key] = true
		}
		if !global {
			out.Expire[key] = true
		}
		if out.Ignore[key] {
			delete(out.PoolCandidates, key)
		}
	}
	return out, nil
}

// TrackRelease binds acquired resources to the entire ingress scope, rather
// than an account-wait timeout context which expires before forwarding begins.
func TrackRelease(ctx context.Context, release func()) func() {
	s := FromContext(ctx)
	if s == nil || release == nil {
		return release
	}
	id := newID()
	var once sync.Once
	tracked := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.releases, id)
			s.mu.Unlock()
			release()
		})
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		tracked()
		return tracked
	}
	if s.releases == nil {
		s.releases = map[string]func(){}
	}
	s.releases[id] = tracked
	s.mu.Unlock()
	return tracked
}

// ReleaseRequest covers early returns and panic unwinding after any successful
// slot acquisition. Existing explicit releases remain idempotent.
func ReleaseRequest(ctx context.Context) {
	s := FromContext(ctx)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	releases := s.releases
	s.releases = nil
	s.mu.Unlock()
	for _, release := range releases {
		func() {
			defer func() {
				if recover() != nil {
					slog.Error("guard request resource cleanup panic")
				}
			}()
			release()
		}()
	}
}

// accountSchedulable checks loaded scheduler metadata first and fails closed on
// fallback lookup errors. Shared mode must not bypass disabled or throttled accounts.
func (r *Runtime) accountSchedulable(ctx context.Context, a Account, model string) (bool, error) {
	if a.Availability != nil {
		return a.Availability.Global && a.Availability.Model, nil
	}
	if r.AccountSchedulable != nil {
		ok, err := r.AccountSchedulable(ctx, a.ID)
		if err != nil {
			return false, ErrUnavailable
		}
		if !ok {
			return false, nil
		}
	}
	if r.AccountSchedulableForModel != nil {
		ok, err := r.AccountSchedulableForModel(ctx, a.ID, model)
		if err != nil {
			return false, ErrUnavailable
		}
		return ok, nil
	}
	return true, nil
}
