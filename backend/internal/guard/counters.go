package guard

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (r *Runtime) Evaluate(ctx context.Context, s *Scope, platform string) {
	if s == nil || !r.PlatformActive(ctx, platform) {
		return
	}
	s.mu.Lock()
	old := s.evaluatedPlatform
	if old == platform {
		s.mu.Unlock()
		return
	}
	bucket := s.evaluatedBucket
	if bucket == 0 {
		bucket = time.Now().UTC().Truncate(5 * time.Minute).Unix()
		s.evaluatedBucket = bucket
	}
	s.evaluatedPlatform = platform
	s.mu.Unlock()
	field := fmt.Sprintf("%s:%d", platform, s.Tenant.APIKeyID)
	if r.Redis != nil {
		key := fmt.Sprintf("guard:eval:%d", bucket)
		pipe := r.Redis.Pipeline()
		pipe.HIncrBy(ctx, key, field, 1)
		if old != "" {
			pipe.HIncrBy(ctx, key, fmt.Sprintf("%s:%d", old, s.Tenant.APIKeyID), -1)
		}
		pipe.Expire(ctx, key, 32*24*time.Hour)
		if _, e := pipe.Exec(ctx); e != nil {
			r.logError("evaluated counter", e)
		}
		return
	}
	r.mu.Lock()
	r.evals[fmt.Sprintf("%d:%s", bucket, field)]++
	if old != "" {
		r.evals[fmt.Sprintf("%d:%s:%d", bucket, old, s.Tenant.APIKeyID)]--
	}
	for key := range r.evals {
		parts := strings.SplitN(key, ":", 2)
		ts, _ := strconv.ParseInt(parts[0], 10, 64)
		if ts < time.Now().Add(-32*24*time.Hour).Unix() {
			delete(r.evals, key)
		}
	}
	r.mu.Unlock()
}
func (r *Runtime) evaluated(ctx context.Context, f Filter) (int64, error) {
	var total int64
	if r.Redis != nil {
		pipe := r.Redis.Pipeline()
		type command struct {
			ts     int64
			result interface {
				Result() (map[string]string, error)
			}
		}
		commands := []command{}
		for b := f.Start.UTC().Truncate(5 * time.Minute); b.Before(f.End); b = b.Add(5 * time.Minute) {
			commands = append(commands, command{b.Unix(), pipe.HGetAll(ctx, fmt.Sprintf("guard:eval:%d", b.Unix()))})
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return 0, err
		}
		for _, c := range commands {
			rows, err := c.result.Result()
			if err != nil {
				return 0, err
			}
			for field, raw := range rows {
				parts := strings.SplitN(field, ":", 2)
				if len(parts) < 2 {
					continue
				}
				id, _ := strconv.ParseInt(parts[1], 10, 64)
				if (f.Platform == "" || f.Platform == parts[0]) && (f.APIKeyID == 0 || f.APIKeyID == id) {
					n, _ := strconv.ParseInt(raw, 10, 64)
					total += n
				}
			}
		}
		return total, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, n := range r.evals {
		p := strings.SplitN(key, ":", 3)
		if len(p) != 3 {
			continue
		}
		ts, _ := strconv.ParseInt(p[0], 10, 64)
		id, _ := strconv.ParseInt(p[2], 10, 64)
		if ts >= f.Start.Truncate(5*time.Minute).Unix() && ts < f.End.Unix() && (f.Platform == "" || f.Platform == p[1]) && (f.APIKeyID == 0 || f.APIKeyID == id) {
			total += n
		}
	}
	return total, nil
}
