// Package guard contains tenant-scoped gateway policy enforcement. It does
// not depend on the gateway service or repository packages.
package guard

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Enabled                                                         bool
	Secret                                                          []byte
	TrustedAPIKeys                                                  map[int64]bool
	IdleTTL, ReclaimIdle, WaitTimeout, Window, DenyTTL, EvidenceTTL time.Duration
	TenantCap, BurstLimit, BurstRPM                                 int
}

func DefaultConfig(secret string) Config {
	c := Config{Enabled: guardEnv("ENABLED") != "false", Secret: []byte(secret), TrustedAPIKeys: map[int64]bool{}, IdleTTL: 30 * time.Minute, ReclaimIdle: 3 * time.Minute, WaitTimeout: 2 * time.Second, Window: 10 * time.Minute, DenyTTL: 30 * time.Minute, EvidenceTTL: 72 * time.Hour, TenantCap: 2, BurstLimit: 60, BurstRPM: 30}
	for _, s := range strings.Split(guardEnv("TRUSTED_API_KEY_IDS"), ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			c.TrustedAPIKeys[id] = true
		}
	}
	if dedicated := guardEnv("HMAC_SECRET"); dedicated != "" {
		c.Secret = []byte(dedicated)
	}
	c.IdleTTL = envDuration("IDLE_TTL_SECONDS", c.IdleTTL)
	c.ReclaimIdle = envDuration("RECLAIM_IDLE_SECONDS", c.ReclaimIdle)
	c.WaitTimeout = envDuration("WAIT_SECONDS", c.WaitTimeout)
	if n, e := strconv.Atoi(guardEnv("TENANT_CAP")); e == nil && n > 0 {
		c.TenantCap = n
	}
	return c
}
func envDuration(key string, fallback time.Duration) time.Duration {
	if n, e := strconv.Atoi(guardEnv(key)); e == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return fallback
}

func guardEnv(key string) string {
	if v, ok := os.LookupEnv("GUARD_" + key); ok {
		return v
	}
	return os.Getenv("ROAMGUARD_" + key)
}
