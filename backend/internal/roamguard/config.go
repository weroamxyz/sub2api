// Package roamguard contains tenant-scoped gateway policy enforcement. It does
// not depend on the gateway service or repository packages.
package roamguard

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
	c := Config{Enabled: os.Getenv("ROAMGUARD_ENABLED") != "false", Secret: []byte(secret), TrustedAPIKeys: map[int64]bool{}, IdleTTL: 30 * time.Minute, ReclaimIdle: 3 * time.Minute, WaitTimeout: 2 * time.Second, Window: 10 * time.Minute, DenyTTL: 30 * time.Minute, EvidenceTTL: 72 * time.Hour, TenantCap: 2, BurstLimit: 60, BurstRPM: 30}
	for _, s := range strings.Split(os.Getenv("ROAMGUARD_TRUSTED_API_KEY_IDS"), ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			c.TrustedAPIKeys[id] = true
		}
	}
	if dedicated := os.Getenv("ROAMGUARD_HMAC_SECRET"); dedicated != "" {
		c.Secret = []byte(dedicated)
	}
	c.IdleTTL = envDuration("ROAMGUARD_IDLE_TTL_SECONDS", c.IdleTTL)
	c.ReclaimIdle = envDuration("ROAMGUARD_RECLAIM_IDLE_SECONDS", c.ReclaimIdle)
	c.WaitTimeout = envDuration("ROAMGUARD_WAIT_SECONDS", c.WaitTimeout)
	if n, e := strconv.Atoi(os.Getenv("ROAMGUARD_TENANT_CAP")); e == nil && n > 0 {
		c.TenantCap = n
	}
	return c
}
func envDuration(key string, fallback time.Duration) time.Duration {
	if n, e := strconv.Atoi(os.Getenv(key)); e == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return fallback
}
