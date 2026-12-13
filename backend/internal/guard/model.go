package guard

import "time"

type AccountAvailability struct {
	Global, Model bool
}

type Account struct {
	Availability        *AccountAvailability
	Concurrency         int
	ID                  int64
	Name, Platform      string
	ProxyID             *int64
	ProxyName, ProxyURL string
}
type Event struct {
	ID                string    `json:"event_id"`
	OccurredAt        time.Time `json:"occurred_at"`
	LogicalRequestID  string    `json:"logical_request_id"`
	ProviderRequestID string    `json:"provider_request_id"`
	Platform          string    `json:"platform"`
	InboundProtocol   string    `json:"inbound_protocol"`
	RequestPath       string    `json:"request_path"`
	Model             string    `json:"model"`
	Tenant
	AccountID          int64          `json:"account_id"`
	AccountName        string         `json:"account_name"`
	ProxyID            *int64         `json:"proxy_id"`
	ProxyName          string         `json:"proxy_name"`
	EgressMode         string         `json:"egress_mode"`
	Stage              string         `json:"stage"`
	SignalSource       string         `json:"signal_source"`
	Category           string         `json:"category"`
	ProviderReason     string         `json:"provider_reason"`
	Severity           string         `json:"severity"`
	Decision           string         `json:"decision"`
	ActionStatus       string         `json:"action_status"`
	HTTPStatusUpstream int            `json:"http_status_upstream"`
	HTTPStatusClient   int            `json:"http_status_client"`
	StopReason         string         `json:"stop_reason"`
	Summary            string         `json:"summary"`
	EvidenceStatus     string         `json:"evidence_status"`
	DenyID             string         `json:"deny_id"`
	TaintID            string         `json:"taint_id"`
	QuarantineID       string         `json:"quarantine_id"`
	ParentEventID      *string        `json:"parent_event_id"`
	RuleIDs            []string       `json:"rule_ids"`
	NoReplay           bool           `json:"no_replay"`
	EffectiveUntil     *time.Time     `json:"effective_until"`
	Threshold          Threshold      `json:"-"`
	Evidence           map[string]any `json:"-"`
	EvidenceExpiresAt  time.Time      `json:"-"`
}
type Threshold struct {
	WindowSeconds int `json:"window_seconds"`
	ObservedCount int `json:"observed_count"`
	Limit         int `json:"limit"`
}
type Control struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Tenant
	AccountID     int64      `json:"account_id"`
	AccountName   string     `json:"account_name"`
	Platform      string     `json:"platform"`
	Category      string     `json:"category"`
	ReasonCode    string     `json:"reason_code"`
	Reason        string     `json:"reason"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at"`
	Version       int        `json:"version"`
	SourceEventID string     `json:"source_event_id"`
	Lineage       []string   `json:"-"`
}
type Filter struct {
	Start, End                                                         time.Time
	Platform, Stage, Category, Decision, TenantKey, RequestID, Keyword string
	APIKeyID, AccountID                                                int64
	Page, PageSize                                                     int
}
type Signal struct {
	Category, Reason, Explanation, StopReason, FinishReason string
	Terminal                                                bool
	Details, Error                                          any
}
