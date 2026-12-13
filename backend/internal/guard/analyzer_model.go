package guard

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrAnalyzerInvalid = errors.New("invalid analyzer request")
var ErrAnalyzerBusy = errors.New("analyzer already running or daily limit reached")

type AnalyzerConfig struct {
	Enabled               bool      `json:"enabled"`
	BaseURL               string    `json:"base_url"`
	Model                 string    `json:"model"`
	Ciphertext            string    `json:"-"`
	APIKeyMasked          string    `json:"api_key_masked"`
	HasAPIKey             bool      `json:"has_api_key"`
	ScheduleIntervalHours int       `json:"schedule_interval_hours"`
	MinEventsThreshold    int       `json:"min_events_threshold"`
	LookbackHours         int       `json:"lookback_hours"`
	DailyRunLimit         int       `json:"daily_run_limit"`
	MaxInputSamples       int       `json:"max_input_samples"`
	MaxCandidatesPerRun   int       `json:"max_candidates_per_run"`
	TimeoutSeconds        int       `json:"timeout_seconds"`
	Version               int       `json:"version"`
	UpdatedAt             time.Time `json:"updated_at"`
	UpdatedBy             string    `json:"updated_by"`
}

func defaultAnalyzerConfig() AnalyzerConfig {
	return AnalyzerConfig{ScheduleIntervalHours: 24, MinEventsThreshold: 3, LookbackHours: 48, DailyRunLimit: 4, MaxInputSamples: 40, MaxCandidatesPerRun: 5, TimeoutSeconds: 60, Version: 1, UpdatedBy: "system", UpdatedAt: time.Unix(0, 0).UTC()}
}

type AnalysisJob struct {
	ID                 string     `json:"job_id"`
	TriggerMode        string     `json:"trigger_mode"`
	Platform           string     `json:"platform"`
	Status             string     `json:"status"`
	WindowStart        time.Time  `json:"window_start"`
	WindowEnd          time.Time  `json:"window_end"`
	ScannedEvents      int        `json:"scanned_events"`
	SentSamples        int        `json:"sent_samples"`
	CandidatesCreated  int        `json:"candidates_created"`
	CandidatesRejected int        `json:"candidates_rejected"`
	Model              string     `json:"model"`
	PromptVersion      string     `json:"prompt_version"`
	PolicyBaseVersion  int        `json:"policy_base_version"`
	ErrorMessage       string     `json:"error_message"`
	TriggeredBy        string     `json:"triggered_by"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         *time.Time `json:"finished_at"`
	SourceEventIDs     []string   `json:"source_event_ids"`
}
type CandidateValidation struct {
	CompileErrors     []string `json:"compile_errors"`
	BenignCollisions  []string `json:"benign_collisions"`
	BenignCorpusCount int      `json:"benign_corpus_count"`
	SourceRecall      int      `json:"source_recall"`
	HistoricalHits    int      `json:"historical_hits"`
	RejectionReasons  []string `json:"rejection_reasons"`
}
type RuleCandidate struct {
	ID                   string              `json:"candidate_id"`
	JobID                string              `json:"job_id"`
	Platform             string              `json:"platform"`
	Rule                 PolicyRule          `json:"rule_json"`
	Signature            string              `json:"rule_signature"`
	Rationale            string              `json:"rationale"`
	SourceEventIDs       []string            `json:"source_event_ids"`
	SampleExcerpts       []string            `json:"sample_excerpts"`
	Validation           CandidateValidation `json:"validation_report"`
	CanBlock             bool                `json:"can_block"`
	Status               string              `json:"status"`
	Version              int                 `json:"version"`
	PolicyVersionApplied int                 `json:"policy_version_applied"`
	ReviewedBy           string              `json:"reviewed_by"`
	ReviewReason         string              `json:"review_reason"`
	ReviewedAt           *time.Time          `json:"reviewed_at"`
	CreatedAt            time.Time           `json:"created_at"`
}
type analysisSample struct {
	EventID        string `json:"event_id"`
	Platform       string `json:"platform"`
	Category       string `json:"category"`
	ProviderReason string `json:"provider_reason"`
	Text           string `json:"text"`
}

func analyzerConfigValid(c AnalyzerConfig) error {
	if c.ScheduleIntervalHours < 0 || c.ScheduleIntervalHours > 168 || c.MinEventsThreshold < 1 || c.MinEventsThreshold > 1000 || c.LookbackHours < 1 || c.LookbackHours > 72 || c.DailyRunLimit < 1 || c.DailyRunLimit > 48 || c.MaxInputSamples < 5 || c.MaxInputSamples > 100 || c.MaxCandidatesPerRun < 1 || c.MaxCandidatesPerRun > 10 || c.TimeoutSeconds < 10 || c.TimeoutSeconds > 180 || len(c.Model) > 200 || strings.ContainsAny(c.Model, "\r\n") {
		return fmt.Errorf("%w: analyzer limits out of range", ErrAnalyzerInvalid)
	}
	if c.Enabled && (c.BaseURL == "" || strings.TrimSpace(c.Model) == "" || c.Ciphertext == "") {
		return fmt.Errorf("%w: enabled analyzer requires endpoint, model and dedicated key", ErrAnalyzerInvalid)
	}
	return nil
}
func analyzerAEAD(secret []byte) (cipher.AEAD, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("%w: stable server encryption secret requires at least 32 bytes", ErrAnalyzerInvalid)
	}
	key := sha256.Sum256(append([]byte("sub2api/guard/analyzer/api-key/v1\x00"), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func encryptAnalyzerKey(secret []byte, key string) (string, error) {
	if len(key) > 4096 || strings.ContainsAny(key, "\r\n") {
		return "", fmt.Errorf("%w: invalid dedicated key", ErrAnalyzerInvalid)
	}
	aead, err := analyzerAEAD(secret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return "v1:" + base64.RawStdEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(key), []byte("guard_analyzer_config:active"))), nil
}
func decryptAnalyzerKey(secret []byte, value string) (string, error) {
	aead, err := analyzerAEAD(secret)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(value, "v1:") {
		return "", ErrUnavailable
	}
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, "v1:"))
	if err != nil || len(data) < aead.NonceSize() {
		return "", ErrUnavailable
	}
	plain, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte("guard_analyzer_config:active"))
	if err != nil {
		return "", ErrUnavailable
	}
	return string(plain), nil
}

// No transport error or provider body is ever returned: either may reflect credentials.
func analyzerSafeError(err error) string {
	var diagnostic *analyzerDiagnosticError
	if errors.As(err, &diagnostic) {
		return diagnostic.message
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "upstream request timed out"
	case errors.Is(err, context.Canceled):
		return "analysis request canceled"
	case errors.Is(err, ErrAnalyzerInvalid):
		return "analysis input or configuration rejected"
	default:
		return "external analysis failed; check endpoint, model and dedicated credentials"
	}
}
