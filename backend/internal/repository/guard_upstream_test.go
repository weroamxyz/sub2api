package repository

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

type guardFakeHTTP struct {
	calls int
	body  string
}

func (f *guardFakeHTTP) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	f.calls++
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}
func (f *guardFakeHTTP) DoWithTLS(req *http.Request, p string, id int64, n int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return f.Do(req, p, id, n)
}
func TestGuardHTTPRawTapMarksNoReplayBeforeGatewaySeesEOF(t *testing.T) {
	cfg := guard.DefaultConfig("test")
	cfg.Enabled = true
	cfg.TrustedAPIKeys = map[int64]bool{1: true}
	r := guard.New(cfg, guard.NewStore(nil), nil)
	r.ResolveAccount = func(context.Context, int64) (guard.Account, error) {
		return guard.Account{ID: 1, Platform: "anthropic"}, nil
	}
	s := r.Begin(http.Header{}, []byte(`{"messages":[{"role":"user","content":"question"}]}`), 1, "key", "/v1/messages")
	ctx := guard.WithScope(context.Background(), s)
	body := "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"category\":\"cyber\"}}}\n\n"
	fake := &guardFakeHTTP{body: body}
	upstream := &guardUpstream{next: fake, guard: r}
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://upstream.test/v1/messages", nil)
	req.Header.Set("X-Sub2API-Test", "internal")
	resp, err := upstream.Do(req, "", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if string(got) != body || !guard.NoReplay(ctx) {
		t.Fatal("raw response changed or NoReplay missing")
	}
	if req.Header.Get("X-Sub2API-Test") != "" {
		t.Fatal("reserved header reached transport")
	}
	_, err = upstream.Do(req, "", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 {
		t.Fatal("refused request retransmitted upstream")
	}
}
func TestGuardHTTPConfiguredProxyCannotFallBackToDirect(t *testing.T) {
	cfg := guard.DefaultConfig("test")
	cfg.Enabled = true
	r := guard.New(cfg, guard.NewStore(nil), nil)
	id := int64(7)
	r.ResolveAccount = func(context.Context, int64) (guard.Account, error) {
		return guard.Account{ID: 1, Platform: "anthropic", ProxyID: &id}, nil
	}
	fake := &guardFakeHTTP{}
	upstream := &guardUpstream{next: fake, guard: r}
	req, _ := http.NewRequest("POST", "https://upstream.test", nil)
	_, _ = upstream.Do(req, "", 1, 1)
	if fake.calls != 0 {
		t.Fatal("direct egress occurred")
	}
}
