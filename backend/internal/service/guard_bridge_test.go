package service

import (
	"context"
	"testing"
)

func TestGuardPlatformResolverSingleAndComposite(t *testing.T) {
	ctx := context.Background()
	id := int64(1)
	for _, platform := range []string{"anthropic", "openai", "antigravity"} {
		repo := &genericPoolTestGroupRepo{group: &Group{Platform: platform}}
		if got := GuardPlatformResolver(repo, nil)(ctx, &id, "alias", "anthropic", "/v1/messages"); got != platform {
			t.Fatal(got)
		}
	}
	composite := &genericPoolTestGroupRepo{group: &Group{Platform: "composite"}}
	routes := compositeRouteRepoStub{routes: []CompositeModelRoute{{GroupID: 1, PublicModel: "my-alias", TargetPlatform: "antigravity", MatchType: "exact", Endpoint: "any", Enabled: true}}}
	if got := GuardPlatformResolver(composite, routes)(ctx, &id, "my-alias", "anthropic", "/v1/messages"); got != "antigravity" {
		t.Fatal(got)
	}
	if got := GuardPlatformResolver(composite, nil)(ctx, &id, "unknown-private-alias", "anthropic", "/v1/messages"); got != "" {
		t.Fatal("ambiguous model was guessed", got)
	}
	if got := GuardPlatformResolver(nil, nil)(ctx, nil, "gemini-2.5-pro", "gemini", "/v1beta/models/gemini-2.5-pro:generateContent"); got != "antigravity" {
		t.Fatal(got)
	}
}
