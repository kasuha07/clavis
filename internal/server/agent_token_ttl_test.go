package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dumhouse/clavis/internal/config"
)

func TestAgentIdentityTokenTTLPolicy(t *testing.T) {
	f := newFixtureConfig(t, func(cfg *config.Config) {
		cfg.Agent.Token.DefaultTTL = config.Duration(48 * time.Hour)
		cfg.Agent.Token.MaxTTL = config.Duration(30 * 24 * time.Hour)
	})
	owner, _ := f.setup(t)

	created := owner.request(http.MethodPost, "/api/v1/orgs/acme/identities", map[string]any{
		"name": "headless-default", "type": "agent",
		"project": "web-app", "environment": "dev",
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("create default agent = %d body=%s", created.Code, created.Body)
	}
	defaultAgent := decode[struct {
		Identity struct {
			ID string `json:"id"`
		} `json:"identity"`
	}](t, created)
	tokens, err := f.st.ListTokensForIdentity(context.Background(), defaultAgent.Identity.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ExpiresAt == nil {
		t.Fatalf("list default agent tokens: %v (%d)", err, len(tokens))
	}
	if d := time.Until(*tokens[0].ExpiresAt); d < 47*time.Hour || d > 49*time.Hour {
		t.Fatalf("default agent token expires in %v, want about 48h", d)
	}

	maxAgent := owner.request(http.MethodPost, "/api/v1/orgs/acme/identities", map[string]any{
		"name": "headless-max", "type": "agent",
		"project": "web-app", "environment": "dev", "expires_in_days": 30,
	})
	if maxAgent.Code != http.StatusCreated {
		t.Fatalf("create max-lifetime agent = %d body=%s", maxAgent.Code, maxAgent.Body)
	}
	tooLong := owner.request(http.MethodPost, "/api/v1/orgs/acme/identities", map[string]any{
		"name": "headless-too-long", "type": "agent",
		"project": "web-app", "environment": "dev", "expires_in_days": 31,
	})
	if tooLong.Code != http.StatusUnprocessableEntity {
		t.Fatalf("create over-limit agent = %d body=%s, want 422", tooLong.Code, tooLong.Body)
	}

	rotatable := owner.request(http.MethodPost, "/api/v1/orgs/acme/identities", map[string]any{
		"name": "headless-rotate", "type": "agent",
		"project": "web-app", "environment": "dev", "expires_in_days": 7,
	})
	if rotatable.Code != http.StatusCreated {
		t.Fatalf("create rotatable agent = %d body=%s", rotatable.Code, rotatable.Body)
	}
	agent := decode[struct {
		Identity struct {
			ID string `json:"id"`
		} `json:"identity"`
		Token string `json:"token"`
	}](t, rotatable)
	rotate := owner.requestHeaders(http.MethodPost,
		"/api/v1/orgs/acme/identities/"+agent.Identity.ID+"/tokens",
		map[string]int{"expires_in_days": 31},
		map[string]string{"X-Clavis-Reauth": owner.reauth("correct horse battery staple")})
	if rotate.Code != http.StatusUnprocessableEntity {
		t.Fatalf("over-limit rotation = %d body=%s, want 422", rotate.Code, rotate.Body)
	}

	// A rejected over-limit rotation must not revoke the currently valid token.
	req := httptest.NewRequest(http.MethodGet,
		"/api/v1/orgs/acme/projects/web-app/environments/dev/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+agent.Token)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("old token after rejected rotation = %d body=%s", rec.Code, rec.Body)
	}
}
