package http_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

// guarded é uma rota protegida que só responde 204.
func guarded(t *testing.T, err error, got *application.AdminAccessInput, authorization string) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	called := false
	guard := oauthhttp.AdminGuard(slog.New(slog.DiscardHandler), useCase[application.AdminAccessInput, application.AdminAccessOutput](
		func(_ context.Context, in application.AdminAccessInput) (application.AdminAccessOutput, error) {
			*got = in
			return application.AdminAccessOutput{Subject: "portal"}, err
		}))
	handler := guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	r := httptest.NewRequest(http.MethodGet, "/admin/tenants", http.NoBody)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return rec, called
}

func TestAdminGuardLetsAnAdminTokenThrough(t *testing.T) {
	t.Parallel()

	var got application.AdminAccessInput
	rec, called := guarded(t, nil, &got, "Bearer jwt")
	if !called || rec.Code != http.StatusNoContent || got.AccessToken != "jwt" {
		t.Errorf("resposta = %d, rota chamada %v, token %q", rec.Code, called, got.AccessToken)
	}
}

func TestAdminGuardStopsEverythingElse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err       error
		status    int
		code      string
		challenge string
	}{
		{application.ErrInvalidToken, http.StatusUnauthorized, "invalid_token", `Bearer error="invalid_token"`},
		{application.ErrInsufficientScope, http.StatusForbidden, "insufficient_scope", `Bearer error="insufficient_scope", scope="admin:manage"`},
		{errors.New("banco fora"), http.StatusInternalServerError, "internal_error", ""},
	}
	for _, tt := range tests {
		var got application.AdminAccessInput
		rec, called := guarded(t, fmt.Errorf("contexto: %w", tt.err), &got, "")
		if called {
			t.Errorf("%v: a rota foi chamada sem um token da administração", tt.err)
		}
		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		if rec.Header().Get("WWW-Authenticate") != tt.challenge {
			t.Errorf("%v: WWW-Authenticate = %q, quer %q", tt.err, rec.Header().Get("WWW-Authenticate"), tt.challenge)
		}
	}
}
