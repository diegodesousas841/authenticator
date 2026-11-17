package http_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	oauthhttp "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/http"
)

func serveUserInfo(uc oauthhttp.UseCases, method, authorization string) *httptest.ResponseRecorder {
	router := chi.NewRouter()
	router.Mount(oauthhttp.IssuerPrefix, oauthhttp.IssuerRoutes(oauthhttp.NewHandlers(slog.New(slog.DiscardHandler), uc)))
	r := httptest.NewRequest(method, "/t/acme/userinfo", http.NoBody)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

func answeringUserInfo(t *testing.T, got *application.UserInfoInput, out application.UserInfoOutput, err error) oauthhttp.UseCases {
	t.Helper()
	uc := unexpectedUseCases(t)
	uc.UserInfo = useCase[application.UserInfoInput, application.UserInfoOutput](
		func(_ context.Context, in application.UserInfoInput) (application.UserInfoOutput, error) {
			*got = in
			return out, err
		})
	return uc
}

func TestUserInfoAnswersTheClaimsOnGetAndPost(t *testing.T) {
	t.Parallel()

	updated := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	out := application.UserInfoOutput{
		Subject: "ana", Profile: &application.ProfileClaims{Name: "Ana", UpdatedAt: updated},
		Email: &application.EmailClaims{Email: "ana@acme.com"},
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var got application.UserInfoInput
		rec := serveUserInfo(answeringUserInfo(t, &got, out, nil), method, "bearer jwt")
		assertResponse(t, rec, http.StatusOK,
			`{"sub":"ana","name":"Ana","updated_at":1794916800,"email":"ana@acme.com","email_verified":false}`)
		if got != (application.UserInfoInput{Slug: "acme", AccessToken: "jwt"}) {
			t.Errorf("%s: pedido = %+v", method, got)
		}
	}
}

func TestUserInfoWithOnlyOpenIDAnswersTheSubject(t *testing.T) {
	t.Parallel()

	var got application.UserInfoInput
	rec := serveUserInfo(answeringUserInfo(t, &got, application.UserInfoOutput{Subject: "ana"}, nil), http.MethodGet, "Bearer jwt")
	assertResponse(t, rec, http.StatusOK, `{"sub":"ana"}`)
}

func TestUserInfoChallengesWithBearer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		authorization string
		err           error
		status        int
		code          string
		challenge     string
	}{
		{"", application.ErrInvalidToken, http.StatusUnauthorized, "invalid_token", `Bearer error="invalid_token"`},
		{"Basic eA==", application.ErrInvalidToken, http.StatusUnauthorized, "invalid_token", `Bearer error="invalid_token"`},
		{"Bearer jwt", application.ErrInsufficientScope, http.StatusForbidden, "insufficient_scope", `Bearer error="insufficient_scope", scope="openid"`},
	}
	for _, tt := range tests {
		var got application.UserInfoInput
		rec := serveUserInfo(answeringUserInfo(t, &got, application.UserInfoOutput{}, fmt.Errorf("contexto: %w", tt.err)), http.MethodGet, tt.authorization)
		assertResponse(t, rec, tt.status, `{"error":"`+tt.code+`"}`)
		if rec.Header().Get("WWW-Authenticate") != tt.challenge {
			t.Errorf("%q: WWW-Authenticate = %q, quer %q", tt.authorization, rec.Header().Get("WWW-Authenticate"), tt.challenge)
		}
		if tt.authorization != "Bearer jwt" && got.AccessToken != "" {
			t.Errorf("%q: token lido = %q, quer vazio", tt.authorization, got.AccessToken)
		}
	}
}
