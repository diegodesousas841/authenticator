package http

import (
	"errors"
	"net/http"
	"strings"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// userinfoPath é o UserInfo Endpoint do issuer (OIDC Core, seção 5.3).
	userinfoPath = "/userinfo"
	// bearerPrefix é o esquema do Authorization com o access token (RFC
	// 6750, seção 2.1).
	bearerPrefix = "Bearer "
)

// userinfoResponse são os claims do usuário. Os de cada scope só aparecem com
// ele.
type userinfoResponse struct {
	Subject       string `json:"sub"`
	Name          string `json:"name,omitempty"`
	UpdatedAt     int64  `json:"updated_at,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
}

func toUserinfoResponse(out application.UserInfoOutput) userinfoResponse {
	body := userinfoResponse{Subject: out.Subject}
	if out.Profile != nil {
		body.Name, body.UpdatedAt = out.Profile.Name, out.Profile.UpdatedAt.Unix()
	}
	if out.Email != nil {
		verified := out.Email.Verified
		body.Email, body.EmailVerified = out.Email.Email, &verified
	}
	return body
}

// UserInfo atende GET e POST /userinfo com o access token no Authorization:
// 200 com os claims, ou o erro do RFC 6750 com o desafio Bearer.
func (h *Handlers) UserInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out, err := h.uc.UserInfo.Execute(r.Context(), application.UserInfoInput{Slug: r.PathValue("slug"), AccessToken: bearerToken(r)})
	if err != nil {
		setBearerChallenge(w, err, domain.ScopeOpenID)
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toUserinfoResponse(out))
}

// setBearerChallenge grava o desafio Bearer do RFC 6750 (seção 3) para err.
// scope é o que faltou ao token num insufficient_scope.
func setBearerChallenge(w http.ResponseWriter, err error, scope string) {
	switch {
	case errors.Is(err, application.ErrInvalidToken):
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	case errors.Is(err, application.ErrInsufficientScope):
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+scope+`"`)
	}
}

// bearerToken lê o access token do Authorization, ou "" se não há um Bearer.
func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if len(header) < len(bearerPrefix) || !strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
		return ""
	}
	return strings.TrimSpace(header[len(bearerPrefix):])
}
