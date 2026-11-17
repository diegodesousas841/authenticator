package http

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// formContentType é o único corpo que o /token aceita (RFC 6749, seção
	// 3.2).
	formContentType = "application/x-www-form-urlencoded"
	// maxTokenBodyBytes limita o formulário do /token, que é sempre pequeno.
	maxTokenBodyBytes = 16 << 10
	// resourceParam é o único parâmetro que pode se repetir (RFC 8707).
	resourceParam = "resource"
	// basicChallenge é o WWW-Authenticate de um Basic recusado (RFC 6749,
	// seção 5.2).
	basicChallenge = `Basic realm="token", charset="UTF-8"`
)

// tokenAuthMethods são as formas de autenticar o client no /token (veja ADR
// 0007), na ordem em que o discovery as anuncia.
// O none é o client public do authorization_code, que só traz o client_id.
var tokenAuthMethods = []string{"client_secret_basic", "client_secret_post", "none"}

// grantHandler emite o token de um grant a partir do formulário já lido.
type grantHandler func(w http.ResponseWriter, r *http.Request, form url.Values, credentials presentedCredentials)

// presentedCredentials são as credenciais do client e a forma como vieram.
type presentedCredentials struct {
	application.ClientCredentials
	// basic diz se vieram no Authorization, o que obriga o 401 a trazer o
	// desafio Basic.
	basic bool
}

// grants liga cada grant_type ao handler que o emite. Um grant novo é uma
// entrada nova.
func (h *Handlers) grants() map[domain.GrantType]grantHandler {
	return map[domain.GrantType]grantHandler{
		domain.GrantClientCredentials: h.clientCredentials,
		domain.GrantAuthorizationCode: h.authorizationCode,
		domain.GrantRefreshToken:      h.refreshToken,
	}
}

// Token atende POST /token: 200 com o access token, ou o erro do RFC 6749.
// Nenhuma resposta fica em cache, porque carregam tokens.
func (h *Handlers) Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	form, err := readTokenForm(w, r)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	credentials, err := readCredentials(r, form)
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	grant, err := domain.ParseGrantType(form.Get("grant_type"))
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	issue, ok := h.grants()[grant]
	if !ok {
		h.respond.Error(w, r, fmt.Errorf("%w: %s sem handler no /token", domain.ErrUnsupportedGrantType, grant))
		return
	}
	issue(w, r, form, credentials)
}

// clientCredentials emite o token de um client em nome dele mesmo.
func (h *Handlers) clientCredentials(w http.ResponseWriter, r *http.Request, form url.Values, credentials presentedCredentials) {
	out, err := h.uc.IssueClientCredentialsToken.Execute(r.Context(), application.ClientCredentialsInput{
		Slug:        r.PathValue("slug"),
		Credentials: credentials.ClientCredentials,
		Scope:       form.Get("scope"),
		Resources:   form[resourceParam],
	})
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toTokenResponse(out))
}

// authorizationCode troca o código do /authorize pelo token do usuário.
func (h *Handlers) authorizationCode(w http.ResponseWriter, r *http.Request, form url.Values, credentials presentedCredentials) {
	out, err := h.uc.RedeemAuthorizationCode.Execute(r.Context(), application.AuthorizationCodeInput{
		Slug:         r.PathValue("slug"),
		Credentials:  credentials.ClientCredentials,
		Code:         form.Get("code"),
		RedirectURI:  form.Get("redirect_uri"),
		CodeVerifier: form.Get("code_verifier"),
	})
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toTokenResponse(out))
}

// refreshToken troca o refresh pelo próximo access token e pelo próximo
// refresh da família.
func (h *Handlers) refreshToken(w http.ResponseWriter, r *http.Request, form url.Values, credentials presentedCredentials) {
	out, err := h.uc.RefreshAccessToken.Execute(r.Context(), application.RefreshTokenInput{
		Slug:         r.PathValue("slug"),
		Credentials:  credentials.ClientCredentials,
		RefreshToken: form.Get("refresh_token"),
		Scope:        form.Get("scope"),
		Resources:    form[resourceParam],
	})
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toTokenResponse(out))
}

// tokenError responde err e, se o client tentou o Basic e foi recusado, o
// desafio que o RFC 6749 exige junto do 401.
func (h *Handlers) tokenError(w http.ResponseWriter, r *http.Request, err error, credentials presentedCredentials) {
	if credentials.basic && errors.Is(err, application.ErrInvalidClient) {
		w.Header().Set("WWW-Authenticate", basicChallenge)
	}
	h.respond.Error(w, r, err)
}

// readTokenForm lê o formulário do corpo. Os parâmetros na URL são ignorados:
// credenciais não podem ir na URL. Devolve domain.ErrInvalidRequest para outro
// corpo e para um parâmetro repetido, menos o resource.
func readTokenForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != formContentType {
		return nil, fmt.Errorf("%w: corpo precisa ser %s", domain.ErrInvalidRequest, formContentType)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBodyBytes)
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("%w: formulário malformado: %w", domain.ErrInvalidRequest, err)
	}
	for name, values := range r.PostForm {
		if len(values) > 1 && name != resourceParam {
			return nil, fmt.Errorf("%w: parâmetro %s repetido", domain.ErrInvalidRequest, name)
		}
	}
	return r.PostForm, nil
}

// readCredentials lê as credenciais do Authorization (client_secret_basic) ou
// do formulário (client_secret_post, ou só o client_id de um client public,
// o none). O client usa uma forma só: com o Basic, o corpo pode repetir o
// client_id, mas não trazer outro nem o segredo. Devolve
// application.ErrInvalidClient sem client_id e domain.ErrInvalidRequest com as
// duas formas. Quem decide se um client pode vir sem segredo é o grant.
func readCredentials(r *http.Request, form url.Values) (presentedCredentials, error) {
	if r.Header.Get("Authorization") == "" {
		credentials := application.ClientCredentials{ClientID: form.Get("client_id"), Secret: form.Get("client_secret")}
		if credentials.ClientID == "" {
			return presentedCredentials{}, fmt.Errorf("%w: client_id ausente", application.ErrInvalidClient)
		}
		return presentedCredentials{ClientCredentials: credentials}, nil
	}

	presented := presentedCredentials{basic: true}
	credentials, err := basicCredentials(r)
	if err != nil {
		return presented, err
	}
	if form.Has("client_secret") || (form.Has("client_id") && form.Get("client_id") != credentials.ClientID) {
		return presentedCredentials{}, fmt.Errorf("%w: mais de uma forma de autenticar o client", domain.ErrInvalidRequest)
	}
	presented.ClientCredentials = credentials
	return presented, nil
}

// basicCredentials lê o Authorization Basic. O RFC 6749 (seção 2.3.1) manda
// codificar o client_id e o segredo como formulário antes do base64.
func basicCredentials(r *http.Request) (application.ClientCredentials, error) {
	rawID, rawSecret, ok := r.BasicAuth()
	if !ok {
		return application.ClientCredentials{}, fmt.Errorf("%w: Authorization não é Basic", application.ErrInvalidClient)
	}
	id, errID := url.QueryUnescape(rawID)
	secret, errSecret := url.QueryUnescape(rawSecret)
	if errID != nil || errSecret != nil || id == "" || secret == "" {
		return application.ClientCredentials{}, fmt.Errorf("%w: Basic malformado", application.ErrInvalidClient)
	}
	return application.ClientCredentials{ClientID: id, Secret: secret}, nil
}
