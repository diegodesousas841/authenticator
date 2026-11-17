package http

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

const (
	// loginRequestPath e consentRequestPath são a API JSON do frontend (veja
	// ADR 0010). O {challenge} é o desafio que o frontend recebeu na URL.
	loginRequestPath   = "/login-requests/{challenge}"
	consentRequestPath = "/consent-requests/{challenge}"
	// preflightMaxAge é quanto o navegador guarda a resposta do preflight.
	preflightMaxAge = 10 * time.Minute
)

// Interactions são os casos de uso que o frontend chama.
type Interactions interface {
	LoginRequest(ctx context.Context, in application.ChallengeInput) (application.LoginRequestOutput, error)
	AcceptLogin(ctx context.Context, in application.AcceptLoginInput) (application.ResumeOutput, error)
	ConsentRequest(ctx context.Context, in application.ChallengeInput) (application.ConsentRequestOutput, error)
	AnswerConsent(ctx context.Context, in application.AnswerConsentInput) (application.ResumeOutput, error)
}

type loginRequestResponse struct {
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
}

type consentRequestResponse struct {
	ClientID   string   `json:"client_id"`
	ClientName string   `json:"client_name"`
	Audience   string   `json:"audience"`
	Scope      []string `json:"scope"`
}

type acceptLoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// answerConsentRequest exige o accept: sem ele, o corpo é inválido, e não uma
// recusa.
type answerConsentRequest struct {
	Accept *bool `json:"accept"`
}

// resumeResponse é para onde o frontend navega o navegador depois do POST.
type resumeResponse struct {
	RedirectTo string `json:"redirect_to"`
}

// LoginRequest atende GET /login-requests/{challenge}: 200 com o client que
// pede o login.
func (h *Handlers) LoginRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out, err := h.uc.Interaction.LoginRequest(r.Context(), challengeInput(r))
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	h.browser.JSON(w, r, http.StatusOK, loginRequestResponse{ClientID: out.ClientID, ClientName: out.ClientName})
}

// AcceptLogin atende POST /login-requests/{challenge} com e-mail e senha: 200
// com o redirect_to da volta do navegador.
func (h *Handlers) AcceptLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body acceptLoginRequest
	if err := httpserver.DecodeJSON(w, r, &body); err != nil {
		h.browser.Error(w, r, err)
		return
	}
	in := challengeInput(r)
	out, err := h.uc.Interaction.AcceptLogin(r.Context(), application.AcceptLoginInput{
		Slug: in.Slug, Challenge: in.Challenge, Email: body.Email, Password: body.Password,
	})
	h.resumeTo(w, r, out, err)
}

// ConsentRequest atende GET /consent-requests/{challenge}: 200 com o client,
// a API e as permissões a aprovar.
func (h *Handlers) ConsentRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out, err := h.uc.Interaction.ConsentRequest(r.Context(), challengeInput(r))
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	h.browser.JSON(w, r, http.StatusOK, consentRequestResponse{
		ClientID: out.ClientID, ClientName: out.ClientName, Audience: out.Audience, Scope: out.Scope,
	})
}

// AnswerConsent atende POST /consent-requests/{challenge} com {"accept":
// bool}: 200 com o redirect_to da volta do navegador.
func (h *Handlers) AnswerConsent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body answerConsentRequest
	if err := httpserver.DecodeJSON(w, r, &body); err != nil || body.Accept == nil {
		h.browser.Error(w, r, httpserver.ErrInvalidJSON)
		return
	}
	in := challengeInput(r)
	out, err := h.uc.Interaction.AnswerConsent(r.Context(), application.AnswerConsentInput{
		Slug: in.Slug, Challenge: in.Challenge, Accept: *body.Accept,
	})
	h.resumeTo(w, r, out, err)
}

// resumeTo responde o redirect_to com o verificador, ou o erro.
func (h *Handlers) resumeTo(w http.ResponseWriter, r *http.Request, out application.ResumeOutput, err error) {
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	target := out.Issuer + resumePath + "?" + url.Values{verifierParam: {out.Verifier}}.Encode()
	h.browser.JSON(w, r, http.StatusOK, resumeResponse{RedirectTo: target})
}

func challengeInput(r *http.Request) application.ChallengeInput {
	return application.ChallengeInput{Slug: r.PathValue("slug"), Challenge: r.PathValue("challenge")}
}

// preflight responde o OPTIONS do CORS. Os cabeçalhos vêm de allowFrontend:
// sem eles, o navegador bloqueia a chamada.
func preflight(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// allowFrontend libera o CORS só para as origens do frontend e sem
// credenciais: a API JSON não usa cookie (veja ADR 0010).
func allowFrontend(origins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := w.Header()
			header.Add("Vary", "Origin")
			if origin := r.Header.Get("Origin"); origin != "" && slices.Contains(origins, origin) {
				header.Set("Access-Control-Allow-Origin", origin)
				if r.Method == http.MethodOptions {
					header.Set("Access-Control-Allow-Methods", "GET, POST")
					header.Set("Access-Control-Allow-Headers", "Content-Type")
					header.Set("Access-Control-Max-Age", strconv.Itoa(int(preflightMaxAge.Seconds())))
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
