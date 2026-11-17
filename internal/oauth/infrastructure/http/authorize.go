package http

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// authorizePath é o authorization endpoint do issuer.
	authorizePath = "/authorize"
	// resumePath é onde o navegador volta do frontend com o verificador (veja
	// ADR 0010).
	resumePath = "/authorize/resume"
	// verifierParam é o verificador na volta do navegador.
	verifierParam = "verifier"
	// requestCookie prende o pedido ao navegador que o começou, e
	// sessionCookie guarda a sessão de login.
	requestCookie = "authenticator_request"
	sessionCookie = "authenticator_session"
)

// Authorize atende GET /authorize: 302 para o frontend ou para o client. Um
// client desconhecido ou um redirect_uri que não confere respondem 400 em
// JSON, sem redirecionar.
func (h *Handlers) Authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, err := readAuthorizeQuery(r)
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	out, err := h.uc.Authorize.Execute(r.Context(), application.AuthorizeInput{
		Slug:                r.PathValue("slug"),
		ResponseType:        query.Get("response_type"),
		ClientID:            query.Get("client_id"),
		RedirectURI:         query.Get("redirect_uri"),
		Scope:               query.Get("scope"),
		State:               query.Get("state"),
		CodeChallenge:       query.Get("code_challenge"),
		CodeChallengeMethod: query.Get("code_challenge_method"),
		Resources:           query[resourceParam],
		Nonce:               query.Get("nonce"),
		Session:             cookieValue(r, sessionCookie),
	})
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	h.navigate(w, r, out)
}

// Resume atende GET /authorize/resume: 302 para o próximo passo. Um
// verificador desconhecido, já usado ou sem o cookie do pedido responde em
// JSON, sem redirecionar.
func (h *Handlers) Resume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out, err := h.uc.Resume.Execute(r.Context(), application.ResumeInput{
		Slug:     r.PathValue("slug"),
		Verifier: r.URL.Query().Get(verifierParam),
		Binding:  cookieValue(r, requestCookie),
	})
	if err != nil {
		h.browser.Error(w, r, err)
		return
	}
	h.navigate(w, r, out)
}

// navigate grava os cookies que o caso de uso pediu e redireciona.
func (h *Handlers) navigate(w http.ResponseWriter, r *http.Request, out application.AuthorizeOutput) {
	path := issuerPath(r)
	if out.Binding != "" {
		setBrowserCookie(w, requestCookie, out.Binding, path, int(domain.AuthorizationRequestLifetime.Seconds()), time.Time{})
	}
	if out.Session != "" {
		setBrowserCookie(w, sessionCookie, out.Session, path, 0, out.SessionExpiresAt)
	}
	http.Redirect(w, r, out.RedirectTo, http.StatusFound)
}

// setBrowserCookie grava um cookie do issuer: só o navegador o lê, só vai por
// https e não sai em requisições de outros sites, menos na navegação de volta
// (SameSite=Lax, veja ADR 0010). Vale por maxAge segundos ou até expires.
func setBrowserCookie(w http.ResponseWriter, name, value, path string, maxAge int, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge, Expires: expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

// issuerPath é o caminho do issuer do slug, ao qual os cookies ficam presos:
// um tenant não recebe o cookie de outro.
func issuerPath(r *http.Request) string {
	return "/t/" + url.PathEscape(r.PathValue("slug"))
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// readAuthorizeQuery lê a query do /authorize. Um parâmetro repetido, menos o
// resource, é domain.ErrInvalidRequest (RFC 6749, seção 3.1), respondido sem
// redirecionar: ainda não se sabe qual redirect_uri vale.
func readAuthorizeQuery(r *http.Request) (url.Values, error) {
	query := r.URL.Query()
	for name, values := range query {
		if len(values) > 1 && name != resourceParam {
			return nil, fmt.Errorf("%w: parâmetro %s repetido", domain.ErrInvalidRequest, name)
		}
	}
	return query, nil
}
