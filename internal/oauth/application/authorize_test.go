package application_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func authorizeInput() application.AuthorizeInput {
	return application.AuthorizeInput{
		Slug: "acme", ResponseType: "code", ClientID: spaID, RedirectURI: spaCallback, Scope: "invoices:read",
		State: "xyz", CodeChallenge: rfcChallenge, CodeChallengeMethod: "S256", Resources: []string{billingAPI},
	}
}

func authorize(t *testing.T, d *authorizeDeps, in application.AuthorizeInput) application.AuthorizeOutput {
	t.Helper()
	out, err := application.NewAuthorize(d.deps(t)).Execute(t.Context(), in)
	if err != nil {
		t.Fatalf("Authorize = %v", err)
	}
	return out
}

func TestAuthorizeWithoutSessionSendsTheBrowserToLogin(t *testing.T) {
	t.Parallel()

	d := newAuthorizeDeps()
	out := authorize(t, d, authorizeInput())

	q := query(t, out.RedirectTo, "https://login.acme.com/login")
	if q.Get("login_challenge") != opaque(2) || q.Get("tenant") != "acme" || q.Get("lang") != "pt" {
		t.Errorf("login = %s, quer o desafio %s, o tenant e a query da página", out.RedirectTo, opaque(2))
	}
	if out.Binding != opaque(1) || out.Session != "" {
		t.Errorf("cookies = pedido %q, sessão %q; quer só o do pedido", out.Binding, out.Session)
	}
	req := d.requests.only(t)
	if req.Stage != domain.StageLogin || req.Challenge != opaqueHash(t, 2) || req.Binding != opaqueHash(t, 1) ||
		req.Params.State.String() != "xyz" || req.Params.Resource.String() != billingAPI {
		t.Errorf("pedido gravado = %+v", req)
	}
}

func TestAuthorizeWithSessionAndConsentIssuesTheCode(t *testing.T) {
	t.Parallel()

	d := newAuthorizeDeps()
	d.sessions.withSession(t, 99, fixedTime.Add(-time.Hour))
	d.consents.approve(t, "invoices:read invoices:write")
	in := authorizeInput()
	in.Session = opaque(99)
	out := authorize(t, d, in)

	q := query(t, out.RedirectTo, spaCallback)
	if q.Get("code") != opaque(2) || q.Get("state") != "xyz" || q.Get("iss") != acmeIssuerURL {
		t.Errorf("volta ao client = %s", out.RedirectTo)
	}
	code, ok := d.codes.byHash[opaqueHash(t, 2)]
	if !ok || code.UserID != anaID || code.ClientID != spaID || code.Scope.String() != "invoices:read" ||
		!code.AuthTime.Equal(fixedTime.Add(-time.Hour)) {
		t.Errorf("código gravado = %+v, %v", code, ok)
	}
	if len(d.requests.byID) != 0 {
		t.Error("um pedido que terminou na hora ficou gravado")
	}
	got := d.permissions.last
	if got.UserID != anaID || got.Requested.String() != "invoices:read" || len(got.Allowed) != 2 || len(got.Defaults) != 1 {
		t.Errorf("pedido de permissões = %+v", got)
	}
}

func TestAuthorizeAsksConsentForNewPermissions(t *testing.T) {
	t.Parallel()

	for name, approve := range map[string]string{"sem consentimento": "", "consentimento de menos": "invoices:write"} {
		d := newAuthorizeDeps()
		d.sessions.withSession(t, 99, fixedTime)
		if approve != "" {
			d.consents.approve(t, approve)
		}
		in := authorizeInput()
		in.Session = opaque(99)
		out := authorize(t, d, in)

		q := query(t, out.RedirectTo, "https://login.acme.com/consent")
		if q.Get("consent_challenge") != opaque(2) || q.Get("tenant") != "acme" {
			t.Errorf("%s: consentimento = %s", name, out.RedirectTo)
		}
		req := d.requests.only(t)
		if req.Stage != domain.StageConsent || req.UserID != anaID || req.Granted.String() != "invoices:read" {
			t.Errorf("%s: pedido gravado = %+v", name, req)
		}
	}
}

func TestAuthorizeIgnoresUnknownOrExpiredSessions(t *testing.T) {
	t.Parallel()

	for _, cookie := range []string{opaque(98), "x", opaque(99)} {
		d := newAuthorizeDeps()
		d.sessions.withSession(t, 99, fixedTime.Add(-domain.SessionLifetime))
		in := authorizeInput()
		in.Session = cookie
		out := authorize(t, d, in)
		query(t, out.RedirectTo, "https://login.acme.com/login")
	}
}

func TestAuthorizeReturnsBusinessErrorsToTheClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.AuthorizeInput, *authorizeDeps)
		code   string
	}{
		{"client sem o grant", func(_ *application.AuthorizeInput, d *authorizeDeps) {
			d.directory.client.GrantTypes = []string{"client_credentials"}
		}, "unauthorized_client"},
		{"sem response_type", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.ResponseType = "" }, "invalid_request"},
		{"response_type token", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.ResponseType = "token" }, "unsupported_response_type"},
		{"sem PKCE", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.CodeChallenge = "" }, "invalid_request"},
		{"PKCE plain", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.CodeChallengeMethod = "plain" }, "invalid_request"},
		{"sem resource", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.Resources = nil }, "invalid_target"},
		{"scope malformado", func(in *application.AuthorizeInput, _ *authorizeDeps) { in.Scope = "a  b" }, "invalid_scope"},
		{"resource que não é API", func(in *application.AuthorizeInput, d *authorizeDeps) {
			in.Resources, in.Session = []string{"https://payments.acme.com"}, opaque(99)
			d.sessions.withSession(t, 99, fixedTime)
		}, "invalid_target"},
		{"nenhuma permissão", func(in *application.AuthorizeInput, d *authorizeDeps) {
			in.Session, d.permissions.held = opaque(99), nil
			d.sessions.withSession(t, 99, fixedTime)
		}, "invalid_scope"},
	}
	for _, tt := range tests {
		d := newAuthorizeDeps()
		in := authorizeInput()
		tt.change(&in, d)
		out := authorize(t, d, in)

		q := query(t, out.RedirectTo, spaCallback)
		if q.Get("error") != tt.code || q.Get("state") != "xyz" || q.Get("iss") != acmeIssuerURL || q.Has("code") {
			t.Errorf("%s: volta ao client = %s, quer error=%s", tt.name, out.RedirectTo, tt.code)
		}
	}
}

func TestAuthorizeLeavesAMalformedStateOut(t *testing.T) {
	t.Parallel()

	in := authorizeInput()
	in.State = "a\nb"
	out := authorize(t, newAuthorizeDeps(), in)
	q := query(t, out.RedirectTo, spaCallback)
	if q.Get("error") != "invalid_request" || q.Has("state") {
		t.Errorf("volta ao client = %s, quer invalid_request sem state", out.RedirectTo)
	}
}

func TestAuthorizeNeverRedirectsToAnUnverifiedPlace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.AuthorizeInput)
		want   error
	}{
		{"tenant desconhecido", func(in *application.AuthorizeInput) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"client desconhecido", func(in *application.AuthorizeInput) { in.ClientID = "outro" }, application.ErrInvalidClient},
		{"redirect_uri não registrado", func(in *application.AuthorizeInput) { in.RedirectURI = "https://evil.com/cb" }, domain.ErrInvalidRedirectURI},
		{"sem redirect_uri", func(in *application.AuthorizeInput) { in.RedirectURI = "" }, domain.ErrInvalidRedirectURI},
	}
	for _, tt := range tests {
		in := authorizeInput()
		tt.change(&in)
		out, err := application.NewAuthorize(newAuthorizeDeps().deps(t)).Execute(t.Context(), in)
		if !errors.Is(err, tt.want) || out.RedirectTo != "" {
			t.Errorf("%s: Execute = %+v, %v; quer %v sem redirecionar", tt.name, out, err, tt.want)
		}
	}
}

func TestAuthorizePropagatesServerErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*authorizeDeps){
		"falha ao gravar":  func(d *authorizeDeps) { d.requests.err = errBoom },
		"falha nos tokens": func(d *authorizeDeps) { d.tokens.err = errBoom },
		"falha nas permissões": func(d *authorizeDeps) {
			d.permissions.err = errBoom
			d.sessions.withSession(t, 1, fixedTime)
		},
	}
	for name, change := range tests {
		d := newAuthorizeDeps()
		change(d)
		in := authorizeInput()
		in.Session = opaque(1)
		out, err := application.NewAuthorize(d.deps(t)).Execute(t.Context(), in)
		if !errors.Is(err, errBoom) || out.RedirectTo != "" {
			t.Errorf("%s: Execute = %+v, %v; quer errBoom sem redirecionar", name, out, err)
		}
	}
}
