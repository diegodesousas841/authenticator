package application_test

import (
	"errors"
	"testing"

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
	if out.Binding != opaque(1) {
		t.Errorf("cookie do pedido = %q, quer %q", out.Binding, opaque(1))
	}
	req := d.requests.only(t)
	if req.Stage != domain.StageLogin || req.Challenge != opaqueHash(t, 2) || req.Binding != opaqueHash(t, 1) ||
		req.Params.State.String() != "xyz" || req.Params.Resource.String() != billingAPI {
		t.Errorf("pedido gravado = %+v", req)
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
	}
	for name, change := range tests {
		d := newAuthorizeDeps()
		change(d)
		out, err := application.NewAuthorize(d.deps(t)).Execute(t.Context(), authorizeInput())
		if !errors.Is(err, errBoom) || out.RedirectTo != "" {
			t.Errorf("%s: Execute = %+v, %v; quer errBoom sem redirecionar", name, out, err)
		}
	}
}
