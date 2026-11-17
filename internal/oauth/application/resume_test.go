package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func (d *authorizeDeps) resume(t *testing.T) *application.Resume {
	t.Helper()
	return application.NewResume(application.ResumeDeps{
		Authorize: d.deps(t), Requests: d.requests, Sessions: d.sessions, Consents: d.consents,
	})
}

func (d *authorizeDeps) resumeWith(t *testing.T, verifier string) (application.AuthorizeOutput, error) {
	t.Helper()
	// opaque(1) é o cookie do pedido que o Authorize gravou.
	return d.resume(t).Execute(t.Context(), application.ResumeInput{Slug: "acme", Verifier: verifier, Binding: opaque(1)})
}

// loggedIn faz o login de ana num pedido sem sessão: o verificador é
// opaque(3).
func loggedIn(t *testing.T) *authorizeDeps {
	t.Helper()
	d := awaitingLogin(t)
	if _, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput(anaPassword)); err != nil {
		t.Fatalf("AcceptLogin = %v", err)
	}
	return d
}

func TestResumeAfterLoginOpensTheSessionAndAsksConsent(t *testing.T) {
	t.Parallel()

	d := loggedIn(t)
	out, err := d.resumeWith(t, opaque(3))
	if err != nil {
		t.Fatalf("Resume = %v", err)
	}
	q := query(t, out.RedirectTo, "https://login.acme.com/consent")
	if q.Get("consent_challenge") != opaque(5) || out.Session != opaque(4) || !out.SessionExpiresAt.Equal(fixedTime.Add(domain.SessionLifetime)) {
		t.Errorf("Resume = %+v", out)
	}
	session, ok := d.sessions.byHash[opaqueHash(t, 4)]
	if !ok || session.UserID != anaID {
		t.Errorf("sessão gravada = %+v, %v", session, ok)
	}
	if req := d.requests.only(t); req.Stage != domain.StageConsent || req.Granted.String() != "invoices:read" {
		t.Errorf("pedido = %+v", req)
	}
}

func TestResumeAfterLoginWithRememberedConsentIssuesTheCode(t *testing.T) {
	t.Parallel()

	d := loggedIn(t)
	d.consents.approve(t, "invoices:read")
	out, err := d.resumeWith(t, opaque(3))
	if err != nil {
		t.Fatalf("Resume = %v", err)
	}
	if q := query(t, out.RedirectTo, spaCallback); q.Get("code") != opaque(5) || out.Session != opaque(4) {
		t.Errorf("Resume = %+v", out)
	}
	if len(d.requests.byID) != 0 {
		t.Error("o pedido ficou gravado depois do código")
	}
}

func TestResumeAfterConsentRemembersItAndIssuesTheCode(t *testing.T) {
	t.Parallel()

	d := awaitingConsent(t)
	if _, err := d.interaction(t, fakeUsers{}).AnswerConsent(t.Context(), application.AnswerConsentInput{
		Slug: "acme", Challenge: opaque(2), Accept: true,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := d.resumeWith(t, opaque(3))
	if err != nil {
		t.Fatalf("Resume = %v", err)
	}
	q := query(t, out.RedirectTo, spaCallback)
	if q.Get("code") != opaque(4) || q.Get("state") != "xyz" || out.Session != "" {
		t.Errorf("Resume = %+v", out)
	}
	if code, ok := d.codes.byHash[opaqueHash(t, 4)]; !ok || code.UserID != anaID || code.Scope.String() != "invoices:read" {
		t.Errorf("código = %+v, %v", code, ok)
	}
	resource, err := domain.ParseResource([]string{billingAPI})
	if err != nil {
		t.Fatal(err)
	}
	if consent, ok := d.consents.byKey[consentKey(anaID, spaID, resource)]; !ok || consent.Scope.String() != "invoices:read" {
		t.Errorf("consentimento lembrado = %+v, %v", consent, ok)
	}
}

func TestResumeAfterRefusalDeniesTheClient(t *testing.T) {
	t.Parallel()

	d := awaitingConsent(t)
	if _, err := d.interaction(t, fakeUsers{}).AnswerConsent(t.Context(), application.AnswerConsentInput{Slug: "acme", Challenge: opaque(2)}); err != nil {
		t.Fatal(err)
	}
	out, err := d.resumeWith(t, opaque(3))
	if err != nil {
		t.Fatalf("Resume = %v", err)
	}
	if q := query(t, out.RedirectTo, spaCallback); q.Get("error") != "access_denied" || q.Has("code") {
		t.Errorf("Resume = %s, quer access_denied", out.RedirectTo)
	}
	if len(d.requests.byID) != 0 || len(d.codes.byHash) != 0 || len(d.consents.byKey) != 0 {
		t.Error("a recusa deixou pedido, código ou consentimento")
	}
}

func TestResumeRejectsAnotherBrowserAndReusedVerifiers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   application.ResumeInput
	}{
		{"sem o cookie do pedido", application.ResumeInput{Slug: "acme", Verifier: opaque(3)}},
		{"com o cookie de outro pedido", application.ResumeInput{Slug: "acme", Verifier: opaque(3), Binding: opaque(9)}},
		{"verificador desconhecido", application.ResumeInput{Slug: "acme", Verifier: opaque(8), Binding: opaque(1)}},
		{"verificador malformado", application.ResumeInput{Slug: "acme", Verifier: "x", Binding: opaque(1)}},
	}
	for _, tt := range tests {
		d := loggedIn(t)
		out, err := d.resume(t).Execute(t.Context(), tt.in)
		if !errors.Is(err, domain.ErrAuthorizationRequestNotFound) || out.RedirectTo != "" || out.Session != "" {
			t.Errorf("%s: Resume = %+v, %v; quer ErrAuthorizationRequestNotFound", tt.name, out, err)
		}
	}

	d := loggedIn(t)
	if _, err := d.resumeWith(t, opaque(3)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.resumeWith(t, opaque(3)); !errors.Is(err, domain.ErrAuthorizationRequestNotFound) {
		t.Errorf("o verificador serviu duas vezes: %v", err)
	}
}
