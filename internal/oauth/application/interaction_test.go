package application_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const anaPassword = "senha-da-ana-123" //nolint:gosec // G101: senha falsa, só do teste

// fakeUsers autentica só ana, com a senha dela.
type fakeUsers struct{ err error }

func (f fakeUsers) Authenticate(_ context.Context, _ domain.TenantID, email, password string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if email != "ana@acme.com" || password != anaPassword {
		return "", application.ErrInvalidCredentials
	}
	return anaID, nil
}

func (d *authorizeDeps) interaction(t *testing.T, users fakeUsers) *application.Interaction {
	t.Helper()
	deps := d.deps(t)
	return application.NewInteraction(application.InteractionDeps{
		Tenants: deps.Tenants, Clients: deps.Clients, Requests: d.requests, Users: users,
		Tokens: d.tokens, Clock: d.clock, IssuerBase: deps.IssuerBase,
	})
}

// awaitingLogin grava um pedido que espera o login com o desafio opaque(2).
func awaitingLogin(t *testing.T) *authorizeDeps {
	t.Helper()
	d := newAuthorizeDeps()
	authorize(t, d, authorizeInput())
	return d
}

// awaitingConsent grava um pedido de ana que espera o consentimento com o
// desafio opaque(2).
func awaitingConsent(t *testing.T) *authorizeDeps {
	t.Helper()
	d := newAuthorizeDeps()
	d.sessions.withSession(t, 99, fixedTime)
	in := authorizeInput()
	in.Session = opaque(99)
	authorize(t, d, in)
	return d
}

func loginInput(password string) application.AcceptLoginInput {
	return application.AcceptLoginInput{Slug: "acme", Challenge: opaque(2), Email: "ana@acme.com", Password: password}
}

func TestLoginRequestShowsTheClient(t *testing.T) {
	t.Parallel()

	d := awaitingLogin(t)
	out, err := d.interaction(t, fakeUsers{}).LoginRequest(t.Context(), application.ChallengeInput{Slug: "acme", Challenge: opaque(2)})
	if err != nil || out != (application.LoginRequestOutput{ClientID: spaID, ClientName: "SPA"}) {
		t.Errorf("LoginRequest = %+v, %v", out, err)
	}
}

func TestAcceptLoginRecordsTheUserAndReturnsTheVerifier(t *testing.T) {
	t.Parallel()

	d := awaitingLogin(t)
	out, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput(anaPassword))
	if err != nil || out != (application.ResumeOutput{Issuer: acmeIssuerURL, Verifier: opaque(3)}) {
		t.Fatalf("AcceptLogin = %+v, %v", out, err)
	}
	req := d.requests.only(t)
	if req.Stage != domain.StageLoginAccepted || req.UserID != anaID || req.Verifier != opaqueHash(t, 3) || !req.Challenge.IsZero() {
		t.Errorf("pedido depois do login = %+v", req)
	}
}

func TestAcceptLoginRejectsWrongCredentialsAndKeepsWaiting(t *testing.T) {
	t.Parallel()

	d := awaitingLogin(t)
	_, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput("errada"))
	if !errors.Is(err, application.ErrInvalidCredentials) {
		t.Errorf("AcceptLogin = %v, quer ErrInvalidCredentials", err)
	}
	if req := d.requests.only(t); req.Stage != domain.StageLogin || req.UserID != "" {
		t.Errorf("o pedido mudou depois de uma senha errada: %+v", req)
	}
	if _, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput(anaPassword)); err != nil {
		t.Errorf("o pedido não aceitou o login certo depois de um errado: %v", err)
	}
}

func TestConsentRequestShowsTheGrantedPermissions(t *testing.T) {
	t.Parallel()

	d := awaitingConsent(t)
	out, err := d.interaction(t, fakeUsers{}).ConsentRequest(t.Context(), application.ChallengeInput{Slug: "acme", Challenge: opaque(2)})
	want := application.ConsentRequestOutput{ClientID: spaID, ClientName: "SPA", Audience: billingAPI, Scope: []string{"invoices:read"}}
	if err != nil || !reflect.DeepEqual(out, want) {
		t.Errorf("ConsentRequest = %+v, %v; quer %+v", out, err, want)
	}
}

func TestAnswerConsentRecordsTheAnswer(t *testing.T) {
	t.Parallel()

	for _, accept := range []bool{true, false} {
		d := awaitingConsent(t)
		out, err := d.interaction(t, fakeUsers{}).AnswerConsent(t.Context(), application.AnswerConsentInput{
			Slug: "acme", Challenge: opaque(2), Accept: accept,
		})
		if err != nil || out.Verifier != opaque(3) {
			t.Fatalf("AnswerConsent(%v) = %+v, %v", accept, out, err)
		}
		if req := d.requests.only(t); req.Stage != domain.StageConsentAnswered || req.Consented != accept {
			t.Errorf("AnswerConsent(%v): pedido = %+v", accept, req)
		}
	}
}

func TestInteractionRejectsUnknownStaleAndExpiredChallenges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		run  func(*application.Interaction) error
		want error
	}{
		{"tenant desconhecido", func(uc *application.Interaction) error {
			_, err := uc.LoginRequest(t.Context(), application.ChallengeInput{Slug: "globex", Challenge: opaque(2)})
			return err
		}, application.ErrTenantNotFound},
		{"desafio desconhecido", func(uc *application.Interaction) error {
			_, err := uc.LoginRequest(t.Context(), application.ChallengeInput{Slug: "acme", Challenge: opaque(7)})
			return err
		}, domain.ErrAuthorizationRequestNotFound},
		{"desafio malformado", func(uc *application.Interaction) error {
			_, err := uc.AcceptLogin(t.Context(), application.AcceptLoginInput{Slug: "acme", Challenge: "x"})
			return err
		}, domain.ErrAuthorizationRequestNotFound},
		{"desafio do login no consentimento", func(uc *application.Interaction) error {
			_, err := uc.ConsentRequest(t.Context(), application.ChallengeInput{Slug: "acme", Challenge: opaque(2)})
			return err
		}, domain.ErrAuthorizationRequestNotFound},
	}
	for _, tt := range tests {
		d := awaitingLogin(t)
		if err := tt.run(d.interaction(t, fakeUsers{})); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, quer %v", tt.name, err, tt.want)
		}
	}

	d := awaitingLogin(t)
	d.clock.now = fixedTime.Add(domain.AuthorizationRequestLifetime)
	if _, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput(anaPassword)); !errors.Is(err, domain.ErrAuthorizationRequestExpired) {
		t.Errorf("AcceptLogin vencido = %v, quer ErrAuthorizationRequestExpired", err)
	}
}

func TestInteractionPropagatesServerErrors(t *testing.T) {
	t.Parallel()

	d := awaitingLogin(t)
	if _, err := d.interaction(t, fakeUsers{err: errBoom}).AcceptLogin(t.Context(), loginInput(anaPassword)); !errors.Is(err, errBoom) {
		t.Errorf("AcceptLogin com falha no identity = %v, quer errBoom", err)
	}
	d.tokens.err = errBoom
	if _, err := d.interaction(t, fakeUsers{}).AcceptLogin(t.Context(), loginInput(anaPassword)); !errors.Is(err, errBoom) {
		t.Errorf("AcceptLogin com falha nos tokens = %v, quer errBoom", err)
	}
}

func TestAcceptLoginInputHidesThePassword(t *testing.T) {
	t.Parallel()

	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, loginInput(anaPassword)); strings.Contains(got, anaPassword) {
			t.Errorf("%s mostrou a senha: %s", format, got)
		}
	}
}
