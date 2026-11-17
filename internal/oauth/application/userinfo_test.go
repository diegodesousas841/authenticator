package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// fakeProfiles conhece só ana, no tenantA.
type fakeProfiles struct{ err error }

func (f fakeProfiles) Find(_ context.Context, tenantID domain.TenantID, userID string) (application.UserProfile, error) {
	if f.err != nil {
		return application.UserProfile{}, f.err
	}
	if tenantID.String() != tenantA || userID != anaID {
		return application.UserProfile{}, application.ErrProfileNotFound
	}
	return application.UserProfile{Name: "Ana", Email: "ana@acme.com", UpdatedAt: fixedTime}, nil
}

type userInfoFixture struct {
	verifier *fakeVerifier
	keys     *fakeKeys
	profiles fakeProfiles
	clock    *fakeClock
}

func newUserInfoFixture(t *testing.T, scope string) *userInfoFixture {
	t.Helper()
	return &userInfoFixture{
		verifier: &fakeVerifier{claims: application.AccessTokenClaims{
			ID: jtiOne, Issuer: acmeIssuerURL, Subject: anaID, Audience: acmeIssuerURL, ClientID: spaID, Scope: scope,
			IssuedAt: fixedTime, ExpiresAt: fixedTime.Add(domain.AccessTokenLifetime),
		}},
		keys:  newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-time.Hour))),
		clock: &fakeClock{now: fixedTime.Add(time.Minute)},
	}
}

func (f *userInfoFixture) execute(t *testing.T, token string) (application.UserInfoOutput, error) {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	uc := application.NewUserInfo(application.UserInfoDeps{
		Tenants: fakeTenants{}, Keys: f.keys, Verifier: f.verifier, Policy: mustPolicy(t), Profiles: f.profiles,
		Clock: f.clock, IssuerBase: base,
	})
	return uc.Execute(t.Context(), application.UserInfoInput{Slug: "acme", AccessToken: token})
}

func TestUserInfoReturnsTheClaimsOfTheTokenScopes(t *testing.T) {
	t.Parallel()

	out, err := newUserInfoFixture(t, "openid profile email").execute(t, jwtShaped)
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if out.Subject != anaID || out.Profile == nil || *out.Profile != (application.ProfileClaims{Name: "Ana", UpdatedAt: fixedTime}) ||
		out.Email == nil || *out.Email != (application.EmailClaims{Email: "ana@acme.com"}) {
		t.Errorf("Execute = %+v", out)
	}
}

func TestUserInfoWithOnlyOpenIDReturnsOnlyTheSubject(t *testing.T) {
	t.Parallel()

	out, err := newUserInfoFixture(t, "invoices:read openid").execute(t, jwtShaped)
	if err != nil || out != (application.UserInfoOutput{Subject: anaID}) {
		t.Errorf("Execute = %+v, %v", out, err)
	}
}

func TestUserInfoFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		token  string
		change func(*userInfoFixture)
		want   error
	}{
		{"sem token", "", func(*userInfoFixture) {}, application.ErrInvalidToken},
		{"assinatura inválida", "x", func(*userInfoFixture) {}, application.ErrInvalidToken},
		{"token vencido", jwtShaped, func(f *userInfoFixture) { f.clock.now = fixedTime.Add(domain.AccessTokenLifetime) }, application.ErrInvalidToken},
		{"sem openid", jwtShaped, func(f *userInfoFixture) { f.verifier.claims.Scope = "invoices:read" }, application.ErrInsufficientScope},
		{"usuário que sumiu", jwtShaped, func(f *userInfoFixture) { f.verifier.claims.Subject = spaID }, application.ErrInvalidToken},
		{"falha ao ler o perfil", jwtShaped, func(f *userInfoFixture) { f.profiles.err = errBoom }, errBoom},
		{"falha ao ler as chaves", jwtShaped, func(f *userInfoFixture) { f.keys.readErr = errBoom }, errBoom},
	}
	for _, tt := range tests {
		f := newUserInfoFixture(t, "openid profile")
		tt.change(f)
		if _, err := f.execute(t, tt.token); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}
