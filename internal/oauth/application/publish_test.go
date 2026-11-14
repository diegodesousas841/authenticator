package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// fakeTenants resolve só o slug acme, como o tenantA.
type fakeTenants struct{ err error }

func (f fakeTenants) Resolve(_ context.Context, slug string) (application.Tenant, error) {
	if f.err != nil {
		return application.Tenant{}, f.err
	}
	if slug != "acme" {
		return application.Tenant{}, application.ErrTenantNotFound
	}
	id, err := domain.ParseTenantID(tenantA)
	return application.Tenant{ID: id, Slug: slug}, err
}

func TestPublishedKeysReturnsTheJWKSOfTheTenant(t *testing.T) {
	t.Parallel()

	expired := storedKey(t, keyOne, fixedTime.Add(-30*24*time.Hour))
	active := storedKey(t, keyTwo, fixedTime.Add(-2*retentionPeriod))
	uc := application.NewPublishedKeys(fakeTenants{}, newFakeKeys(active, expired), &fakeClock{now: fixedTime}, mustPolicy(t))

	out, err := uc.Execute(context.Background(), application.PublishedKeysInput{Slug: "acme"})
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if len(out.Keys) != 1 || string(out.Keys[0]) != string(active.PublicKey.JWK()) {
		t.Errorf("Execute = %q, quer só o JWK de %s", out.Keys, keyTwo)
	}
}

func TestPublishedKeysOfATenantWithoutKeysIsEmpty(t *testing.T) {
	t.Parallel()

	uc := application.NewPublishedKeys(fakeTenants{}, newFakeKeys(), &fakeClock{now: fixedTime}, mustPolicy(t))
	out, err := uc.Execute(context.Background(), application.PublishedKeysInput{Slug: "acme"})
	if err != nil || len(out.Keys) != 0 {
		t.Errorf("Execute = %q, %v, quer JWKS vazio", out.Keys, err)
	}
}

func TestPublishedKeysPropagatesErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		slug    string
		tenants fakeTenants
		keys    *fakeKeys
		want    error
	}{
		{"tenant desconhecido", "globex", fakeTenants{}, newFakeKeys(), application.ErrTenantNotFound},
		{"falha ao resolver", "acme", fakeTenants{err: errBoom}, newFakeKeys(), errBoom},
		{"falha na leitura", "acme", fakeTenants{}, &fakeKeys{readErr: errBoom}, errBoom},
	}
	for _, tt := range tests {
		uc := application.NewPublishedKeys(tt.tenants, tt.keys, &fakeClock{now: fixedTime}, mustPolicy(t))
		if _, err := uc.Execute(context.Background(), application.PublishedKeysInput{Slug: tt.slug}); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}

func TestResolveIssuerBuildsTheTenantIssuer(t *testing.T) {
	t.Parallel()

	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	uc := application.NewResolveIssuer(fakeTenants{}, base)

	out, err := uc.Execute(context.Background(), application.ResolveIssuerInput{Slug: "acme"})
	if err != nil || out.Issuer != "https://auth.acme.com/t/acme" {
		t.Errorf("Execute = %+v, %v, quer o issuer https://auth.acme.com/t/acme", out, err)
	}
	if _, err := uc.Execute(context.Background(), application.ResolveIssuerInput{Slug: "globex"}); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute(globex) = %v, quer ErrTenantNotFound", err)
	}
}
