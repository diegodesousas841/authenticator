package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// PublishedKeysInput pede o JWKS do tenant do slug.
type PublishedKeysInput struct {
	Slug string
}

// PublishedKeysOutput são as chaves públicas que validam os tokens do tenant,
// cada uma como JWK em JSON, em ordem de ativação.
type PublishedKeysOutput struct {
	Keys [][]byte
}

// PublishedKeys devolve o JWKS de um tenant: as chaves pendentes, a ativa e as
// substituídas ainda na retenção.
type PublishedKeys struct {
	tenants TenantResolver
	keys    KeySource
	clock   Clock
	policy  domain.RotationPolicy
}

// NewPublishedKeys monta o caso de uso.
func NewPublishedKeys(tenants TenantResolver, keys KeySource, clock Clock, policy domain.RotationPolicy) *PublishedKeys {
	return &PublishedKeys{tenants: tenants, keys: keys, clock: clock, policy: policy}
}

// Execute devolve as chaves publicadas. Devolve ErrTenantNotFound, embrulhado.
func (uc *PublishedKeys) Execute(ctx context.Context, in PublishedKeysInput) (PublishedKeysOutput, error) {
	tenant, err := uc.tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return PublishedKeysOutput{}, fmt.Errorf("publicando as chaves do tenant %q: %w", in.Slug, err)
	}
	keys, err := uc.keys.Keys(ctx, tenant.ID)
	if err != nil {
		return PublishedKeysOutput{}, fmt.Errorf("lendo as chaves do tenant %s: %w", tenant.ID, err)
	}
	published := domain.NewKeyRing(keys).Published(uc.clock.Now(), uc.policy)
	out := PublishedKeysOutput{Keys: make([][]byte, 0, len(published))}
	for _, key := range published {
		out.Keys = append(out.Keys, key.PublicKey.JWK())
	}
	return out, nil
}

// ResolveIssuerInput pede o issuer do tenant do slug.
type ResolveIssuerInput struct {
	Slug string
}

// ResolveIssuerOutput é o issuer do tenant, o iss dos tokens dele e o prefixo
// dos endpoints que o discovery anuncia.
type ResolveIssuerOutput struct {
	Issuer string
}

// ResolveIssuer devolve o issuer de um tenant ativo.
type ResolveIssuer struct {
	tenants TenantResolver
	base    domain.IssuerBase
}

// NewResolveIssuer monta o caso de uso.
func NewResolveIssuer(tenants TenantResolver, base domain.IssuerBase) *ResolveIssuer {
	return &ResolveIssuer{tenants: tenants, base: base}
}

// Execute devolve o issuer. Devolve ErrTenantNotFound, embrulhado.
func (uc *ResolveIssuer) Execute(ctx context.Context, in ResolveIssuerInput) (ResolveIssuerOutput, error) {
	tenant, err := uc.tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return ResolveIssuerOutput{}, fmt.Errorf("montando o issuer do tenant %q: %w", in.Slug, err)
	}
	return ResolveIssuerOutput{Issuer: uc.base.ForTenant(tenant.Slug).String()}, nil
}
