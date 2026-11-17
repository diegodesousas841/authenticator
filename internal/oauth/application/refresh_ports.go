package application

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// FamilyIDGenerator gera IDs novos de família de refresh.
type FamilyIDGenerator interface {
	NewFamilyID() (domain.FamilyID, error)
}

// RefreshCreator abre famílias de refresh.
type RefreshCreator interface {
	// Open grava a família com o primeiro refresh dela.
	Open(ctx context.Context, family domain.RefreshFamily, first domain.RefreshToken) error
}

// refreshIssuer abre a família de refresh na troca do código.
type refreshIssuer struct {
	families RefreshCreator
	ids      FamilyIDGenerator
	tokens   OpaqueTokenGenerator
}

// open abre a família do código e devolve o primeiro refresh, ou "" se o
// client não tem o grant refresh_token.
func (r refreshIssuer) open(ctx context.Context, grants []string, code domain.AuthorizationCode, now time.Time) (string, error) {
	if !slices.Contains(grants, string(domain.GrantRefreshToken)) {
		return "", nil
	}
	id, err := r.ids.NewFamilyID()
	if err != nil {
		return "", fmt.Errorf("gerando a família de refresh de %s: %w", code.UserID, err)
	}
	token, err := r.tokens.NewOpaqueToken()
	if err != nil {
		return "", fmt.Errorf("gerando o refresh de %s: %w", code.UserID, err)
	}
	family := domain.NewRefreshFamily(id, code, now)
	if err := r.families.Open(ctx, family, family.Issue(token.Hash(), now)); err != nil {
		return "", fmt.Errorf("gravando a família de refresh %s: %w", id, err)
	}
	return token.Reveal(), nil
}

// RefreshFinder lê refresh tokens.
type RefreshFinder interface {
	// Find devolve o refresh de hash hash e a família dele. Devolve
	// domain.ErrInvalidGrant se ele não existe ou a família foi revogada.
	Find(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.RefreshFamily, domain.RefreshToken, error)
}

// RefreshRevoker lê e revoga refresh tokens.
type RefreshRevoker interface {
	RefreshFinder
	// Revoke apaga a família e todos os refresh dela. Uma família que não
	// existe não é erro.
	Revoke(ctx context.Context, tenantID domain.TenantID, id domain.FamilyID) error
}

// RefreshStore lê, gira e revoga refresh tokens.
type RefreshStore interface {
	RefreshRevoker
	// Rotate marca o refresh used como usado e grava next na mesma família,
	// numa só transação. Se used já estava usado, como numa troca
	// concorrente, não grava next e devolve domain.ErrInvalidGrant com
	// domain.ErrRefreshTokenReused.
	Rotate(ctx context.Context, tenantID domain.TenantID, used domain.TokenHash, next domain.RefreshToken) error
}
