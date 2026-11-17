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
