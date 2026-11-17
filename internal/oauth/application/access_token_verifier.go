package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// accessTokenVerifier confere access tokens do tenant com as chaves que ele
// publica no JWKS.
type accessTokenVerifier struct {
	keys     KeySource
	verifier Verifier
	policy   domain.RotationPolicy
}

// verify devolve os claims de raw e se ele está ativo: assinado por uma chave
// publicada, para o issuer do tenant e antes do exp. Um token que não confere
// só não está ativo; o erro é só de leitura das chaves.
func (v accessTokenVerifier) verify(
	ctx context.Context, tenantID domain.TenantID, issuer domain.Issuer, raw string, now time.Time,
) (AccessTokenClaims, bool, error) {
	keys, err := v.keys.Keys(ctx, tenantID)
	if err != nil {
		return AccessTokenClaims{}, false, fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	var public []domain.PublicKey
	for _, key := range domain.NewKeyRing(keys).Published(now, v.policy) {
		public = append(public, key.PublicKey)
	}
	claims, err := v.verifier.Verify(raw, public)
	if err != nil || claims.Issuer != issuer.String() || !now.Before(claims.ExpiresAt) {
		return AccessTokenClaims{}, false, nil
	}
	return claims, true, nil
}
