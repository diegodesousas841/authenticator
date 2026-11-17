package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// tokenSigner assina tokens com a chave ativa do tenant. É o que todo grant do
// /token faz no fim.
type tokenSigner struct {
	keys   KeySource
	opener KeyOpener
	signer Signer
	// ids assina os id_tokens, só nos grants do usuário.
	ids IDTokenSigner
}

// sign assina token com a chave que assina em now no tenant.
func (s tokenSigner) sign(ctx context.Context, tenantID domain.TenantID, token domain.AccessToken, now time.Time) (string, error) {
	return s.withActiveKey(ctx, tenantID, now, func(key SignerKey) (string, error) {
		signed, err := s.signer.Sign(token, key)
		if err != nil {
			return "", fmt.Errorf("assinando token com a chave %s: %w", key.ID, err)
		}
		return signed, nil
	})
}

// signIDToken assina o id_token com a chave que assina em now no tenant.
func (s tokenSigner) signIDToken(ctx context.Context, tenantID domain.TenantID, token domain.IDToken, now time.Time) (string, error) {
	return s.withActiveKey(ctx, tenantID, now, func(key SignerKey) (string, error) {
		signed, err := s.ids.SignIDToken(token, key)
		if err != nil {
			return "", fmt.Errorf("assinando id_token com a chave %s: %w", key.ID, err)
		}
		return signed, nil
	})
}

// withActiveKey decifra a chave que assina em now no tenant e a entrega a
// sign. A chave é escolhida por now, não pelo iat, que é truncado no segundo e
// pode cair antes da ativação da primeira chave.
func (s tokenSigner) withActiveKey(
	ctx context.Context, tenantID domain.TenantID, now time.Time, sign func(SignerKey) (string, error),
) (string, error) {
	keys, err := s.keys.Keys(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	key, ok := domain.NewKeyRing(keys).Active(now)
	if !ok {
		return "", fmt.Errorf("assinando token no tenant %s: %w", tenantID, ErrSigningKeyNotFound)
	}
	private, err := s.opener.Open(tenantID, key.ID, key.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("decifrando a chave %s do tenant %s: %w", key.ID, tenantID, err)
	}
	return sign(SignerKey{ID: key.ID, Algorithm: key.Algorithm, Private: private})
}
