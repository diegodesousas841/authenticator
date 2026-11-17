package jose

import (
	"encoding/json"
	"fmt"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Verifier implementa application.Verifier.
type Verifier struct{}

// NewVerifier monta o Verifier.
func NewVerifier() Verifier {
	return Verifier{}
}

// Verify confere que raw é um JWS compacto em RS256, com o typ at+jwt, assinado
// pela chave de keys cujo kid está no cabeçalho, e devolve os claims. Qualquer
// falha é application.ErrUnverifiedToken.
func (Verifier) Verify(raw string, keys []domain.PublicKey) (application.AccessTokenClaims, error) {
	jws, err := gojose.ParseSignedCompact(raw, []gojose.SignatureAlgorithm{gojose.RS256})
	if err != nil {
		return application.AccessTokenClaims{}, fmt.Errorf("%w: não é um JWS em RS256", application.ErrUnverifiedToken)
	}
	header := jws.Signatures[0].Header
	if typ, _ := header.ExtraHeaders[gojose.HeaderType].(string); typ != accessTokenType {
		return application.AccessTokenClaims{}, fmt.Errorf("%w: typ %q", application.ErrUnverifiedToken, typ)
	}
	key, ok := keyByID(keys, header.KeyID)
	if !ok {
		return application.AccessTokenClaims{}, fmt.Errorf("%w: kid %q não publicado", application.ErrUnverifiedToken, header.KeyID)
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return application.AccessTokenClaims{}, fmt.Errorf("%w: assinatura não confere com a chave %s", application.ErrUnverifiedToken, header.KeyID)
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return application.AccessTokenClaims{}, fmt.Errorf("%w: claims malformados", application.ErrUnverifiedToken)
	}
	return application.AccessTokenClaims{
		ID: c.ID, Issuer: c.Issuer, Subject: c.Subject, Audience: c.Audience, ClientID: c.ClientID, Scope: c.Scope,
		IssuedAt: time.Unix(c.IssuedAt, 0).UTC(), ExpiresAt: time.Unix(c.ExpiresAt, 0).UTC(),
	}, nil
}

// keyByID devolve a chave pública de kid id. Um JWK que não abre é ignorado:
// ele não valida nada.
func keyByID(keys []domain.PublicKey, id string) (gojose.JSONWebKey, bool) {
	for _, key := range keys {
		var jwk gojose.JSONWebKey
		if err := json.Unmarshal(key.JWK(), &jwk); err == nil && jwk.KeyID == id && jwk.Valid() {
			return jwk, true
		}
	}
	return gojose.JSONWebKey{}, false
}
