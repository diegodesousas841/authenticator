package jose

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// accessTokenType é o typ do cabeçalho de um access token em JWT (RFC
	// 9068), que impede que ele seja aceito como outro tipo de JWT, como um
	// id_token.
	accessTokenType = "at+jwt"
	// idTokenType é o typ do id_token, o JWT comum que as bibliotecas de OIDC
	// esperam.
	idTokenType = "JWT"
)

// errNotRSAKey indica uma chave privada PKCS#8 de outro tipo que não RSA.
var errNotRSAKey = errors.New("a chave privada não é RSA")

// claims são os claims do access token no JWT (RFC 9068, seção 2.2).
type claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	ID        string `json:"jti"`
}

// idClaims são os claims do id_token (OIDC Core, seção 2).
type idClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	AuthTime  int64  `json:"auth_time"`
	Nonce     string `json:"nonce,omitempty"`
}

// Signer implementa application.Signer e application.IDTokenSigner.
type Signer struct{}

// NewSigner monta o Signer.
func NewSigner() Signer {
	return Signer{}
}

// Sign assina token em RS256 com a chave privada PKCS#8 de key, a que o
// Generator produz, e põe o kid no cabeçalho para que quem valida ache a
// chave no JWKS. Os erros nunca citam a chave.
func (Signer) Sign(token domain.AccessToken, key application.SignerKey) (string, error) {
	return signJWT(toClaims(token), accessTokenType, key)
}

// SignIDToken assina token em RS256 como Sign, mas com o typ JWT.
func (Signer) SignIDToken(token domain.IDToken, key application.SignerKey) (string, error) {
	return signJWT(idClaims{
		Issuer: token.Issuer.String(), Subject: token.Subject, Audience: token.Audience, ExpiresAt: token.ExpiresAt.Unix(),
		IssuedAt: token.IssuedAt.Unix(), AuthTime: token.AuthTime.Unix(), Nonce: token.Nonce.String(),
	}, idTokenType, key)
}

// signJWT assina claims em RS256 com o typ dado e o kid de key. Os erros nunca
// citam a chave.
func signJWT(claims any, typ string, key application.SignerKey) (string, error) {
	if key.Algorithm != domain.AlgorithmRS256 {
		return "", fmt.Errorf("assinando com a chave %s: algoritmo sem suporte %q", key.ID, key.Algorithm)
	}
	private, err := rsaPrivateKey(key.Private)
	if err != nil {
		return "", fmt.Errorf("lendo a chave privada %s: %w", key.ID, err)
	}
	signer, err := gojose.NewSigner(
		gojose.SigningKey{Algorithm: gojose.RS256, Key: gojose.JSONWebKey{Key: private, KeyID: key.ID.String()}},
		(&gojose.SignerOptions{}).WithType(gojose.ContentType(typ)),
	)
	if err != nil {
		return "", fmt.Errorf("preparando a assinatura com a chave %s: %w", key.ID, err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("codificando os claims com a chave %s: %w", key.ID, err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("assinando com a chave %s: %w", key.ID, err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serializando o JWT da chave %s: %w", key.ID, err)
	}
	return compact, nil
}

// rsaPrivateKey lê a chave em PKCS#8 DER. O erro do x509 não é embrulhado,
// para não arriscar trechos da chave na mensagem.
func rsaPrivateKey(private application.PrivateKey) (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(private.Encoded())
	if err != nil {
		return nil, errors.New("a chave privada não é PKCS#8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errNotRSAKey
	}
	return key, nil
}

func toClaims(token domain.AccessToken) claims {
	return claims{
		Issuer:    token.Issuer.String(),
		Subject:   token.Subject,
		Audience:  token.Audience.String(),
		ClientID:  token.ClientID,
		Scope:     token.Scope.String(),
		ExpiresAt: token.ExpiresAt.Unix(),
		IssuedAt:  token.IssuedAt.Unix(),
		ID:        token.ID.String(),
	}
}
