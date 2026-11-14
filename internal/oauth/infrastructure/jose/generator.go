// Package jose gera as chaves de assinatura de oauth e assina os tokens com o
// go-jose (veja ADR 0007), o único lugar do módulo que conhece JWK e JWS.
package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// RSAKeyBits é o tamanho das chaves RSA, o mínimo do NIST para chaves em uso
// até 2030.
const RSAKeyBits = 2048

// useSignature é o use do JWK de uma chave que só assina.
const useSignature = "sig"

// Generator implementa application.KeyGenerator.
type Generator struct{}

// NewGenerator monta o Generator.
func NewGenerator() Generator {
	return Generator{}
}

// Generate gera um par RSA para RS256. A parte pública volta como JWK com kid,
// alg e use, e a privada em PKCS#8 DER.
func (Generator) Generate(id domain.KeyID, alg domain.Algorithm) (domain.PublicKey, application.PrivateKey, error) {
	if alg != domain.AlgorithmRS256 {
		return domain.PublicKey{}, application.PrivateKey{}, fmt.Errorf("gerando a chave %s: algoritmo sem suporte %q", id, alg)
	}
	private, err := rsa.GenerateKey(rand.Reader, RSAKeyBits)
	if err != nil {
		return domain.PublicKey{}, application.PrivateKey{}, fmt.Errorf("gerando o par RSA da chave %s: %w", id, err)
	}
	jwk, err := gojose.JSONWebKey{Key: &private.PublicKey, KeyID: id.String(), Algorithm: string(alg), Use: useSignature}.MarshalJSON()
	if err != nil {
		return domain.PublicKey{}, application.PrivateKey{}, fmt.Errorf("codificando o JWK da chave %s: %w", id, err)
	}
	public, err := domain.ParsePublicKey(jwk)
	if err != nil {
		return domain.PublicKey{}, application.PrivateKey{}, fmt.Errorf("codificando o JWK da chave %s: %w", id, err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return domain.PublicKey{}, application.PrivateKey{}, fmt.Errorf("codificando a chave privada %s: %w", id, err)
	}
	return public, application.NewPrivateKey(encoded), nil
}
