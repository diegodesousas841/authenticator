// Package secret implementa as portas SecretGenerator, SecretHasher e
// SecretVerifier de client, como manda a ADR 0008: segredos de 32 bytes
// aleatórios, guardados como SHA-256 no formato
//
//	sha256$<resumo em hexadecimal>
//
// O prefixo diz o algoritmo, para que uma troca futura conviva com os hashes
// gravados antes.
package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const (
	// secretBytes dá 256 bits de entropia: o bastante para que o SHA-256,
	// sem salt nem custo, proteja o segredo mesmo com o banco vazado.
	secretBytes = 32

	prefix = "sha256$"
)

// Generator gera segredos novos de client.
type Generator struct{}

// NewSecret devolve 32 bytes de crypto/rand em base64url sem padding.
func (Generator) NewSecret() (domain.ClientSecret, error) {
	raw := make([]byte, secretBytes)
	// O crypto/rand não devolve erro desde o Go 1.24: sem entropia, o
	// processo morre.
	_, _ = rand.Read(raw)
	s, err := domain.ParseClientSecret(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return domain.ClientSecret{}, fmt.Errorf("gerando segredo de client: %w", err)
	}
	return s, nil
}

// Hasher calcula e confere hashes de segredo de client.
type Hasher struct{}

// Hash devolve o SHA-256 de s.
func (Hasher) Hash(s domain.ClientSecret) (domain.SecretHash, error) {
	hash, err := domain.ParseSecretHash(encode(s))
	if err != nil {
		return domain.SecretHash{}, fmt.Errorf("calculando hash de segredo de client: %w", err)
	}
	return hash, nil
}

// Verify diz se s é o segredo de hash. A comparação é em tempo constante, para
// que o tempo de resposta não revele quantos bytes do hash bateram. Um hash de
// outro algoritmo ou corrompido nunca bate.
func (Hasher) Verify(hash domain.SecretHash, s domain.ClientSecret) bool {
	return subtle.ConstantTimeCompare([]byte(hash.Encoded()), []byte(encode(s))) == 1
}

func encode(s domain.ClientSecret) string {
	digest := sha256.Sum256([]byte(s.Plaintext()))
	return prefix + hex.EncodeToString(digest[:])
}
