package jose_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
)

// otherKeyID é o kid de outra chave do tenant.
const otherKeyID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"

// otherPublic é a parte pública de outra chave do tenant, de kid otherKeyID.
func otherPublic(t *testing.T) domain.PublicKey {
	t.Helper()
	id, err := domain.ParseKeyID(otherKeyID)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := jose.NewGenerator().Generate(id, domain.AlgorithmRS256)
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func signed(t *testing.T) (string, domain.PublicKey) {
	t.Helper()
	key, public := signerKey(t)
	compact, err := jose.NewSigner().Sign(accessToken(t), key)
	if err != nil {
		t.Fatal(err)
	}
	return compact, public
}

func TestVerifyReturnsTheClaimsOfATokenSignedByAPublishedKey(t *testing.T) {
	t.Parallel()

	compact, public := signed(t)
	other := otherPublic(t)
	claims, err := jose.NewVerifier().Verify(compact, []domain.PublicKey{other, public})
	if err != nil {
		t.Fatalf("Verify = %v", err)
	}
	token := accessToken(t)
	want := application.AccessTokenClaims{
		ID: jtiOne, Issuer: "https://auth.acme.com/t/acme", Subject: portalID, Audience: "https://billing.acme.com",
		ClientID: portalID, Scope: "invoices:read invoices:write", IssuedAt: token.IssuedAt, ExpiresAt: token.ExpiresAt,
	}
	if claims != want {
		t.Errorf("Verify = %+v\nquer %+v", claims, want)
	}
}

// signedWith assina payload com uma chave RSA nova de kid keyID e o typ dado.
func signedWith(t *testing.T, alg gojose.SignatureAlgorithm, key any, typ string) string {
	t.Helper()
	options := (&gojose.SignerOptions{}).WithType(gojose.ContentType(typ))
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: alg, Key: gojose.JSONWebKey{Key: key, KeyID: keyID}}, options)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign([]byte(`{"iss":"https://auth.acme.com/t/acme","exp":1}`))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func TestVerifyRejectsWhatIsNotAnAccessTokenOfTheKeys(t *testing.T) {
	t.Parallel()

	compact, public := signed(t)
	other := otherPublic(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]

	tests := []struct {
		name string
		raw  string
		keys []domain.PublicKey
	}{
		{"chave de outro kid", compact, []domain.PublicKey{other}},
		{"sem chaves", compact, nil},
		{"payload alterado", tampered, []domain.PublicKey{public}},
		{"assinatura de outra chave com o mesmo kid", signedWith(t, gojose.RS256, rsaKey, "at+jwt"), []domain.PublicKey{public}},
		{"typ de outro JWT", signedWith(t, gojose.RS256, rsaKey, "JWT"), []domain.PublicKey{public}},
		{"HS256", signedWith(t, gojose.HS256, []byte(strings.Repeat("k", 32)), "at+jwt"), []domain.PublicKey{public}},
		{"não é JWS", "a.b.c", []domain.PublicKey{public}},
	}
	for _, tt := range tests {
		if _, err := jose.NewVerifier().Verify(tt.raw, tt.keys); !errors.Is(err, application.ErrUnverifiedToken) {
			t.Errorf("%s: Verify = %v, quer ErrUnverifiedToken", tt.name, err)
		}
	}
}
