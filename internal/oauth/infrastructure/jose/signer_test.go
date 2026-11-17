package jose_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/jose"
)

const (
	jtiOne   = "3d9c1b2a-8e7f-4a6b-9c5d-0e1f2a3b4c5d"
	portalID = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
)

// issuedAt é o iat do token dos testes.
var issuedAt = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)

func accessToken(t *testing.T) domain.AccessToken {
	t.Helper()
	id, err := domain.ParseTokenID(jtiOne)
	if err != nil {
		t.Fatal(err)
	}
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	audience, err := domain.ParseResource([]string{"https://billing.acme.com"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := domain.ParseScope("invoices:read invoices:write")
	if err != nil {
		t.Fatal(err)
	}
	token, err := domain.NewClientCredentialsToken(id, base.ForTenant("acme"), portalID, audience, scope, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func signerKey(t *testing.T) (application.SignerKey, domain.PublicKey) {
	t.Helper()
	id, err := domain.ParseKeyID(keyID)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := jose.NewGenerator().Generate(id, domain.AlgorithmRS256)
	if err != nil {
		t.Fatal(err)
	}
	return application.SignerKey{ID: id, Algorithm: domain.AlgorithmRS256, Private: private}, public
}

// verify confere a assinatura de compact com public e devolve o JWS.
func verify(t *testing.T, compact string, public domain.PublicKey) (*gojose.JSONWebSignature, []byte) {
	t.Helper()
	var jwk gojose.JSONWebKey
	if err := json.Unmarshal(public.JWK(), &jwk); err != nil {
		t.Fatal(err)
	}
	jws, err := gojose.ParseSignedCompact(compact, []gojose.SignatureAlgorithm{gojose.RS256})
	if err != nil {
		t.Fatalf("o token não é um JWS compacto: %v", err)
	}
	payload, err := jws.Verify(jwk)
	if err != nil {
		t.Fatalf("a assinatura não confere com a chave publicada: %v", err)
	}
	return jws, payload
}

func TestSignProducesAnRFC9068AccessToken(t *testing.T) {
	t.Parallel()

	key, public := signerKey(t)
	compact, err := jose.NewSigner().Sign(accessToken(t), key)
	if err != nil {
		t.Fatalf("Sign = %v", err)
	}

	jws, payload := verify(t, compact, public)
	header := jws.Signatures[0].Header
	if header.KeyID != keyID || header.Algorithm != "RS256" || header.ExtraHeaders["typ"] != "at+jwt" {
		t.Errorf("cabeçalho com kid %q, alg %q e typ %v; quer %s, RS256 e at+jwt",
			header.KeyID, header.Algorithm, header.ExtraHeaders["typ"], keyID)
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"iss":       "https://auth.acme.com/t/acme",
		"sub":       portalID,
		"aud":       "https://billing.acme.com",
		"client_id": portalID,
		"scope":     "invoices:read invoices:write",
		"iat":       float64(issuedAt.Unix()),
		"exp":       float64(issuedAt.Add(domain.AccessTokenLifetime).Unix()),
		"jti":       jtiOne,
	}
	if len(claims) != len(want) {
		t.Errorf("claims = %v, quer só %v", claims, want)
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("claim %s = %v, quer %v", name, claims[name], value)
		}
	}
}

func TestSignRejectsUnusableKeys(t *testing.T) {
	t.Parallel()

	key, _ := signerKey(t)
	tests := map[string]application.SignerKey{
		"algoritmo sem suporte":  {ID: key.ID, Algorithm: "HS256", Private: key.Private},
		"chave que não é PKCS#8": {ID: key.ID, Algorithm: domain.AlgorithmRS256, Private: application.NewPrivateKey([]byte("x"))},
	}
	for name, bad := range tests {
		if compact, err := jose.NewSigner().Sign(accessToken(t), bad); err == nil {
			t.Errorf("%s: Sign = %q, quer erro", name, compact)
		}
	}
}

func TestSignErrorsNeverShowThePrivateKey(t *testing.T) {
	t.Parallel()

	secret := "material-privado"
	_, err := jose.NewSigner().Sign(accessToken(t), application.SignerKey{Algorithm: domain.AlgorithmRS256, Private: application.NewPrivateKey([]byte(secret))})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("Sign = %v, quer erro sem a chave", err)
	}
}

func TestSignIDTokenProducesAnOIDCIDToken(t *testing.T) {
	t.Parallel()

	key, public := signerKey(t)
	issuer := accessToken(t).Issuer
	nonce, err := domain.ParseNonce("n-0S6")
	if err != nil {
		t.Fatal(err)
	}
	authTime := issuedAt.Add(-time.Hour)
	compact, err := jose.NewSigner().SignIDToken(domain.NewIDToken(issuer, "ana", portalID, authTime, nonce, issuedAt), key)
	if err != nil {
		t.Fatalf("SignIDToken = %v", err)
	}

	jws, payload := verify(t, compact, public)
	if header := jws.Signatures[0].Header; header.KeyID != keyID || header.ExtraHeaders["typ"] != "JWT" {
		t.Errorf("cabeçalho com kid %q e typ %v; quer %s e JWT", header.KeyID, header.ExtraHeaders["typ"], keyID)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"iss": "https://auth.acme.com/t/acme", "sub": "ana", "aud": portalID, "nonce": "n-0S6",
		"iat": float64(issuedAt.Unix()), "exp": float64(issuedAt.Add(domain.IDTokenLifetime).Unix()), "auth_time": float64(authTime.Unix()),
	}
	if len(claims) != len(want) {
		t.Errorf("claims = %v, quer só %v", claims, want)
	}
	for name, value := range want {
		if claims[name] != value {
			t.Errorf("claim %s = %v, quer %v", name, claims[name], value)
		}
	}

	// O typ JWT impede que o id_token passe por access token.
	if _, err := jose.NewVerifier().Verify(compact, []domain.PublicKey{public}); !errors.Is(err, application.ErrUnverifiedToken) {
		t.Errorf("o id_token passou como access token: %v", err)
	}
}

func TestSignIDTokenOmitsAnEmptyNonce(t *testing.T) {
	t.Parallel()

	key, public := signerKey(t)
	token := domain.NewIDToken(accessToken(t).Issuer, "ana", portalID, issuedAt, domain.Nonce{}, issuedAt)
	compact, err := jose.NewSigner().SignIDToken(token, key)
	if err != nil {
		t.Fatal(err)
	}
	_, payload := verify(t, compact, public)
	if strings.Contains(string(payload), "nonce") {
		t.Errorf("payload = %s, quer sem nonce", payload)
	}
}
