package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const familyOne = "8a7b6c5d-4e3f-4a1b-9c8d-7e6f5a4b3c2d"

func mustScope(t *testing.T, raw string) domain.Scope {
	t.Helper()
	scope, err := domain.ParseScope(raw)
	if err != nil {
		t.Fatalf("ParseScope(%q): %v", raw, err)
	}
	return scope
}

// family é a família aberta pelo código de issue, com as permissões de ler e
// escrever faturas.
func family(t *testing.T) domain.RefreshFamily {
	t.Helper()
	id, err := domain.ParseFamilyID(familyOne)
	if err != nil {
		t.Fatalf("ParseFamilyID: %v", err)
	}
	code := issue(t)
	code.Scope = mustScope(t, "invoices:read invoices:write")
	return domain.NewRefreshFamily(id, code, startedAt)
}

func TestParseFamilyIDAcceptsOnlyCanonicalUUID(t *testing.T) {
	t.Parallel()

	if id, err := domain.ParseFamilyID(familyOne); err != nil || id.String() != familyOne {
		t.Errorf("ParseFamilyID = %q, %v", id, err)
	}
	if _, err := domain.ParseFamilyID("8A7B6C5D-4E3F-4A1B-9C8D-7E6F5A4B3C2D"); !errors.Is(err, domain.ErrInvalidFamilyID) {
		t.Errorf("ParseFamilyID em maiúsculas = %v, quer ErrInvalidFamilyID", err)
	}
}

func TestParseGrantTypeAcceptsRefreshToken(t *testing.T) {
	t.Parallel()

	grant, err := domain.ParseGrantType("refresh_token")
	if err != nil || grant != domain.GrantRefreshToken {
		t.Errorf("ParseGrantType = %q, %v", grant, err)
	}
}

func TestNewRefreshFamilyKeepsTheCodeGrantForThirtyDays(t *testing.T) {
	t.Parallel()

	f, code := family(t), issue(t)
	if f.ClientID != code.ClientID || f.UserID != code.UserID || f.Resource != code.Resource ||
		f.Scope.String() != "invoices:read invoices:write" || !f.AuthTime.Equal(code.AuthTime) || f.TenantID != code.TenantID {
		t.Errorf("família = %+v", f)
	}
	if !f.CreatedAt.Equal(startedAt) || !f.ExpiresAt.Equal(startedAt.Add(domain.RefreshFamilyLifetime)) {
		t.Errorf("família de %s a %s", f.CreatedAt, f.ExpiresAt)
	}
}

func TestIssueRefreshTokenBelongsToTheFamilyAndIsUnused(t *testing.T) {
	t.Parallel()

	f := family(t)
	token := f.Issue(hashOf(t, opaqueA), startedAt)
	if token.FamilyID != f.ID || token.Hash != hashOf(t, opaqueA) || !token.CreatedAt.Equal(startedAt) || token.Used {
		t.Errorf("refresh = %+v", token)
	}
}

func TestRefreshKeepsTheFamilyScopeOrNarrowsIt(t *testing.T) {
	t.Parallel()

	f := family(t)
	token := f.Issue(hashOf(t, opaqueA), startedAt)
	later := startedAt.Add(time.Hour)

	scope, err := f.Refresh(token, portalID, domain.Scope{}, nil, later)
	if err != nil || scope.String() != "invoices:read invoices:write" {
		t.Errorf("Refresh sem scope = %q, %v", scope, err)
	}
	scope, err = f.Refresh(token, portalID, mustScope(t, "invoices:read"), []string{billingAt}, later)
	if err != nil || scope.String() != "invoices:read" {
		t.Errorf("Refresh com scope menor = %q, %v", scope, err)
	}
}

func TestRefreshRejectsWhatTheFamilyDoesNotAllow(t *testing.T) {
	t.Parallel()

	f := family(t)
	token := f.Issue(hashOf(t, opaqueA), startedAt)
	used := token
	used.Used = true
	later := startedAt.Add(time.Hour)

	tests := []struct {
		name      string
		token     domain.RefreshToken
		clientID  string
		scope     domain.Scope
		resources []string
		now       time.Time
		want      error
	}{
		{"família vencida", token, portalID, domain.Scope{}, nil, f.ExpiresAt, domain.ErrInvalidGrant},
		{"outro client", token, "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a", domain.Scope{}, nil, later, domain.ErrInvalidGrant},
		{"permissão que a família não tem", token, portalID, mustScope(t, "invoices:delete"), nil, later, domain.ErrInvalidScope},
		{"outra API", token, portalID, domain.Scope{}, []string{"https://crm.acme.com"}, later, domain.ErrInvalidTarget},
		{"dois resources", token, portalID, domain.Scope{}, []string{billingAt, billingAt}, later, domain.ErrInvalidTarget},
		{"refresh já usado", used, portalID, domain.Scope{}, nil, later, domain.ErrInvalidGrant},
	}
	for _, tt := range tests {
		if _, err := f.Refresh(tt.token, tt.clientID, tt.scope, tt.resources, tt.now); !errors.Is(err, tt.want) {
			t.Errorf("%s: Refresh = %v, quer %v", tt.name, err, tt.want)
		}
	}
}

func TestRefreshOfAUsedTokenIsReuse(t *testing.T) {
	t.Parallel()

	f := family(t)
	token := f.Issue(hashOf(t, opaqueA), startedAt)
	token.Used = true
	_, err := f.Refresh(token, portalID, domain.Scope{}, nil, startedAt.Add(time.Hour))
	if !errors.Is(err, domain.ErrRefreshTokenReused) || !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("Refresh de refresh usado = %v, quer ErrRefreshTokenReused e ErrInvalidGrant", err)
	}

	// Um refresh de outro client não é reuso: quem o apresenta não é o dono.
	_, err = f.Refresh(token, "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a", domain.Scope{}, nil, startedAt.Add(time.Hour))
	if errors.Is(err, domain.ErrRefreshTokenReused) {
		t.Errorf("Refresh usado de outro client = %v, não quer ErrRefreshTokenReused", err)
	}
}

func TestNewRefreshedTokenIsTheUserTokenWithTheGivenScope(t *testing.T) {
	t.Parallel()

	id, issuer, _, _ := clientCredentialsParts(t)
	f := family(t)
	now := startedAt.Add(time.Hour)
	token, err := domain.NewRefreshedToken(id, issuer, f, mustScope(t, "invoices:read"), now)
	if err != nil {
		t.Fatalf("NewRefreshedToken = %v", err)
	}
	if token.Subject != f.UserID || token.ClientID != f.ClientID || token.Audience != f.Resource ||
		token.Scope.String() != "invoices:read" || !token.IssuedAt.Equal(now) {
		t.Errorf("token = %+v", token)
	}
	if _, err := domain.NewRefreshedToken(id, issuer, f, domain.Scope{}, now); !errors.Is(err, domain.ErrInvalidScope) {
		t.Errorf("NewRefreshedToken sem permissão = %v, quer ErrInvalidScope", err)
	}
}

func TestIsCompactJWTRecognizesTheThreeParts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want bool
	}{
		{"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJl", true},
		{opaqueA, false},
		{"a.b", false},
		{"a..c", false},
		{"a.b.c.d", false},
		{"a b.c.d", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := domain.IsCompactJWT(tt.raw); got != tt.want {
			t.Errorf("IsCompactJWT(%q) = %v, quer %v", tt.raw, got, tt.want)
		}
	}
}
