package domain_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

var createdAt = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)

func TestNewUserKeepsFieldsAndCreationTime(t *testing.T) {
	t.Parallel()

	user := newUser(t)
	if user.ID.String() != userID || user.TenantID.String() != tenantID {
		t.Errorf("ID, TenantID = %s, %s; quer %s, %s", user.ID, user.TenantID, userID, tenantID)
	}
	if user.Email.String() != "ana@acme.com" || user.Name.String() != "Ana" || user.PasswordHash.Encoded() != encodedHash {
		t.Errorf("NewUser = %+v, quer ana@acme.com, Ana e o hash dado", user)
	}
	if !user.CreatedAt.Equal(createdAt) || !user.UpdatedAt.Equal(createdAt) {
		t.Errorf("CreatedAt, UpdatedAt = %s, %s; quer os dois %s", user.CreatedAt, user.UpdatedAt, createdAt)
	}
}

func TestUserDoesNotExposePasswordHashWhenFormatted(t *testing.T) {
	t.Parallel()

	if out := fmt.Sprintf("%+v", newUser(t)); strings.Contains(out, "aGFzaA") {
		t.Errorf("Sprintf(%%+v, user) = %q, expõe o hash", out)
	}
}

func newUser(t *testing.T) domain.User {
	t.Helper()

	id, err := domain.ParseUserID(userID)
	if err != nil {
		t.Fatalf("ParseUserID: %v", err)
	}
	tenant, err := domain.ParseTenantID(tenantID)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	email, err := domain.NewEmail("ana@acme.com")
	if err != nil {
		t.Fatalf("NewEmail: %v", err)
	}
	name, err := domain.NewName("Ana")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	hash, err := domain.ParsePasswordHash(encodedHash)
	if err != nil {
		t.Fatalf("ParsePasswordHash: %v", err)
	}
	return domain.NewUser(id, tenant, email, name, hash, createdAt)
}
