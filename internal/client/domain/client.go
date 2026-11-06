package domain

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// DefaultSecretGrace é por quanto tempo o segredo anterior a uma rotação
	// continua valendo, quando o pedido não diz (veja ADR 0008).
	DefaultSecretGrace = 24 * time.Hour
	// MaxSecretGrace limita o período de graça: um segredo vazado não pode
	// seguir útil por muito tempo depois da rotação.
	MaxSecretGrace = 7 * 24 * time.Hour
)

const (
	// ErrPublicClientSecret indica um segredo num client do tipo public, que não
	// tem como guardá-lo.
	ErrPublicClientSecret Error = "public_client"
	// ErrInvalidSecretGrace indica um período de graça negativo ou acima de
	// MaxSecretGrace.
	ErrInvalidSecretGrace Error = "invalid_secret_grace"
)

// ErrSecretRequired indica um client do tipo confidential sem segredo. É uma
// invariante interna: quem cria o client sempre gera o segredo.
var ErrSecretRequired = errors.New("client do tipo confidential precisa de segredo")

// Client é uma aplicação registrada no tenant para usar o OAuth.
type Client struct {
	ID       ClientID
	TenantID TenantID
	Name     Name
	Settings Settings
	// Secrets tem o segredo atual primeiro e, durante o período de graça de
	// uma rotação, o anterior. Fica vazio num client do tipo public.
	Secrets []Secret
	// Scopes são os scopes permitidos e o conjunto padrão, que apontam para
	// permissões de APIs do tenant.
	Scopes    ClientScopes
	CreatedAt time.Time
	UpdatedAt time.Time
}

// NewClient cria um client em now. Um client do tipo confidential nasce com
// hash como segredo atual; um do tipo public, com hash zero. Devolve
// ErrSecretRequired ou ErrPublicClientSecret quando o hash não combina com o
// tipo.
func NewClient(id ClientID, tenantID TenantID, name Name, settings Settings, hash SecretHash, now time.Time) (Client, error) {
	if err := checkSecretForType(settings.Type, hash); err != nil {
		return Client{}, err
	}
	client := Client{ID: id, TenantID: tenantID, Name: name, Settings: settings, CreatedAt: now, UpdatedAt: now}
	if hash != (SecretHash{}) {
		client.Secrets = []Secret{{Hash: hash}}
	}
	return client, nil
}

func checkSecretForType(clientType ClientType, hash SecretHash) error {
	hasSecret := hash != (SecretHash{})
	switch {
	case clientType == ClientTypePublic && hasSecret:
		return ErrPublicClientSecret
	case clientType == ClientTypeConfidential && !hasSecret:
		return ErrSecretRequired
	default:
		return nil
	}
}

// Update troca o nome e as redirect URIs, que passam de novo pelas regras das
// Settings. Tipo e grants não mudam. Sem mudança, não toca UpdatedAt. Devolve
// os erros de NewSettings, sem alterar o client, se as URIs não servem aos
// grants.
func (c *Client) Update(name Name, uris RedirectURIs, now time.Time) error {
	settings, err := NewSettings(c.Settings.Type, c.Settings.Grants, uris)
	if err != nil {
		return err
	}
	if name == c.Name && slices.Equal(uris, c.Settings.RedirectURIs) {
		return nil
	}
	c.Name = name
	c.Settings = settings
	c.UpdatedAt = now
	return nil
}

// RotateSecret troca o segredo atual por hash. O anterior continua valendo até
// now + grace, e o que já estava em período de graça deixa de valer: nunca há
// mais de dois. Com grace zero, o anterior para de valer na hora.
func (c *Client) RotateSecret(hash SecretHash, now time.Time, grace time.Duration) error {
	if err := checkSecretForType(c.Settings.Type, hash); err != nil {
		return err
	}
	if grace < 0 || grace > MaxSecretGrace {
		return fmt.Errorf("%w: %s", ErrInvalidSecretGrace, grace)
	}
	secrets := []Secret{{Hash: hash}}
	if grace > 0 && len(c.Secrets) > 0 {
		secrets = append(secrets, Secret{Hash: c.Secrets[0].Hash, ExpiresAt: now.Add(grace)})
	}
	c.Secrets = secrets
	c.UpdatedAt = now
	return nil
}

// ValidSecrets devolve os hashes que autenticam em now, o atual primeiro.
func (c Client) ValidSecrets(now time.Time) []SecretHash {
	var hashes []SecretHash
	for _, secret := range c.Secrets {
		if secret.ValidAt(now) {
			hashes = append(hashes, secret.Hash)
		}
	}
	return hashes
}
