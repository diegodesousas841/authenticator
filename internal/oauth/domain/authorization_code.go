package domain

import (
	"fmt"
	"slices"
	"time"
)

const (
	// AuthorizationCodeLifetime é a vida do código: só o tempo de o client o
	// trocar no /token (veja ADR 0010).
	AuthorizationCodeLifetime = time.Minute
	// SessionLifetime é a vida da sessão de login no navegador (veja ADR 0010).
	SessionLifetime = 12 * time.Hour
)

// GrantAuthorizationCode é o login do usuário pelo navegador, com PKCE.
const GrantAuthorizationCode GrantType = "authorization_code"

// AuthorizationCode é o código que o client troca no /token. Ele guarda tudo o
// que o pedido decidiu, e o Hash é a única forma do código no banco.
type AuthorizationCode struct {
	Hash          TokenHash
	TenantID      TenantID
	ClientID      string
	UserID        string
	RedirectURI   RedirectURI
	Resource      Resource
	Scope         Scope
	CodeChallenge CodeChallenge
	Nonce         Nonce
	AuthTime      time.Time
	ExpiresAt     time.Time
}

// IssueCode emite o código de um pedido com usuário e permissões. Um pedido
// sem nenhuma permissão é recusado com ErrInvalidScope.
func IssueCode(req AuthorizationRequest, hash TokenHash, now time.Time) (AuthorizationCode, error) {
	if req.UserID == "" {
		return AuthorizationCode{}, errNoUser
	}
	if req.Granted.IsEmpty() {
		return AuthorizationCode{}, fmt.Errorf("%w: nenhuma permissão em %s", ErrInvalidScope, req.Params.Resource)
	}
	return AuthorizationCode{
		Hash: hash, TenantID: req.TenantID, ClientID: req.Params.ClientID, UserID: req.UserID,
		RedirectURI: req.Params.RedirectURI, Resource: req.Params.Resource, Scope: req.Granted,
		CodeChallenge: req.Params.CodeChallenge, Nonce: req.Params.Nonce, AuthTime: req.AuthTime, ExpiresAt: now.Add(AuthorizationCodeLifetime),
	}, nil
}

// Redeem confere a troca do código no /token: o mesmo client e o mesmo
// redirect_uri do /authorize, o code_verifier do PKCE e o prazo. Qualquer
// falha é ErrInvalidGrant, sem dizer qual (RFC 6749, seção 5.2).
func (c AuthorizationCode) Redeem(clientID, redirectURI, verifier string, now time.Time) error {
	if !now.Before(c.ExpiresAt) {
		return fmt.Errorf("%w: código venceu em %s", ErrInvalidGrant, c.ExpiresAt)
	}
	if clientID != c.ClientID || redirectURI != c.RedirectURI.String() {
		return fmt.Errorf("%w: código de outro client ou de outro redirect_uri", ErrInvalidGrant)
	}
	return c.CodeChallenge.Verify(verifier)
}

// NewAuthorizationCodeToken monta o access token do usuário do código: o sub é
// o usuário, e o client_id, o client que o pediu (RFC 9068, seção 2.2).
func NewAuthorizationCodeToken(id TokenID, issuer Issuer, code AuthorizationCode, now time.Time) (AccessToken, error) {
	token, err := NewClientCredentialsToken(id, issuer, code.ClientID, code.Resource, code.Scope, now)
	if err != nil {
		return AccessToken{}, err
	}
	token.Subject = code.UserID
	return token, nil
}

// LoginSession é a sessão de login de um navegador no tenant, que evita pedir
// a senha a cada /authorize. Hash é o do cookie de sessão.
type LoginSession struct {
	Hash      TokenHash
	TenantID  TenantID
	UserID    string
	AuthTime  time.Time
	ExpiresAt time.Time
}

// NewLoginSession abre a sessão do usuário que entrou em authTime.
func NewLoginSession(hash TokenHash, tenantID TenantID, userID string, authTime time.Time) LoginSession {
	return LoginSession{Hash: hash, TenantID: tenantID, UserID: userID, AuthTime: authTime, ExpiresAt: authTime.Add(SessionLifetime)}
}

// ActiveAt diz se a sessão ainda vale em now.
func (s LoginSession) ActiveAt(now time.Time) bool {
	return now.Before(s.ExpiresAt)
}

// Consent são as permissões que o usuário já aprovou para o client numa API.
type Consent struct {
	TenantID  TenantID
	UserID    string
	ClientID  string
	Resource  Resource
	Scope     Scope
	UpdatedAt time.Time
}

// Covers diz se o consentimento já inclui todas as permissões de scope: só uma
// permissão nova faz o consentimento ser pedido de novo.
func (c Consent) Covers(scope Scope) bool {
	for _, token := range scope.tokens {
		if !slices.Contains(c.Scope.tokens, token) {
			return false
		}
	}
	return true
}

// Including devolve o consentimento com as permissões de scope somadas às já
// aprovadas.
func (c Consent) Including(scope Scope, now time.Time) Consent {
	merged := Scope{tokens: slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(c.Scope.tokens), scope.tokens...))))}
	c.Scope, c.UpdatedAt = merged, now
	return c
}
