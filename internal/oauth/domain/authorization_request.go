package domain

import (
	"errors"
	"fmt"
	"time"
)

// AuthorizationRequestLifetime é quanto um pedido de autorização espera o
// login e o consentimento (veja ADR 0010).
const AuthorizationRequestLifetime = 10 * time.Minute

const (
	// ErrInvalidRequestID indica um ID de pedido fora da forma canônica de UUID.
	ErrInvalidRequestID Error = "invalid_request_id"
	// ErrAuthorizationRequestNotFound indica um desafio ou verificador que não
	// é do passo em que o pedido está, ou que já foi usado.
	ErrAuthorizationRequestNotFound Error = "authorization_request_not_found"
	// ErrAuthorizationRequestExpired indica um pedido que passou de
	// AuthorizationRequestLifetime: o client precisa começar de novo.
	ErrAuthorizationRequestExpired Error = "authorization_request_expired"
)

// errNoUser é uma invariante: o consentimento e o código só vêm depois do
// login.
var errNoUser = errors.New("pedido de autorização sem usuário")

// RequestID identifica um pedido de autorização. Quem gera o valor é a
// infraestrutura; o domínio só o valida.
type RequestID struct {
	value string
}

// ParseRequestID valida raw e o devolve como RequestID.
func ParseRequestID(raw string) (RequestID, error) {
	if !uuidPattern.MatchString(raw) {
		return RequestID{}, fmt.Errorf("%w: %q", ErrInvalidRequestID, raw)
	}
	return RequestID{value: raw}, nil
}

func (id RequestID) String() string {
	return id.value
}

// AuthorizationStage é o passo em que o pedido espera.
type AuthorizationStage string

const (
	// StageStarted é o pedido recém-validado, antes de saber quem é o usuário.
	StageStarted AuthorizationStage = "started"
	// StageLogin espera o login no frontend.
	StageLogin AuthorizationStage = "login"
	// StageLoginAccepted espera o navegador voltar com o verificador do login.
	StageLoginAccepted AuthorizationStage = "login_accepted"
	// StageConsent espera o consentimento no frontend.
	StageConsent AuthorizationStage = "consent"
	// StageConsentAnswered espera o navegador voltar com o verificador do
	// consentimento.
	StageConsentAnswered AuthorizationStage = "consent_answered"
)

// AuthorizationParams são os parâmetros do /authorize, já validados.
type AuthorizationParams struct {
	ClientID      string
	RedirectURI   RedirectURI
	Scope         Scope
	Resource      Resource
	State         State
	CodeChallenge CodeChallenge
	// Nonce volta no id_token de um login com openid.
	Nonce Nonce
}

// AuthorizationRequest é um /authorize em andamento (veja ADR 0010). Ele fica
// preso ao navegador que o começou pelo Binding, o hash do cookie do pedido.
// Em cada passo que espera o frontend, só o hash do Challenge está gravado; em
// cada volta do navegador, só o do Verifier.
type AuthorizationRequest struct {
	ID       RequestID
	TenantID TenantID
	Params   AuthorizationParams
	Binding  TokenHash
	Stage    AuthorizationStage
	// Challenge é o desafio do passo atual, zero quando o passo não espera o
	// frontend.
	Challenge TokenHash
	// Verifier é o verificador que o navegador traz de volta, zero quando não
	// há um emitido.
	Verifier TokenHash
	// UserID e AuthTime existem depois do login.
	UserID   string
	AuthTime time.Time
	// Granted são as permissões efetivas que o consentimento mostra e o código
	// leva.
	Granted   Scope
	Consented bool
	CreatedAt time.Time
	ExpiresAt time.Time
}

// NewAuthorizationRequest começa um pedido preso ao navegador do cookie de
// hash binding.
func NewAuthorizationRequest(id RequestID, tenantID TenantID, params AuthorizationParams, binding TokenHash, now time.Time) AuthorizationRequest {
	return AuthorizationRequest{
		ID: id, TenantID: tenantID, Params: params, Binding: binding, Stage: StageStarted,
		CreatedAt: now, ExpiresAt: now.Add(AuthorizationRequestLifetime),
	}
}

// Authenticate registra o usuário de uma sessão que já existia.
func (r *AuthorizationRequest) Authenticate(userID string, authTime time.Time) {
	r.UserID, r.AuthTime = userID, authTime
}

// AwaitLogin passa a esperar o login com o desafio challenge.
func (r *AuthorizationRequest) AwaitLogin(challenge TokenHash) {
	r.Stage, r.Challenge, r.Verifier = StageLogin, challenge, TokenHash{}
}

// Awaiting confere se o pedido espera o frontend no passo stage com o desafio
// challenge, e se ainda vale em now. Devolve ErrAuthorizationRequestNotFound
// ou ErrAuthorizationRequestExpired.
func (r AuthorizationRequest) Awaiting(stage AuthorizationStage, challenge TokenHash, now time.Time) error {
	return r.expect(stage, r.Challenge, challenge, now)
}

// AcceptLogin registra o login do usuário, consome o desafio e emite o
// verificador que o navegador traz de volta.
func (r *AuthorizationRequest) AcceptLogin(challenge TokenHash, userID string, verifier TokenHash, now time.Time) error {
	if err := r.Awaiting(StageLogin, challenge, now); err != nil {
		return err
	}
	r.Authenticate(userID, now)
	r.Stage, r.Challenge, r.Verifier = StageLoginAccepted, TokenHash{}, verifier
	return nil
}

// AwaitConsent passa a esperar o consentimento de granted, as permissões
// efetivas do usuário, com o desafio challenge.
func (r *AuthorizationRequest) AwaitConsent(granted Scope, challenge TokenHash) error {
	if r.UserID == "" {
		return errNoUser
	}
	r.Granted = granted
	r.Stage, r.Challenge, r.Verifier = StageConsent, challenge, TokenHash{}
	return nil
}

// AnswerConsent registra a resposta do usuário, consome o desafio e emite o
// verificador que o navegador traz de volta.
func (r *AuthorizationRequest) AnswerConsent(challenge TokenHash, accepted bool, verifier TokenHash, now time.Time) error {
	if err := r.Awaiting(StageConsent, challenge, now); err != nil {
		return err
	}
	r.Consented = accepted
	r.Stage, r.Challenge, r.Verifier = StageConsentAnswered, TokenHash{}, verifier
	return nil
}

// Resume confere a volta do navegador: o verificador do passo e o cookie do
// pedido. Consome o verificador e devolve o passo de onde o navegador volta,
// StageLoginAccepted ou StageConsentAnswered. Sem o cookie de quem começou, o
// verificador não serve, o que impede o CSRF de login.
func (r *AuthorizationRequest) Resume(verifier, binding TokenHash, now time.Time) (AuthorizationStage, error) {
	stage := r.Stage
	if stage != StageLoginAccepted && stage != StageConsentAnswered {
		return "", fmt.Errorf("%w: pedido %s no passo %s", ErrAuthorizationRequestNotFound, r.ID, stage)
	}
	if err := r.expect(stage, r.Verifier, verifier, now); err != nil {
		return "", err
	}
	if !r.Binding.Matches(binding) {
		return "", fmt.Errorf("%w: pedido %s voltou em outro navegador", ErrAuthorizationRequestNotFound, r.ID)
	}
	r.Verifier = TokenHash{}
	return stage, nil
}

// expect confere o passo, o token apresentado contra o gravado e o prazo do pedido.
func (r AuthorizationRequest) expect(stage AuthorizationStage, stored, presented TokenHash, now time.Time) error {
	if r.Stage != stage || !stored.Matches(presented) {
		return fmt.Errorf("%w: pedido %s no passo %s", ErrAuthorizationRequestNotFound, r.ID, r.Stage)
	}
	if !now.Before(r.ExpiresAt) {
		return fmt.Errorf("%w: pedido %s venceu em %s", ErrAuthorizationRequestExpired, r.ID, r.ExpiresAt)
	}
	return nil
}
