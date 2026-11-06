package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// maxBodyBytes limita o corpo das requisições, que são sempre pequenas.
const maxBodyBytes = 64 << 10

// Error é um erro de negócio deste pacote. O valor é o código exposto na API.
type Error string

func (e Error) Error() string { return string(e) }

// Code devolve o código exposto na API.
func (e Error) Code() string { return string(e) }

// ErrInvalidJSON indica um corpo que não é exatamente um objeto JSON com os
// campos esperados.
const ErrInvalidJSON Error = "invalid_json"

// internalErrorCode é o que a API responde a um erro sem código, para não
// expor o detalhe.
const internalErrorCode = "internal_error"

// coded é um erro com código exposto na API, como o domain.Error de cada
// contexto, que o satisfaz sem importar este pacote (veja ADR 0009).
type coded interface {
	error
	Code() string
}

// ErrorStatus liga um erro de negócio a um status diferente do padrão, 400.
type ErrorStatus struct {
	Err    error
	Status int
}

type errorResponse struct {
	Error string `json:"error"`
}

// Responder escreve as respostas JSON da API de um contexto.
type Responder struct {
	logger   *slog.Logger
	api      string
	statuses []ErrorStatus
}

// NewResponder monta o Responder. logger registra os erros internos, que não
// vão para o cliente, e api os identifica no log.
func NewResponder(logger *slog.Logger, api string, statuses ...ErrorStatus) *Responder {
	return &Responder{logger: logger, api: api, statuses: statuses}
}

// Error responde o código do erro, com o status declarado para ele ou 400. Um
// erro sem código vira 500 com código genérico, e o detalhe vai só para o log.
func (rs *Responder) Error(w http.ResponseWriter, r *http.Request, err error) {
	var business coded
	if !errors.As(err, &business) {
		rs.logger.ErrorContext(r.Context(), "erro interno na API", "api", rs.api, "erro", err, "rota", r.URL.Path)
		rs.JSON(w, r, http.StatusInternalServerError, errorResponse{Error: internalErrorCode})
		return
	}
	rs.JSON(w, r, rs.statusOf(business), errorResponse{Error: business.Code()})
}

func (rs *Responder) statusOf(err error) int {
	for _, known := range rs.statuses {
		if errors.Is(err, known.Err) {
			return known.Status
		}
	}
	return http.StatusBadRequest
}

// JSON responde body com o status.
func (rs *Responder) JSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		rs.logger.WarnContext(r.Context(), "escrevendo resposta", "erro", err)
	}
}

// DecodeJSON lê exatamente um objeto JSON com os campos de dst. Devolve
// ErrInvalidJSON, embrulhado, para qualquer outro corpo.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidJSON, err)
	}
	if dec.More() {
		return ErrInvalidJSON
	}
	return nil
}
