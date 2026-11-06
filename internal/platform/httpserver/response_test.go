package httpserver_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// businessError é como um contexto declara os seus erros.
type businessError string

func (e businessError) Error() string { return string(e) }
func (e businessError) Code() string  { return string(e) }

const (
	errInvalidThing  businessError = "invalid_thing"
	errThingNotFound businessError = "thing_not_found"
	errThingTaken    businessError = "thing_taken"
)

func respondError(logs *bytes.Buffer, err error) *httptest.ResponseRecorder {
	responder := httpserver.NewResponder(
		slog.New(slog.NewTextHandler(logs, nil)), "things",
		httpserver.ErrorStatus{Err: errThingNotFound, Status: http.StatusNotFound},
		httpserver.ErrorStatus{Err: errThingTaken, Status: http.StatusConflict},
	)
	rec := httptest.NewRecorder()
	responder.Error(rec, httptest.NewRequest(http.MethodGet, "/things/1", http.NoBody), err)
	return rec
}

func TestResponderErrorRespondsCodeAndStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		err    error
		status int
		body   string
	}{
		{"sem status declarado responde 400", errInvalidThing, http.StatusBadRequest, `{"error":"invalid_thing"}`},
		{"status declarado", errThingNotFound, http.StatusNotFound, `{"error":"thing_not_found"}`},
		{"embrulhado", fmt.Errorf("lendo: %w", errThingTaken), http.StatusConflict, `{"error":"thing_taken"}`},
		{"vale o primeiro código da cadeia", fmt.Errorf("%w: %w", errInvalidThing, errThingNotFound), http.StatusBadRequest, `{"error":"invalid_thing"}`},
		{"JSON inválido", httpserver.ErrInvalidJSON, http.StatusBadRequest, `{"error":"invalid_json"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var logs bytes.Buffer
			rec := respondError(&logs, tt.err)

			if rec.Code != tt.status || strings.TrimSpace(rec.Body.String()) != tt.body {
				t.Errorf("resposta = %d %s, quer %d %s", rec.Code, rec.Body, tt.status, tt.body)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, quer application/json", got)
			}
			if logs.Len() != 0 {
				t.Errorf("log = %q, erro de negócio não vai para o log", logs.String())
			}
		})
	}
}

func TestResponderErrorHidesErrorWithoutCode(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	rec := respondError(&logs, errors.New("conexão recusada"))

	if want := `{"error":"internal_error"}`; rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("resposta = %d %s, quer 500 %s", rec.Code, rec.Body, want)
	}
	for _, want := range []string{"conexão recusada", "things", "/things/1"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log = %q, quer %q", logs.String(), want)
		}
	}
}

func TestResponderJSONWritesStatusAndBody(t *testing.T) {
	t.Parallel()

	responder := httpserver.NewResponder(slog.New(slog.DiscardHandler), "things")
	rec := httptest.NewRecorder()
	responder.JSON(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody), http.StatusCreated, map[string]string{"id": "1"})

	if want := `{"id":"1"}`; rec.Code != http.StatusCreated || strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("resposta = %d %s, quer 201 %s", rec.Code, rec.Body, want)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, quer application/json", got)
	}
}

type thingRequest struct {
	Name string `json:"name"`
}

func decode(body string) (thingRequest, error) {
	var dst thingRequest
	err := httpserver.DecodeJSON(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), &dst)
	return dst, err
}

func TestDecodeJSONReadsOneObject(t *testing.T) {
	t.Parallel()

	got, err := decode(`{"name":"ana"}`)
	if err != nil || got.Name != "ana" {
		t.Errorf("decode = %+v, %v, quer o nome ana", got, err)
	}
}

func TestDecodeJSONRejectsAnythingElse(t *testing.T) {
	t.Parallel()

	tooLarge := `{"name":"` + strings.Repeat("a", 64<<10) + `"}`
	for _, body := range []string{"", "{", `{"name":"ana","extra":1}`, `{"name":"ana"}{}`, `[]`, tooLarge} {
		if _, err := decode(body); !errors.Is(err, httpserver.ErrInvalidJSON) {
			t.Errorf("decode(%.20q) = %v, quer ErrInvalidJSON", body, err)
		}
	}
}
