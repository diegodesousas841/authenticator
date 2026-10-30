#!/usr/bin/env bash
# PostToolUse: formata o arquivo .go que o agente acabou de editar.
# Nunca bloqueia o agente. Dependência faltando: avisa (exit 1, não bloqueante).
# Erro de formatação (ex.: sintaxe inválida) é ignorado; o `make check` pega.

if ! command -v jq >/dev/null; then
  echo "format-go: jq não encontrado no PATH; arquivo não formatado" >&2
  exit 1
fi

file=$(jq -r '.tool_input.file_path // empty')
[[ "$file" == *.go ]] || exit 0

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
rel="${file#"$root"/}"
[[ "$rel" != /* ]] || exit 0 # fora do projeto

if [[ "${DEV_CONTAINER:-}" != "1" ]] && ! docker info >/dev/null 2>&1; then
  echo "format-go: Docker indisponível; arquivo não formatado" >&2
  exit 1
fi

make -s -C "$root" fmt-file FILE="$rel" >/dev/null 2>&1
exit 0
