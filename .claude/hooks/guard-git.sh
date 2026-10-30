#!/usr/bin/env bash
# PreToolUse (Bash): impede commit e push direto na main.
# A main não tem proteção no GitHub, então a regra do AGENTS.md é garantida aqui.
# Exit 2 bloqueia o comando e devolve a mensagem ao agente.

cmd=$(jq -r '.tool_input.command // empty' 2>/dev/null)
[[ "$cmd" =~ (^|[^[:alnum:]_-])git[[:space:]] ]] || exit 0

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
branch=$(git -C "$root" branch --show-current 2>/dev/null)

block() {
  echo "Bloqueado: $1 (veja AGENTS.md)." >&2
  exit 2
}

on_main="Crie uma branch <tipo>/<descricao> (feat/, fix/, docs/...) a partir da main e abra um PR"

# Tipos do Conventional Commits, os mesmos aceitos no título do PR.
pattern='^(feat|fix|docs|refactor|test|ci|build|chore)/[a-z0-9]+(-[a-z0-9]+)*$'

if [[ "$branch" == "main" && "$cmd" =~ git[[:space:]]+commit ]]; then
  block "commit direto na main. $on_main"
fi

# Branch vazia é HEAD destacado (rebase em andamento, por exemplo): não checa.
if [[ -n "$branch" && "$branch" != "main" && ! "$branch" =~ $pattern && "$cmd" =~ git[[:space:]]+(commit|push) ]]; then
  block "a branch \"$branch\" não segue o padrão <tipo>/<descricao-em-kebab-case>. Renomeie com git branch -m <tipo>/<descricao>"
fi

if [[ "$cmd" =~ git[[:space:]]+push ]]; then
  # Refspec explícito para a main: "origin main", "HEAD:main", "x:refs/heads/main".
  if [[ "$cmd" =~ git[[:space:]]+push[^\;\&\|]*([[:space:]]|:|refs/heads/)main([[:space:]]|$|[\;\&\|]) ]]; then
    block "push para a main. $on_main"
  fi
  # Push sem refspec estando na main.
  if [[ "$branch" == "main" ]]; then
    block "push estando na main. $on_main"
  fi
fi

exit 0
