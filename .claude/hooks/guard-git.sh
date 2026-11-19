#!/usr/bin/env bash
# PreToolUse (Bash): impede commit e push direto na main.
# A main não tem proteção no GitHub, então a regra do AGENTS.md é garantida aqui.
# Exit 2 bloqueia o comando e devolve a mensagem ao agente.

input=$(cat)
cmd=$(jq -r '.tool_input.command // empty' <<<"$input" 2>/dev/null)
[[ "$cmd" =~ (^|[^[:alnum:]_-])git[[:space:]] ]] || exit 0

# `git` seguido, opcionalmente, de `-C <dir>`, antes do subcomando.
git_sub='git([[:space:]]+-C[[:space:]]+[^[:space:]]+)?[[:space:]]+'

# A branch checada é a do repositório em que o comando roda, não a do projeto
# da sessão: o agente pode trabalhar em outro repositório. Vale o `git -C <dir>`
# do comando; sem ele, o cwd da entrada do hook.
root=$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null)
root="${root:-${CLAUDE_PROJECT_DIR:-$(pwd)}}"
if [[ "$cmd" =~ git[[:space:]]+-C[[:space:]]+([^[:space:]]+) ]]; then
  dir="${BASH_REMATCH[1]}"
  [[ "$dir" == /* ]] || dir="$root/$dir"
  root="$dir"
fi
branch=$(git -C "$root" branch --show-current 2>/dev/null)

block() {
  echo "Bloqueado: $1 (veja AGENTS.md)." >&2
  exit 2
}

on_main="Crie uma branch <tipo>/<descricao> (feat/, fix/, docs/...) a partir da main e abra um PR"

# Tipos do Conventional Commits, os mesmos aceitos no título do PR.
pattern='^(feat|fix|docs|refactor|test|ci|build|chore)/[a-z0-9]+(-[a-z0-9]+)*$'

commit_re="${git_sub}commit"
commit_or_push_re="${git_sub}(commit|push)"
push_re="${git_sub}push"
# Refspec explícito para a main: "origin main", "HEAD:main", "x:refs/heads/main".
push_main_re="${git_sub}push[^;&|]*([[:space:]]|:|refs/heads/)main([[:space:]]|$|[;&|])"

if [[ "$branch" == "main" && "$cmd" =~ $commit_re ]]; then
  block "commit direto na main. $on_main"
fi

# Branch vazia é HEAD destacado (rebase em andamento, por exemplo): não checa.
if [[ -n "$branch" && "$branch" != "main" && ! "$branch" =~ $pattern && "$cmd" =~ $commit_or_push_re ]]; then
  block "a branch \"$branch\" não segue o padrão <tipo>/<descricao-em-kebab-case>. Renomeie com git branch -m <tipo>/<descricao>"
fi

if [[ "$cmd" =~ $push_re ]]; then
  if [[ "$cmd" =~ $push_main_re ]]; then
    block "push para a main. $on_main"
  fi
  # Push sem refspec estando na main.
  if [[ "$branch" == "main" ]]; then
    block "push estando na main. $on_main"
  fi
fi

exit 0
