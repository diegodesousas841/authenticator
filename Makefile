# Fora do container, os comandos Go rodam no serviço `dev` do compose:
# via `exec` se ele estiver de pé (`make up`, mais rápido), senão num container
# descartável. Dentro do container (DEV_CONTAINER=1), rodam direto.
# RUN_PORTS é o mesmo RUN, mas publicando as portas do compose (para o `make run`).
ifeq ($(DEV_CONTAINER),1)
RUN :=
RUN_PORTS :=
else ifneq ($(shell docker compose ps --status running -q dev 2>/dev/null),)
RUN := docker compose exec dev
RUN_PORTS := $(RUN)
else
RUN := docker compose --progress quiet run --rm dev
RUN_PORTS := docker compose --progress quiet run --rm --service-ports dev
endif

# Em host Linux, o usuário do container recebe o mesmo UID/GID do host para que
# os arquivos criados no bind mount tenham o dono certo. No Docker Desktop
# (macOS/Windows) o compartilhamento de arquivos já resolve isso.
ifneq ($(DEV_CONTAINER),1)
ifeq ($(shell uname -s),Linux)
export USER_UID ?= $(shell id -u)
export USER_GID ?= $(shell id -g)
endif
endif

.DEFAULT_GOAL := help

.PHONY: help
help: ## Lista os comandos disponíveis
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

.PHONY: image
image: ## Constrói a imagem do ambiente de desenvolvimento
	docker compose build

.PHONY: up
up: ## Deixa o container de desenvolvimento e o banco de pé (acelera os comandos)
	docker compose up -d --wait dev

.PHONY: down
down: ## Para os containers (mantém os caches e os dados do banco)
	docker compose down

.PHONY: shell
shell: ## Abre um shell no container de desenvolvimento
	docker compose --progress quiet run --rm dev bash

.PHONY: build
build: ## Compila todos os pacotes
	$(RUN) go build ./...

# Entrypoint executado pelo `make run` (diretório em cmd/).
CMD ?= api

# Compila e dá `exec` no binário, em vez de `go run`: assim SIGINT/SIGTERM
# chegam direto à aplicação e o graceful shutdown pode ser exercitado.
.PHONY: run
run: ## Executa um entrypoint: make run CMD=api ARGS="..."
	$(RUN_PORTS) sh -c 'go build -o /tmp/$(CMD) ./cmd/$(CMD) && exec /tmp/$(CMD) $(ARGS)'

# Compila o cmd/migrate e dá `exec` nele, como o `run`: o sinal chega direto e
# a migração em andamento termina dentro do prazo (MIGRATE_SHUTDOWN_TIMEOUT).
MIGRATE := sh -c 'go build -o /tmp/migrate ./cmd/migrate && exec /tmp/migrate "$$@"' migrate

.PHONY: migrate
migrate: ## Aplica as migrações pendentes no banco
	$(RUN) $(MIGRATE) up

.PHONY: migrate-down
migrate-down: ## Desfaz a última migração aplicada
	$(RUN) $(MIGRATE) down

.PHONY: migrate-status
migrate-status: ## Lista as migrações aplicadas e pendentes
	$(RUN) $(MIGRATE) status

.PHONY: migrate-new
migrate-new: ## Cria a próxima migração: make migrate-new NAME=create_orders
	@test -n "$(NAME)" || { echo "Uso: make migrate-new NAME=<nome_em_snake_case>"; exit 1; }
	$(RUN) $(MIGRATE) create $(NAME)

.PHONY: test
test: ## Roda os testes com detector de race e ordem aleatória
	$(RUN) go test -race -shuffle=on ./...

.PHONY: cover
cover: ## Roda os testes e mostra a cobertura por função
	$(RUN) sh -c 'go test -race -coverprofile=coverage.out ./... && go tool cover -func=coverage.out'

.PHONY: fmt
fmt: ## Formata o código
	$(RUN) golangci-lint fmt

.PHONY: fmt-file
fmt-file: ## Formata um arquivo: make fmt-file FILE=caminho.go
	$(RUN) golangci-lint fmt $(FILE)

.PHONY: fmt-check
fmt-check: ## Falha se algum arquivo não estiver formatado
	$(RUN) golangci-lint fmt --diff

.PHONY: vet
vet: ## Análise estática com go vet
	$(RUN) go vet ./...

.PHONY: lint
lint: ## Roda o golangci-lint
	$(RUN) golangci-lint run

.PHONY: vuln
vuln: ## Procura vulnerabilidades conhecidas nas dependências
	$(RUN) govulncheck ./...

.PHONY: tidy
tidy: ## Ajusta go.mod e go.sum (projeto e tools/)
	$(RUN) sh -c 'for m in go.mod $$(find tools -name go.mod); do (cd $$(dirname $$m) && go mod tidy) || exit 1; done'

.PHONY: tools-update
tools-update: ## Atualiza as ferramentas de tools/ para a versão mais recente
	$(RUN) sh -c 'for m in $$(find tools -name go.mod); do (cd $$(dirname $$m) && go get tool && go mod tidy) || exit 1; done'
	@echo "Ferramentas atualizadas. Rode 'make image' e 'make check'."

.PHONY: check
check: ## Portão de qualidade: precisa passar antes de commit/PR
ifeq ($(DEV_CONTAINER),1)
	@$(MAKE) --no-print-directory fmt-check vet lint test vuln
else
	$(RUN) make check
endif

.PHONY: rename
rename: ## Adapta o template a um projeto novo: make rename MODULE=github.com/org/repo
	@test -n "$(MODULE)" || { echo "Uso: make rename MODULE=github.com/<org>/<repo>"; exit 1; }
	$(RUN) sh -c 'set -e; \
	  old=$$(sed -n "s/^module //p" go.mod); new="$(MODULE)"; \
	  git grep -lz -F "$$old" | xargs -0 sed -i "s#$$old#$$new#g"; \
	  sed -i "s#\"$${old##*/}\"#\"$${new##*/}\"#" cmd/*/main.go; \
	  sed -i "1s|^# $${old##*/}$$|# $${new##*/}|" README.md; \
	  echo "Módulo: $$old -> $$new"'

.PHONY: repo-setup
repo-setup: ## Configura o repo no GitHub: só squash, título do PR, apaga branch (roda no host)
	gh api -X PATCH "repos/$$(gh repo view --json nameWithOwner -q .nameWithOwner)" \
	  -F allow_squash_merge=true -F allow_merge_commit=false -F allow_rebase_merge=false \
	  -F delete_branch_on_merge=true -f squash_merge_commit_title=PR_TITLE \
	  -f squash_merge_commit_message=COMMIT_MESSAGES \
	  --jq '{allow_squash_merge, allow_merge_commit, allow_rebase_merge, delete_branch_on_merge}'

.PHONY: clean
clean: ## Remove containers e volumes, inclusive os dados do banco
	docker compose down --volumes --remove-orphans
