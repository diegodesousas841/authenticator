FROM golang:1.27.4-trixie

ARG USERNAME=dev
ARG USER_UID=1000
ARG USER_GID=1000

# jq: usado pelos hooks do Claude Code (.claude/hooks).
RUN apt-get update \
    && apt-get install -y --no-install-recommends jq \
    && rm -rf /var/lib/apt/lists/*

# Usuário não-root: evita arquivos criados como root no bind mount
# e é exigido por ferramentas de agentes que se recusam a rodar como root.
RUN groupadd --gid ${USER_GID} ${USERNAME} \
    && useradd --uid ${USER_UID} --gid ${USER_GID} --create-home --shell /bin/bash ${USERNAME} \
    && mkdir -p /go/pkg/mod /home/${USERNAME}/.cache \
    && chown -R ${USERNAME}:${USERNAME} /go /home/${USERNAME}/.cache \
    && git config --system --add safe.directory /workspace

USER ${USERNAME}

# Ferramentas de desenvolvimento, com versões fixadas em tools/go.mod.
# O gopls tem módulo próprio (tools/gopls) porque exige uma versão exata de x/tools.
# O modcache é limpo e recriado vazio para o volume herdar o dono certo.
COPY --chown=${USERNAME}:${USERNAME} tools/ /tmp/tools/
RUN cd /tmp/tools && go install tool \
    && cd /tmp/tools/gopls && go install tool \
    && go clean -cache -modcache \
    && rm -rf /tmp/tools \
    && mkdir -p /go/pkg/mod

WORKDIR /workspace
