# Reference hardened non-root container image for `fst verify --container`.
#
# Security design:
# - Runs strictly as unprivileged non-root user (`node`, UID 1000).
# - Contains ONLY Node.js 24, the `fst` stdio MCP bridge client, and whichever
#   agent CLI(s) you opt into at build time.
# - Chromium, staging cookies, and OS Keychain remain 100% on the host and are
#   never baked into or mounted into this image.
#
# Example build (Claude Code):
#   docker build -f docker/verifier-agent.Dockerfile \
#     --build-arg INSTALL_CLAUDE=true \
#     -t fieldstation/verifier-agent:v0.2.0 .
#
# Example build (Codex + Gemini CLI):
#   docker build -f docker/verifier-agent.Dockerfile \
#     --build-arg INSTALL_CODEX=true \
#     --build-arg INSTALL_GEMINI=true \
#     -t fieldstation/verifier-agent:v0.2.0 .
#
# Example run:
#   fst verify owner/repo#42 --url https://staging.example.com \
#     --executor claude-code --container --credential-slot staging-qa

FROM node:24-slim

ARG FIELDSTATION_VERSION=0.2.0
ARG INSTALL_CLAUDE=false
ARG INSTALL_CODEX=false
ARG INSTALL_GEMINI=false

ENV NODE_ENV=production \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false

RUN set -eu; \
    npm install -g "fieldstation@${FIELDSTATION_VERSION}"; \
    if [ "${INSTALL_CLAUDE}" = "true" ]; then npm install -g @anthropic-ai/claude-code; fi; \
    if [ "${INSTALL_CODEX}" = "true" ]; then npm install -g @openai/codex; fi; \
    if [ "${INSTALL_GEMINI}" = "true" ]; then npm install -g @google/gemini-cli; fi; \
    npm cache clean --force; \
    mkdir -p /work /run/fieldstation/cfg /run/fieldstation/sock; \
    chown -R node:node /work /run/fieldstation

USER node
WORKDIR /work

ENTRYPOINT []
CMD ["fst", "--version"]
