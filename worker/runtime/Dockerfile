FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
RUN apt-get update && apt-get install -y --no-install-recommends git curl python3 openssl ca-certificates ripgrep gh && rm -rf /var/lib/apt/lists/*
RUN npm install -g @openai/codex@0.173.0 @anthropic-ai/claude-code@2.1.332 && npm cache clean --force
RUN mkdir -p /workspace /home/agent && chown 1000:1000 /workspace /home/agent
COPY egress_proxy.py /opt/egress_proxy.py
COPY git-credential-isolated /usr/local/bin/git-credential-isolated
COPY agent-session /usr/local/bin/agent-session
RUN chmod 755 /usr/local/bin/git-credential-isolated /usr/local/bin/agent-session
ENV HOME=/home/agent GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
USER 1000:1000
WORKDIR /workspace
ENTRYPOINT []
CMD ["sleep", "infinity"]
