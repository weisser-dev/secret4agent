# secret4agent relay (and CLI). No npm dependencies; Node built-ins only.
FROM node:22.24.0-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

ARG VERSION=0.3.1
LABEL org.opencontainers.image.title="secret4agent" \
      org.opencontainers.image.description="Zero-knowledge relay for one-time secret delivery to AI agents" \
      org.opencontainers.image.source="https://github.com/weisser-dev/secret4agent" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

# No package manager needed at runtime (fewer image CVEs).
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg

WORKDIR /app
COPY package.json LICENSE ./
COPY bin ./bin
COPY src ./src
COPY web ./web

ENV NODE_ENV=production S4A_PORT=8080
USER node
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --retries=3 CMD ["node", "/app/bin/healthcheck.js"]
ENTRYPOINT ["node", "/app/bin/secret4agent.js"]
CMD ["relay"]
