# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
FROM node:24-alpine AS runtime

ENV NODE_ENV=production
WORKDIR /app

COPY package.json ./
COPY src ./src

RUN addgroup -S bearwarden && adduser -S -G bearwarden bearwarden \
    && mkdir -p /data/storage && chown -R bearwarden:bearwarden /app /data

USER bearwarden:bearwarden
EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8787/healthz >/dev/null 2>&1 || exit 1

CMD ["node", "src/server.mjs"]
