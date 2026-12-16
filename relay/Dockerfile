# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
FROM node:24-bookworm-slim AS runtime
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY policy.mjs server.mjs ./
USER node

FROM runtime AS test
COPY policy.test.mjs smoke.mjs ./
CMD ["npm", "test"]

FROM runtime
ENV PORT=8080
EXPOSE 8080
CMD ["node", "server.mjs"]
