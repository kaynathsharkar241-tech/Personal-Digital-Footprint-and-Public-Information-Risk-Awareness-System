# Node 26 is an LTS line as of 2026-10-28. This exact official tag is published.
FROM node:26.13.1-bookworm-slim AS node-runtime

FROM python:3.13-slim-bookworm

# Reuse the official Node runtime. The final stage stays on Debian Bookworm so
# the copied Node binary and Python runtime share the same libc baseline.
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules

RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates libglib2.0-0 libgomp1 libstdc++6 libatomic1 passwd \
    && rm -rf /var/lib/apt/lists/*

# Create a fixed, non-root runtime identity.
RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --home-dir /home/app \
       --create-home --shell /usr/sbin/nologin app

WORKDIR /app

COPY python-ai/requirements-v2.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt

# The native biometric package is a local file: dependency. It must be copied
# before npm ci so npm can resolve it from the lockfile.
COPY package.json package-lock.json ./
COPY mobile/native-biometric ./mobile/native-biometric
RUN npm ci --no-audit --no-fund

COPY . .

# Build assets, prepare writable runtime storage, and hand ownership to app.
RUN npm run build \
    && mkdir -p /app/instance \
    && chown -R app:app /app /home/app

ENV NODE_ENV=production \
    FACE_PYTHON_PATH=/usr/local/bin/python \
    PYTHONUNBUFFERED=1 \
    NODE_OPTIONS=--max-old-space-size=320 \
    PORT=10000 \
    HOME=/home/app

VOLUME ["/app/instance"]
EXPOSE 10000

USER app:app
CMD ["npm", "start"]
