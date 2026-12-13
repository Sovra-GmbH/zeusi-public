# zeusi-mcp image for Fly (docs/hosting.md). Build only: nothing here deploys.
# The container runs the authenticated hosted server (`node dist/mcp.js --hosted`) through
# scripts/fly-entrypoint.sh, as the unprivileged `node` user. No secrets, hosts or keys are
# baked in: the database service file and read password are Fly secrets set at deploy time
# (the opt-in write service adds two more; docs/hosting.md "Write service").

FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build
# The local embedding model of encrypted personal workspaces (src/local-embed-model.ts holds the pins;
# docs/plans/2026-12-04-local-semantic-personal.md KTD13): every file at the pinned revision, its size and sha256
# checked, then one embed of a fixed sample through the real worker. A mismatch or a failure fails the build.
COPY scripts/fetch-model.ts ./scripts/fetch-model.ts
RUN node scripts/fetch-model.ts /app/models && node scripts/fetch-model.ts --smoke /app/models

FROM node:24-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
# The model runs on onnxruntime-node's CPU binary for this platform. The browser runtime (onnxruntime-web) and the
# binaries of other platforms are never loaded, so they are removed.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
  && rm -rf node_modules/onnxruntime-web \
  && keep="linux/$(node -p process.arch)" \
  && for d in node_modules/onnxruntime-node/bin/napi-v*/*/*; do case "$d" in */"$keep") ;; *) rm -rf "$d" ;; esac; done
COPY --from=build /app/dist ./dist
# The verified model files, read-only at runtime (ZEUSI_LOCAL_EMBED_DIR defaults to /app/models). The shipped worker,
# the pruned modules and these files embed the fixed sample once more; a failure fails the build.
COPY --from=build /app/models ./models
RUN node dist/local-embed-smoke.js /app/models
# Personal workspaces are built from these files at sign-up (src/tenant-ddl.ts). SQL only, no secrets.
COPY migrations ./migrations
# Listing icons only (GET /favicon.png and /favicon.svg). The rest of site/ stays out of the image.
COPY site/favicon.svg site/logo-512.png ./brand/
# The web dashboard's static bundle (GET /app/assets/<version>/..., src/dashboard-routes.ts loadAssets): plain JS and
# CSS, no data, exactly these five files.
COPY src/dashboard/app.js src/dashboard/sky.js src/dashboard/markdown.js src/dashboard/intro.js src/dashboard/app.css ./dashboard/
COPY scripts/fly-entrypoint.sh /app/scripts/fly-entrypoint.sh
RUN chmod 755 /app/scripts/fly-entrypoint.sh
EXPOSE 8080
ENTRYPOINT ["/app/scripts/fly-entrypoint.sh"]
