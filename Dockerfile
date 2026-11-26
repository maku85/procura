# One image recipe for every workspace package: docker build --build-arg PKG=demo-servers .
FROM node:22-alpine
ARG PKG
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/${PKG}/package.json packages/${PKG}/
RUN pnpm install --frozen-lockfile --prod --filter ./packages/${PKG}
COPY packages/${PKG}/src packages/${PKG}/src
WORKDIR /app/packages/${PKG}
USER node
ENV NODE_ENV=production
