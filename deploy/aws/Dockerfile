# Gateway image for AWS: the root Dockerfile plus the AWS config and policy baked in (config as code:
# changing the policy means building and deploying a new image). Build context: repository root.
FROM node:22-alpine
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/gateway/package.json packages/gateway/
RUN pnpm install --frozen-lockfile --prod --filter ./packages/gateway
COPY packages/gateway/src packages/gateway/src
COPY deploy/aws/config /config
WORKDIR /app/packages/gateway
USER node
ENV NODE_ENV=production PROCURA_CONFIG=/config/gateway.yaml
CMD ["node", "src/main.ts"]
