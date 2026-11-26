import Fastify, { type FastifyBaseLogger, type FastifyReply } from 'fastify';
import { createRemoteJWKSet } from 'jose';
// The SDK tags low-level `Server` @deprecated "except for advanced use cases": a proxy forwarding tools it only
// discovers at runtime is one (McpServer.registerTool needs every tool known up front).
/* eslint-disable @typescript-eslint/no-deprecated */
import {
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  Server,
  type AuthInfo,
} from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/fastify';
import { AuthError, bearerToken, createVerifier, type Identity } from './authn.ts';
import type { Config } from './config.ts';
import { clientCredentialsProvider } from './upstream-auth.ts';
import { Upstreams } from './upstreams.ts';

type Log = FastifyBaseLogger;

/** MCP server side of the gateway, built per request for one authenticated identity. */
export function createGatewayServer(upstreams: Upstreams, identity: Identity, log: Log): Server {
  const server = new Server({ name: 'procura', version: '0.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler('tools/list', async () => ({ tools: await upstreams.listTools() }));
  server.setRequestHandler('tools/call', (request) => {
    log.info(
      {
        agentId: identity.agentId,
        userId: identity.userId,
        userName: identity.userName,
        tool: request.params.name,
      },
      'tools/call',
    );
    return upstreams.callTool(request.params.name, request.params.arguments);
  });
  return server;
}
/* eslint-enable @typescript-eslint/no-deprecated */

export type LoggerOptions = false | { level?: string; stream?: { write(msg: string): void } };

export function buildApp(config: Config, loggerOptions: LoggerOptions = {}) {
  const app = Fastify({
    logger: loggerOptions && {
      ...loggerOptions,
      redact: ['req.headers.authorization', 'headers.authorization'],
      // Never log query strings: a client may (wrongly) put a token there, and we must not persist it.
      serializers: {
        req: (req: { method: string; url: string }) => ({ method: req.method, path: req.url.split('?')[0] }),
      },
    },
  });
  const verify = createVerifier({
    issuer: config.auth.issuer,
    audience: config.auth.audience,
    jwks: createRemoteJWKSet(new URL(config.auth.jwksUrl)),
  });
  const upstreams = new Upstreams(
    config.upstreams,
    app.log,
    config.upstreamAuth && clientCredentialsProvider(config.upstreamAuth),
  );
  const mcp = toNodeHandler(
    createMcpHandler(({ authInfo }) => {
      const identity = authInfo?.extra?.identity as Identity | undefined;
      if (!identity) throw new Error('unauthenticated request reached the MCP handler'); // unreachable by design
      return createGatewayServer(upstreams, identity, app.log);
    }),
  );

  const resourceUrl = new URL('/mcp', config.publicUrl);
  const metadataUrl = getOAuthProtectedResourceMetadataUrl(resourceUrl);
  const metadata = {
    resource: resourceUrl.href,
    authorization_servers: [config.auth.issuer],
    bearer_methods_supported: ['header'],
    resource_name: 'procura MCP gateway',
  };

  const challenge = (reply: FastifyReply, error?: string) =>
    reply
      .code(401)
      .header(
        'www-authenticate',
        `Bearer resource_metadata="${metadataUrl}"${error ? `, error="${error}"` : ''}`,
      )
      .send({ error: error ?? 'unauthorized' });

  app.get('/healthz', () => ({ ok: true }));
  // RFC 9728: path-aware location first; the root location for clients that only probe there.
  app.get(new URL(metadataUrl).pathname, () => metadata);
  app.get('/.well-known/oauth-protected-resource', () => metadata);

  void app.register((scope, _opts, done) => {
    scope.addHook('onRequest', hostHeaderValidation(config.allowedHosts));
    scope.addHook('onRequest', originValidation(config.allowedHosts));
    scope.all('/mcp', async (request, reply) => {
      const token = bearerToken(request.headers.authorization);
      if (!token) return challenge(reply);
      let identity: Identity;
      try {
        identity = await verify(token);
      } catch (err) {
        if (!(err instanceof AuthError)) throw err;
        request.log.info({ reason: err.message }, 'authentication failed');
        return challenge(reply, 'invalid_token');
      }
      // The raw token stops here: handlers only ever see the derived identity.
      const auth: AuthInfo = {
        token: '[redacted]',
        clientId: identity.agentId,
        scopes: identity.scopes,
        expiresAt: identity.expiresAt,
        extra: { identity },
      };
      Object.assign(request.raw, { auth });
      reply.hijack(); // the MCP handler writes the raw response itself
      await mcp(request.raw, reply.raw, request.body);
    });
    done();
  });
  return app;
}
