import Fastify, { type FastifyServerOptions } from 'fastify';
// The SDK tags low-level `Server` @deprecated "except for advanced use cases": a proxy forwarding tools it only
// discovers at runtime is one (McpServer.registerTool needs every tool known up front).
/* eslint-disable @typescript-eslint/no-deprecated */
import { createMcpHandler, Server } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/fastify';
import type { Config } from './config.ts';
import { Upstreams } from './upstreams.ts';

/** MCP server side of the gateway: re-exposes every upstream tool under `<upstream>__<tool>`. */
export function createGatewayServer(upstreams: Upstreams): Server {
  const server = new Server({ name: 'procura', version: '0.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler('tools/list', async () => ({ tools: await upstreams.listTools() }));
  server.setRequestHandler('tools/call', (request) =>
    upstreams.callTool(request.params.name, request.params.arguments),
  );
  return server;
}
/* eslint-enable @typescript-eslint/no-deprecated */

export function buildApp(config: Config, logger: FastifyServerOptions['logger'] = true) {
  const app = Fastify({ logger });
  const upstreams = new Upstreams(config.upstreams, app.log);
  const mcp = toNodeHandler(createMcpHandler(() => createGatewayServer(upstreams)));

  app.get('/healthz', () => ({ ok: true }));
  void app.register((scope, _opts, done) => {
    scope.addHook('onRequest', hostHeaderValidation(config.allowedHosts));
    scope.addHook('onRequest', originValidation(config.allowedHosts));
    scope.all('/mcp', async (request, reply) => {
      reply.hijack(); // the MCP handler writes the raw response itself
      await mcp(request.raw, reply.raw, request.body);
    });
    done();
  });
  return app;
}
