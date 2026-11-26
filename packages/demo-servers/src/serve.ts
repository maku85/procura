import { createServer, type Server } from 'node:http';
import { createMcpHandler, type McpServer } from '@modelcontextprotocol/server';
import { hostHeaderValidation, toNodeHandler } from '@modelcontextprotocol/node';

/** Serves an MCP server factory on POST /mcp (Streamable HTTP, stateless) plus GET /healthz. */
export function serve(factory: () => McpServer, port: number, allowedHosts: string[]): Promise<Server> {
  const mcp = toNodeHandler(createMcpHandler(factory));
  // DNS-rebinding protection: only answer for the hostnames we expect to be called by.
  const validateHost = hostHeaderValidation(allowedHosts);
  const server = createServer((req, res) => {
    if (req.url === '/healthz') {
      res.end('ok');
      return;
    }
    if (req.url !== '/mcp') {
      res.writeHead(404).end();
      return;
    }
    if (!validateHost(req, res)) return;
    void mcp(req, res);
  });
  return new Promise((resolve) =>
    server.listen(port, () => {
      resolve(server);
    }),
  );
}

export const text = (value: unknown) => ({
  content: [{ type: 'text' as const, text: JSON.stringify(value) }],
});
export const notFound = (what: string) => ({
  isError: true,
  content: [{ type: 'text' as const, text: `${what} not found` }],
});
