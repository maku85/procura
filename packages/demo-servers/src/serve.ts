import { createServer, type IncomingMessage, type Server } from 'node:http';
import { createMcpHandler, type McpServerFactory } from '@modelcontextprotocol/server';
import { hostHeaderValidation, toNodeHandler } from '@modelcontextprotocol/node';
import { jwtVerify, type JWTVerifyGetKey } from 'jose';

export interface ServeAuth {
  issuer: string;
  /** This upstream's own audience: tokens minted for the gateway (or anyone else) are refused. */
  audience: string;
  jwks: JWTVerifyGetKey;
}

async function authorized(req: IncomingMessage, auth: ServeAuth): Promise<boolean> {
  const token = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
  if (!token) return false;
  try {
    await jwtVerify(token, auth.jwks, {
      issuer: auth.issuer,
      audience: auth.audience,
      algorithms: ['RS256'],
    });
    return true;
  } catch {
    return false;
  }
}

/** Serves an MCP server factory on POST /mcp (Streamable HTTP, stateless) plus GET /healthz. */
export function serve(
  factory: McpServerFactory,
  port: number,
  allowedHosts: string[],
  auth?: ServeAuth,
): Promise<Server> {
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
    void (async () => {
      if (auth && !(await authorized(req, auth))) {
        res.writeHead(401, { 'www-authenticate': 'Bearer' }).end();
        return;
      }
      await mcp(req, res);
    })();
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
