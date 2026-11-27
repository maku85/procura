import { randomUUID } from 'node:crypto';
import Fastify, { type FastifyBaseLogger, type FastifyReply } from 'fastify';
import { createRemoteJWKSet } from 'jose';
// The SDK tags low-level `Server` @deprecated "except for advanced use cases": a proxy forwarding tools it only
// discovers at runtime is one (McpServer.registerTool needs every tool known up front).
/* eslint-disable @typescript-eslint/no-deprecated */
import {
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  ProtocolError,
  Server,
  type AuthInfo,
} from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/fastify';
import { inputHash, type AuditEvent } from './audit/chain.ts';
import type { AuditSink } from './audit/postgres.ts';
import { AuthError, bearerToken, createVerifier, type Identity } from './authn.ts';
import type { Config } from './config.ts';
import type { PolicyEngine } from './policy.ts';
import { PolicyStore } from './policy-store.ts';
import { Redactor } from './redaction.ts';
import { Quotas, type QuotaAlert, type QuotaStore } from './quota.ts';
import { clientCredentialsProvider } from './upstream-auth.ts';
import { splitToolName, Upstreams } from './upstreams.ts';

type Log = FastifyBaseLogger;

/** Per-request context handed from the HTTP layer to the MCP handlers. */
export interface CallContext {
  identity: Identity;
  requestId: string;
  policy: PolicyEngine;
}

export interface GatewayDeps {
  upstreams: Upstreams;
  audit: AuditSink;
  inputHashKey: string;
  redactor: Redactor;
  quotas: Quotas;
  onQuotaAlert: (alert: QuotaAlert, identity: Identity, tool: string) => void;
  log: Log;
}

const OUTPUT_AUDIT_LIMIT = 4096;

/** Audit copy of a (redacted) output, capped so one huge result cannot bloat the append-only table. */
function auditOutput(value: unknown): unknown {
  const json = JSON.stringify(value);
  return json.length <= OUTPUT_AUDIT_LIMIT
    ? value
    : { truncated: true, length: json.length, preview: json.slice(0, OUTPUT_AUDIT_LIMIT) };
}

const errorResult = (text: string) => ({ isError: true, content: [{ type: 'text' as const, text }] });

const EMPTY_EVENT = {
  traceId: null,
  requestId: null,
  agentId: null,
  userId: null,
  userName: null,
  tokenId: null,
  upstream: null,
  tool: null,
  decision: null,
  policyRuleId: null,
  policyVersion: null,
  reason: null,
  inputRedacted: null,
  inputHash: null,
  outputRedacted: null,
  outcome: null,
  errorCode: null,
  latencyMs: null,
  quotaRemaining: null,
} satisfies Omit<AuditEvent, 'occurredAt' | 'eventType'>;

/**
 * MCP server side of the gateway, built per request for one authenticated identity and one policy snapshot
 * (a hot reload never changes the policy halfway through a request).
 */
export function createGatewayServer(
  { upstreams, audit, inputHashKey, redactor, quotas, onQuotaAlert, log }: GatewayDeps,
  ctx: CallContext,
): Server {
  const { identity, policy } = ctx;
  const server = new Server({ name: 'procura', version: '0.0.0' }, { capabilities: { tools: {} } });

  // Agents only see what they may call.
  server.setRequestHandler('tools/list', async () => {
    const tools = await upstreams.listTools();
    const decisions = await Promise.all(tools.map((t) => policy.evaluate({ identity, tool: t.name })));
    return { tools: tools.filter((_, i) => decisions[i]?.effect === 'allow') };
  });

  server.setRequestHandler('tools/call', async (request) => {
    const started = performance.now();
    const { name } = request.params;
    // `{}`, never undefined: undefined means "listing" to the policy engine and would skip conditional denies.
    const args = request.params.arguments ?? {};
    const input = redactor.inspectInput(args);
    const event: AuditEvent = {
      ...EMPTY_EVENT,
      occurredAt: new Date().toISOString(),
      eventType: 'tool_call',
      requestId: ctx.requestId,
      agentId: identity.agentId,
      userId: identity.userId,
      userName: identity.userName,
      tokenId: identity.tokenId,
      upstream: splitToolName(name)?.upstream ?? null,
      tool: name,
      policyVersion: policy.version,
      inputRedacted: input.redacted,
      inputHash: inputHash(inputHashKey, args),
    };
    const record = async (outcome: Partial<AuditEvent>) => {
      const final = { ...event, ...outcome, latencyMs: Math.round(performance.now() - started) };
      log.info(
        {
          agentId: final.agentId,
          userId: final.userId,
          userName: final.userName,
          tool: name,
          decision: final.decision,
          ruleId: final.policyRuleId,
          outcome: final.outcome,
          policyVersion: final.policyVersion,
        },
        'tools/call',
      );
      try {
        await audit.write(final);
      } catch (err) {
        log.error(
          { err: err instanceof Error ? err.message : String(err), tool: name },
          'audit write failed',
        );
        throw new ProtocolError(-32603, 'Audit log unavailable');
      }
    };

    // Secrets in the input stop the call before policy evaluation; the message names the kind, never the value.
    if (input.blocked.length > 0) {
      const reason = `Input contains ${input.blocked.join(', ')}: blocked by the redaction policy`;
      await record({ decision: 'deny', policyRuleId: `redaction:${input.blocked.join(',')}`, reason });
      return errorResult(`Denied: ${reason}`);
    }

    const decision = await policy.evaluate({ identity, tool: name, args });
    const decided = { decision: decision.effect, policyRuleId: decision.ruleId, reason: decision.reason };
    if (decision.effect === 'deny') {
      await record(decided);
      // A tool result, not a protocol error: the model sees why and can tell the user instead of retrying.
      const rule = decision.ruleId ? ` (rule ${decision.ruleId})` : '';
      return errorResult(`Denied by policy${rule}: ${decision.reason}`);
    }

    // Quotas count only calls the policy allowed. If the counter store is down, fail closed.
    let quota;
    try {
      quota = await quotas.consume(identity, name);
    } catch (err) {
      log.error({ err: err instanceof Error ? err.message : String(err) }, 'quota store unavailable');
      const reason = 'Quota service unavailable';
      await record({
        decision: 'error',
        policyRuleId: decision.ruleId,
        reason,
        outcome: 'error',
        errorCode: 'quota_unavailable',
      });
      return errorResult(`Denied: ${reason}`);
    }
    event.quotaRemaining = quota.remaining;
    for (const alert of quota.alerts) onQuotaAlert(alert, identity, name);
    if (!quota.allowed) {
      await record({ decision: 'deny', policyRuleId: `quota:${quota.ruleId}`, reason: quota.reason });
      return errorResult(`Denied: ${quota.reason}`);
    }

    let result;
    try {
      result = await upstreams.callTool(name, args);
    } catch (err) {
      await record({
        ...decided,
        outcome: 'error',
        errorCode: err instanceof ProtocolError ? String(err.code) : 'internal',
      });
      // Upstream error messages are output too: redact them before they reach the client.
      if (err instanceof ProtocolError) {
        const { redacted } = redactor.redact({ message: err.message, data: err.data });
        throw new ProtocolError(err.code, redacted.message, redacted.data);
      }
      throw err;
    }

    // Output redaction happens before the result leaves the gateway and before it is audited.
    const output = redactor.inspectOutput(result);
    if (output.blocked.length > 0) {
      const withheld = errorResult(`Output withheld: it contains ${output.blocked.join(', ')}`);
      await record({
        ...decided,
        outcome: 'error',
        errorCode: 'output_blocked',
        outputRedacted: auditOutput(withheld),
      });
      return withheld;
    }
    await record({
      ...decided,
      ...(result.isError ? { outcome: 'error', errorCode: 'tool_error' } : { outcome: 'success' }),
      // Fully redacted for the audit copy, whatever the per-detector output actions are.
      outputRedacted: auditOutput(redactor.redact(output.redacted).redacted),
    });
    return output.redacted;
  });
  return server;
}
/* eslint-enable @typescript-eslint/no-deprecated */

export type LoggerOptions = false | { level?: string; stream?: { write(msg: string): void } };

export interface BuildOptions {
  audit: AuditSink;
  /** Key for the HMAC of tool inputs stored in the audit log. */
  inputHashKey: string;
  /** Required when quota rules are configured. */
  quotaStore?: QuotaStore;
  logger?: LoggerOptions;
}

export function buildApp(
  config: Config,
  { audit, inputHashKey, quotaStore, logger: loggerOptions = {} }: BuildOptions,
) {
  if (config.quotas.rules.length > 0 && !quotaStore)
    throw new Error('quota rules are configured but no quota store');
  // Without rules no counter is ever touched, so the store is never needed.
  const quotas = new Quotas(
    config.quotas,
    quotaStore ?? {
      increment: () => Promise.reject(new Error('no quota store')),
      setOnce: () => Promise.reject(new Error('no quota store')),
    },
  );
  const redactor = new Redactor(config.redaction);
  const app = Fastify({
    genReqId: () => randomUUID(), // request ids end up in the audit log: unique across restarts
    logger: loggerOptions && {
      ...loggerOptions,
      redact: ['req.headers.authorization', 'headers.authorization'],
      // Never log query strings: a client may (wrongly) put a token there, and we must not persist it.
      serializers: {
        req: (req: { method: string; url: string }) => ({ method: req.method, path: req.url.split('?')[0] }),
      },
      // Every log line goes through the redactor, whatever the caller passed (objects, messages, errors).
      hooks: {
        logMethod(args: unknown[], method: (...a: unknown[]) => void) {
          method.apply(
            this,
            args.map((a) => redactor.redact(a).redacted),
          );
        },
      },
    },
  });
  const verify = createVerifier({
    issuer: config.auth.issuer,
    audience: config.auth.audience,
    jwks: createRemoteJWKSet(new URL(config.auth.jwksUrl)),
  });
  const policies = new PolicyStore(config.policyFile, app.log, {
    onChange: ({ version, previousVersion, error }) => {
      const event: AuditEvent = {
        ...EMPTY_EVENT,
        occurredAt: new Date().toISOString(),
        eventType: 'policy_reload',
        policyVersion: version,
        reason: error
          ? `rejected invalid policy file, kept ${version}: ${error.slice(0, 500)}`
          : previousVersion
            ? `reloaded, previous ${previousVersion}`
            : 'loaded at startup',
        outcome: error ? 'error' : 'success',
      };
      audit.write(event).catch((err: unknown) => {
        app.log.error(
          { err: err instanceof Error ? err.message : String(err) },
          'audit write failed (policy event)',
        );
      });
    },
  });
  app.addHook('onClose', async () => {
    policies.close();
    await audit.close();
  });
  const onQuotaAlert = (alert: QuotaAlert, identity: Identity, tool: string) => {
    const reason = `${alert.threshold}% of quota ${alert.ruleId} used (${alert.count}/${alert.limit} per ${alert.window}); resets at ${alert.resetsAt}`;
    const who = { agentId: identity.agentId, userId: identity.userId, userName: identity.userName, tool };
    app.log.warn({ ...who, ...alert }, 'quota alert');
    const event: AuditEvent = {
      ...EMPTY_EVENT,
      ...who,
      occurredAt: new Date().toISOString(),
      eventType: 'quota_alert',
      upstream: splitToolName(tool)?.upstream ?? null,
      policyRuleId: `quota:${alert.ruleId}`,
      reason,
      quotaRemaining: Math.max(0, alert.limit - alert.count),
    };
    audit.write(event).catch((err: unknown) => {
      app.log.error(
        { err: err instanceof Error ? err.message : String(err) },
        'audit write failed (quota alert)',
      );
    });
    const webhook = config.quotas.alertWebhook;
    if (webhook)
      // Notification only: never awaited, never allowed to slow down or fail the call.
      fetch(webhook, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ type: 'procura.quota_alert', ...who, ...alert, reason }),
        signal: AbortSignal.timeout(2000),
      }).catch((err: unknown) => {
        app.log.warn({ err: err instanceof Error ? err.message : String(err) }, 'quota alert webhook failed');
      });
  };
  const upstreams = new Upstreams(
    config.upstreams,
    app.log,
    config.upstreamAuth && clientCredentialsProvider(config.upstreamAuth),
  );
  const mcp = toNodeHandler(
    createMcpHandler(({ authInfo }) => {
      const identity = authInfo?.extra?.identity as Identity | undefined;
      if (!identity) throw new Error('unauthenticated request reached the MCP handler'); // unreachable by design
      const requestId = authInfo?.extra?.requestId as string;
      return createGatewayServer(
        { upstreams, audit, inputHashKey, redactor, quotas, onQuotaAlert, log: app.log },
        { identity, requestId, policy: policies.engine },
      );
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
        extra: { identity, requestId: request.id },
      };
      Object.assign(request.raw, { auth });
      reply.hijack(); // the MCP handler writes the raw response itself
      await mcp(request.raw, reply.raw, request.body);
    });
    done();
  });
  return app;
}
