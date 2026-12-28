import { randomUUID } from 'node:crypto';
import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/fastify';
import { toNodeHandler } from '@modelcontextprotocol/node';
// The SDK tags low-level `Server` @deprecated "except for advanced use cases": a proxy forwarding tools it only
// discovers at runtime is one (McpServer.registerTool needs every tool known up front).
import {
  type AuthInfo,
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  ProtocolError,
  Server,
} from '@modelcontextprotocol/server';
import type { Span } from '@opentelemetry/api';
import Fastify, { type FastifyBaseLogger, type FastifyReply } from 'fastify';
import { createRemoteJWKSet } from 'jose';
import { type AuditEvent, inputHash } from './audit/chain.ts';
import type { AuditSink } from './audit/postgres.ts';
import { AuthError, bearerToken, createVerifier, type Identity } from './authn.ts';
import type { Config } from './config.ts';
import type { Decision, PolicyEngine } from './policy.ts';
import { OpaPolicyEngine } from './policy-opa.ts';
import { PolicyStore } from './policy-store.ts';
import { type QuotaAlert, type QuotaResult, type QuotaStore, Quotas } from './quota.ts';
import { Redactor } from './redaction.ts';
import {
  ATTR,
  activeTraceId,
  createMetrics,
  type GatewayMetrics,
  inSpan,
  startRootSpan,
  traceMeta,
} from './telemetry.ts';
import { clientCredentialsProvider } from './upstream-auth.ts';
import { splitToolName, Upstreams } from './upstreams.ts';

type Log = FastifyBaseLogger;

/** Per-request context handed from the HTTP layer to the MCP handlers. */
export interface CallContext {
  identity: Identity;
  requestId: string;
  policy: PolicyEngine;
  /** Root span of this request: per-call attributes (tool, decision, outcome) go here. */
  span: Span;
}

export interface GatewayDeps {
  upstreams: Upstreams;
  audit: AuditSink;
  inputHashKey: string;
  redactor: Redactor;
  quotas: Quotas;
  onQuotaAlert: (alert: QuotaAlert, identity: Identity, tool: string) => void;
  metrics: GatewayMetrics;
  log: Log;
}

function denialKind(e: AuditEvent): string {
  if (e.errorCode === 'quota_unavailable') return 'quota_unavailable';
  if (e.errorCode === 'policy_unavailable') return 'policy_unavailable';
  if (e.policyRuleId?.startsWith('redaction:')) return 'redaction';
  if (e.policyRuleId?.startsWith('quota:')) return 'quota';
  return 'policy';
}

const OUTPUT_AUDIT_LIMIT = 4096;

/** Audit copy of a (redacted) output, capped so one huge result cannot bloat the append-only table. */
function auditOutput(value: unknown): unknown {
  const json = JSON.stringify(value);
  return json.length <= OUTPUT_AUDIT_LIMIT
    ? value
    : { truncated: true, length: json.length, preview: json.slice(0, OUTPUT_AUDIT_LIMIT) };
}

const errorResult = (text: string) => ({
  isError: true,
  content: [{ type: 'text' as const, text }],
});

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
  { upstreams, audit, inputHashKey, redactor, quotas, onQuotaAlert, metrics, log }: GatewayDeps,
  ctx: CallContext,
): Server {
  const { identity, policy } = ctx;
  const server = new Server({ name: 'procura', version: '0.1.0' }, { capabilities: { tools: {} } });

  // Agents only see what they may call.
  server.setRequestHandler('tools/list', async () => {
    const tools = await upstreams.listTools();
    const decisions = await Promise.all(
      tools.map((t) =>
        policy.evaluate({ identity, tool: t.name }).catch((err: unknown) => {
          // Fail closed: a tool whose decision cannot be made is not listed.
          log.error(
            { err: err instanceof Error ? err.message : String(err), tool: t.name },
            'policy evaluation failed',
          );
          return undefined;
        }),
      ),
    );
    return { tools: tools.filter((_, i) => decisions[i]?.effect === 'allow') };
  });

  server.setRequestHandler('tools/call', async (request) => {
    const started = performance.now();
    const { name } = request.params;
    // `{}`, never undefined: undefined means "listing" to the policy engine and would skip conditional denies.
    const args = request.params.arguments ?? {};
    const upstream = splitToolName(name)?.upstream ?? null;
    const labels = upstreams.metricLabels(name);
    ctx.span.setAttribute(ATTR.toolName, name);
    const input = await inSpan('redaction', { 'procura.direction': 'input' }, (span) => {
      const inspected = redactor.inspectInput(args);
      span.setAttribute('procura.redaction.blocked', inspected.blocked); // detector names only, never values
      return Promise.resolve(inspected);
    });
    const event: AuditEvent = {
      ...EMPTY_EVENT,
      occurredAt: new Date().toISOString(),
      eventType: 'tool_call',
      traceId: activeTraceId(),
      requestId: ctx.requestId,
      agentId: identity.agentId,
      userId: identity.userId,
      userName: identity.userName,
      tokenId: identity.tokenId,
      upstream,
      tool: name,
      policyVersion: policy.version,
      inputRedacted: input.redacted,
      inputHash: inputHash(inputHashKey, args),
    };
    const write = (e: AuditEvent) =>
      inSpan('audit.write', { 'procura.audit.event_type': e.eventType }, async () => {
        try {
          await audit.write(e);
        } catch (err) {
          log.error(
            { err: err instanceof Error ? err.message : String(err), tool: name },
            'audit write failed',
          );
          throw new ProtocolError(-32603, 'Audit log unavailable');
        }
      });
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
          traceId: final.traceId,
        },
        'tools/call',
      );
      ctx.span.setAttributes({
        [ATTR.decision]: final.decision ?? 'none',
        [ATTR.outcome]: final.outcome ?? 'none',
      });
      metrics.toolCalls.add(1, {
        agent: identity.agentId,
        tool: labels.tool,
        decision: final.decision ?? 'none',
        outcome: final.outcome ?? 'none',
      });
      if (final.decision !== 'allow')
        metrics.denials.add(1, {
          agent: identity.agentId,
          tool: labels.tool,
          kind: denialKind(final),
        });
      await write(final);
    };

    // Secrets in the input stop the call before policy evaluation; the message names the kind, never the value.
    if (input.blocked.length > 0) {
      const reason = `Input contains ${input.blocked.join(', ')}: blocked by the redaction policy`;
      await record({
        decision: 'deny',
        policyRuleId: `redaction:${input.blocked.join(',')}`,
        reason,
      });
      return errorResult(`Denied: ${reason}`);
    }

    let decision: Decision;
    try {
      decision = await inSpan('policy', {}, async (span) => {
        const d = await policy.evaluate({ identity, tool: name, args });
        span.setAttributes({
          [ATTR.decision]: d.effect,
          'procura.policy.rule': d.ruleId ?? 'default',
          'procura.policy.version': d.version,
        });
        return d;
      });
    } catch (err) {
      // Fail closed, and audited: an engine error (e.g. OPA unreachable) is a denial with decision = error.
      log.error(
        { err: err instanceof Error ? err.message : String(err), tool: name },
        'policy evaluation failed',
      );
      const reason = 'Policy engine unavailable';
      await record({
        decision: 'error',
        reason,
        outcome: 'error',
        errorCode: 'policy_unavailable',
      });
      return errorResult(`Denied: ${reason}`);
    }
    event.policyVersion = decision.version; // every later record (quota, upstream, output) carries it
    const decided = {
      decision: decision.effect,
      policyRuleId: decision.ruleId,
      reason: decision.reason,
    };
    if (decision.effect === 'deny') {
      await record(decided);
      // A tool result, not a protocol error: the model sees why and can tell the user instead of retrying.
      const rule = decision.ruleId ? ` (rule ${decision.ruleId})` : '';
      return errorResult(`Denied by policy${rule}: ${decision.reason}`);
    }

    // Quotas count only calls the policy allowed. If the counter store is down, fail closed.
    let quota: QuotaResult;
    try {
      quota = await inSpan('quota', {}, async (span) => {
        const q = await quotas.consume(identity, name);
        span.setAttribute('procura.quota.allowed', q.allowed);
        if (q.remaining !== null) span.setAttribute('procura.quota.remaining', q.remaining);
        return q;
      });
    } catch (err) {
      log.error(
        { err: err instanceof Error ? err.message : String(err) },
        'quota store unavailable',
      );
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
    if (quota.usage !== null)
      metrics.quotaUsage.record(quota.usage, { agent: identity.agentId, tool: labels.tool });
    for (const alert of quota.alerts) onQuotaAlert(alert, identity, name);
    if (!quota.allowed) {
      await record({
        decision: 'deny',
        policyRuleId: `quota:${quota.ruleId}`,
        reason: quota.reason,
      });
      return errorResult(`Denied: ${quota.reason}`);
    }

    // Recorded before the call is forwarded: if the outcome row is lost (gateway or Postgres failing mid-call),
    // the call still shows up, as an intent without an outcome. If this write fails, the call is never forwarded.
    await write({
      ...event,
      ...decided,
      occurredAt: new Date().toISOString(),
      eventType: 'tool_call_intent',
      latencyMs: Math.round(performance.now() - started),
    });

    let result: Awaited<ReturnType<Upstreams['callTool']>>;
    const upstreamStarted = performance.now();
    try {
      // The upstream span's context travels as `_meta.traceparent`, so a traced upstream joins this trace.
      result = await inSpan('upstream.call', { [ATTR.upstream]: upstream ?? 'unknown' }, () =>
        upstreams.callTool(name, args, traceMeta()),
      );
      metrics.upstreamDuration.record(performance.now() - upstreamStarted, {
        upstream: labels.upstream,
        outcome: result.isError ? 'error' : 'success',
      });
    } catch (err) {
      metrics.upstreamDuration.record(performance.now() - upstreamStarted, {
        upstream: labels.upstream,
        outcome: 'error',
      });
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
    const output = await inSpan('redaction', { 'procura.direction': 'output' }, (span) => {
      const inspected = redactor.inspectOutput(result);
      span.setAttribute('procura.redaction.blocked', inspected.blocked);
      return Promise.resolve(inspected);
    });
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
  const metrics = createMetrics(); // after startTelemetry(): instruments bind to the global meter provider now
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
        req: (req: { method: string; url: string }) => ({
          method: req.method,
          path: req.url.split('?')[0],
        }),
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
    profile: config.auth.profile,
  });
  // YAML: the gateway watches the file and audits reloads. OPA: the server reloads itself (`--watch`) and
  // reports its version with every decision.
  const policies: { engine: PolicyEngine; close(): void } =
    config.policy.engine === 'opa'
      ? { engine: new OpaPolicyEngine(config.policy), close: () => undefined }
      : new PolicyStore(config.policy.file, app.log, {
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
    const who = {
      agentId: identity.agentId,
      userId: identity.userId,
      userName: identity.userName,
      tool,
    };
    app.log.warn({ ...who, ...alert }, 'quota alert');
    metrics.quotaAlerts.add(1, { rule: alert.ruleId, threshold: alert.threshold });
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
        app.log.warn(
          { err: err instanceof Error ? err.message : String(err) },
          'quota alert webhook failed',
        );
      });
  };
  const upstreams = new Upstreams(
    config.upstreams,
    app.log,
    config.upstreamAuth && clientCredentialsProvider(config.upstreamAuth),
  );
  // Learn the tool names at startup: agents that cached their tool list may call without ever listing again.
  app.addHook('onListen', async () => {
    await upstreams.listTools();
  });
  const mcp = toNodeHandler(
    createMcpHandler(({ authInfo }) => {
      const identity = authInfo?.extra?.identity as Identity | undefined;
      if (!identity) throw new Error('unauthenticated request reached the MCP handler'); // unreachable by design
      const requestId = authInfo?.extra?.requestId as string;
      return createGatewayServer(
        { upstreams, audit, inputHashKey, redactor, quotas, onQuotaAlert, metrics, log: app.log },
        { identity, requestId, policy: policies.engine, span: authInfo?.extra?.span as Span },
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
      const body = request.body as
        | { method?: unknown; params?: { _meta?: Record<string, unknown> } }
        | undefined;
      // Trace context from the MCP request `_meta` (2026-07-28 spec), falling back to W3C HTTP headers.
      const carrier = { ...request.headers, ...body?.params?._meta };
      const method = typeof body?.method === 'string' ? body.method : 'unknown';
      return startRootSpan(carrier, { [ATTR.mcpMethod]: method }, async (root) => {
        const token = bearerToken(request.headers.authorization);
        let identity: Identity;
        try {
          identity = await inSpan('authn', {}, async (span) => {
            if (!token) throw new AuthError('missing bearer token');
            const id = await verify(token);
            span.setAttributes({ [ATTR.agentId]: id.agentId, [ATTR.userId]: id.userId ?? 'none' });
            return id;
          });
        } catch (err) {
          if (!(err instanceof AuthError)) throw err;
          root.setAttribute('procura.authn.failure', err.message);
          if (!token) return challenge(reply);
          request.log.info({ reason: err.message }, 'authentication failed');
          return challenge(reply, 'invalid_token');
        }
        root.setAttributes({
          [ATTR.agentId]: identity.agentId,
          [ATTR.userId]: identity.userId ?? 'none',
        });
        // The raw token stops here: handlers only ever see the derived identity.
        const auth: AuthInfo = {
          token: '[redacted]',
          clientId: identity.agentId,
          scopes: identity.scopes,
          expiresAt: identity.expiresAt,
          extra: { identity, requestId: request.id, span: root },
        };
        Object.assign(request.raw, { auth });
        reply.hijack(); // the MCP handler writes the raw response itself
        await mcp(request.raw, reply.raw, request.body);
      });
    });
    done();
  });
  return app;
}
