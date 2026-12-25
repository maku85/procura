import {
  type Attributes,
  context,
  isSpanContextValid,
  metrics,
  propagation,
  type Span,
  SpanKind,
  SpanStatusCode,
  trace,
} from '@opentelemetry/api';
import { AsyncLocalStorageContextManager } from '@opentelemetry/context-async-hooks';
import { W3CTraceContextPropagator } from '@opentelemetry/core';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { MeterProvider, PeriodicExportingMetricReader } from '@opentelemetry/sdk-metrics';
import { BatchSpanProcessor, TracerProvider } from '@opentelemetry/sdk-trace';

// Incubating semantic-convention names, copied as strings as the semconv package recommends for incubating ones.
export const ATTR = {
  mcpMethod: 'mcp.method.name',
  toolName: 'gen_ai.tool.name',
  agentId: 'procura.agent.id',
  userId: 'procura.user.id',
  decision: 'procura.decision',
  outcome: 'procura.outcome',
  upstream: 'procura.upstream',
} as const;

/**
 * Registers global tracer and meter providers exporting OTLP/HTTP to `endpoint` (an OTel Collector).
 * Call before buildApp: instruments are created there. Without it every span and metric is a no-op.
 */
export function startTelemetry({
  endpoint,
  serviceName,
  metricIntervalMs = 15_000,
}: {
  endpoint: string;
  serviceName: string;
  metricIntervalMs?: number;
}) {
  const resource = resourceFromAttributes({ 'service.name': serviceName });
  const tracerProvider = new TracerProvider({
    resource,
    spanProcessors: [
      new BatchSpanProcessor({ exporter: new OTLPTraceExporter({ url: `${endpoint}/v1/traces` }) }),
    ],
  });
  const meterProvider = new MeterProvider({
    resource,
    readers: [
      new PeriodicExportingMetricReader({
        exporter: new OTLPMetricExporter({ url: `${endpoint}/v1/metrics` }),
        exportIntervalMillis: metricIntervalMs,
      }),
    ],
  });
  registerGlobals(tracerProvider, meterProvider);
  return { shutdown: () => Promise.all([tracerProvider.shutdown(), meterProvider.shutdown()]) };
}

/** Shared with tests, which register in-memory exporters the same way. */
export function registerGlobals(tracerProvider: TracerProvider, meterProvider: MeterProvider) {
  context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
  propagation.setGlobalPropagator(new W3CTraceContextPropagator());
  trace.setGlobalTracerProvider(tracerProvider);
  metrics.setGlobalMeterProvider(meterProvider);
}

const tracer = () => trace.getTracer('procura-gateway');

/**
 * Runs `fn` in a child span of the active one. On error the span records only the error type: messages can
 * carry payload data, and span attributes must never contain unredacted content.
 */
export function inSpan<T>(
  name: string,
  attributes: Attributes,
  fn: (span: Span) => Promise<T>,
): Promise<T> {
  return tracer().startActiveSpan(name, { attributes }, async (span) => {
    try {
      return await fn(span);
    } catch (err) {
      span.setStatus({ code: SpanStatusCode.ERROR });
      span.setAttribute('error.type', err instanceof Error ? err.name : 'unknown');
      throw err;
    } finally {
      span.end();
    }
  });
}

export function startRootSpan<T>(
  carrier: Record<string, unknown>,
  attributes: Attributes,
  fn: (span: Span) => Promise<T>,
) {
  // Continue the caller's trace if it sent W3C trace context (MCP `_meta` keys or HTTP headers).
  const parent = propagation.extract(context.active(), carrier);
  return context.with(parent, () =>
    tracer().startActiveSpan('mcp.request', { attributes, kind: SpanKind.SERVER }, async (span) => {
      try {
        return await fn(span);
      } finally {
        span.end();
      }
    }),
  );
}

/** W3C trace context of the active span, as MCP request `_meta` (`traceparent`, `tracestate`). */
export function traceMeta(): Record<string, string> {
  const carrier: Record<string, string> = {};
  propagation.inject(context.active(), carrier);
  return carrier;
}

export function activeTraceId(): string | null {
  const ctx = trace.getActiveSpan()?.spanContext();
  return ctx && isSpanContextValid(ctx) ? ctx.traceId : null;
}

/** Labels are bounded (agent, tool, decision, kind): never the user, which would mean one series per person. */
export function createMetrics() {
  const meter = metrics.getMeter('procura-gateway');
  return {
    toolCalls: meter.createCounter('procura.tool_calls', {
      description: 'tools/call handled, by decision and outcome',
    }),
    denials: meter.createCounter('procura.denials', {
      description: 'denied tool calls, by kind of denial',
    }),
    upstreamDuration: meter.createHistogram('procura.upstream.duration', {
      description: 'upstream tools/call latency',
      unit: 'ms',
    }),
    quotaUsage: meter.createHistogram('procura.quota.usage', {
      description: 'quota usage ratio (count/limit, tightest rule) per call',
      advice: { explicitBucketBoundaries: [0.25, 0.5, 0.8, 1, 1.5] },
    }),
    quotaAlerts: meter.createCounter('procura.quota.alerts', {
      description: 'quota alerts by threshold',
    }),
  };
}
export type GatewayMetrics = ReturnType<typeof createMetrics>;
