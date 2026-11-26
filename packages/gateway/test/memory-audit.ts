import type { AuditEvent } from '../src/audit/chain.ts';
import type { AuditSink } from '../src/audit/postgres.ts';

export class MemoryAuditSink implements AuditSink {
  events: AuditEvent[] = [];
  failing = false;
  write(event: AuditEvent): Promise<void> {
    if (this.failing) return Promise.reject(new Error('db down'));
    this.events.push(event);
    return Promise.resolve();
  }
  close(): Promise<void> {
    return Promise.resolve();
  }
}
