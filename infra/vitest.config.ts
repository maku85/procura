import { defineConfig } from 'vitest/config';

// Only infra/test: cdk.out/ holds staged copies of the whole repo (Docker asset), tests included.
export default defineConfig({ test: { include: ['test/**/*.test.ts'], testTimeout: 60_000 } });
