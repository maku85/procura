import { defineConfig } from 'vitest/config';

export default defineConfig({
  // One file at a time: the files share one stack, including alice's support-search quota window.
  test: { include: ['tests/integration/**/*.test.ts'], fileParallelism: false },
});
