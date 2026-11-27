# ADR 0001: policy engine behind an interface; YAML first, OPA as an adapter

**Status:** accepted (M3, OPA adapter in M8)

## Context

Authorization must be code: reviewed, versioned, testable. Teams differ: some want a small readable file,
others already run Open Policy Agent and write Rego.

## Decision

A `PolicyEngine` interface with one async method, `evaluate({ identity, tool, args }) → { effect, ruleId,
reason, version }`. `args === undefined` means "listing" (`tools/list`).

- **YAML engine (default):** deny by default, **deny-overrides** (any matching deny wins, then any allow), so rule
  order never matters and an added allow cannot punch through a deny. Strict schema; hot-reloaded; versioned
  by content hash.
- **OPA adapter:** REST Data API, strict decision schema, fail closed on any error. The Rego declares its own
  version. Hot reload is OPA's job.
- **Parity test:** one table of demo cases runs against both engines.

## Consequences

- Swapping engines is a config change (`policy.engine`), proven by running the whole integration suite on both.
- With several matching deny rules, the engines may report different rule ids for the same (deny) effect.
- OPA adds a network hop and a dependency; its outage denies everything (by design).
