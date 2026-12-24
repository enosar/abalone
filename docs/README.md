# Abalone Documentation

> **Status:** Early Alpha — **cannot be relied upon for security yet**.
>
> `abalone` is one layer of defense in depth and is not sufficient on its own.
> Combine it with firewall rules, sandboxing, least-privilege permissions,
> secrets isolation, egress controls, and monitoring.

This directory stores specifications, design decisions, and requirements for `abalone`.

## Where to start

| If you want to... | Read |
| --- | --- |
| Understand the pipeline at a glance | [Architecture](architecture.md) |
| Write or review Cedar policies | [Permissions & Cedar Policy](permissions-spec.md), [Command Tags](command-tags.md), and the runnable [policy examples](../examples/policies/README.md) |
| Learn the parse and intent data model | [IR Specification](ir-spec.md) |
| Understand the safety boundary and current limits | [Security Model](security-model.md), [Trusted Computing Base](tcb.md), and [Known Gaps](known-gaps.md) |
| See why a design choice was made | [Decision Log](decisions/README.md) |

## Reference

- [Architecture](architecture.md) — Pipeline overview from shell input to safety decision.
- [IR Specification](ir-spec.md) — Intermediate Representation node definitions and invariants.
- [Permissions Specification](permissions-spec.md) — Declarative permissions script format and evaluation rules.
- [Security Model & Alpha Limitations](security-model.md) — Threat model, fail-closed goals, and current alpha gaps.
- [Trusted Computing Base](tcb.md) — Retained checker TCB and guarantee boundaries.
- [Known Gaps](known-gaps.md) — First-pass scope, conservative `Unknown` behavior, and current limitations.
- [Top 250 External Commands](top-250-commands.md) — Additional external command inventory beyond coreutils, BusyBox, and shell built-ins, including cloud/IaC, language toolchains, and developer tooling.
- [Command Tags](command-tags.md) — Primary-purpose command tags and Cedar tag denylist policies.
- [Decision Log](decisions/README.md) — Chronological record of accepted design decisions.

## Related material

- [Project README](../README.md) — Quick start, API overview, and the `abalone-hook` pre-execution hook.
- [Example policies](../examples/policies/README.md) — Cedar policies from simple denylists to layered sandboxes.
- [Policy fixture corpus](../tests/fixtures/policy_cases/README.md) — Versioned generic/exact/adversarial executable test data (not a runtime policy pack).
