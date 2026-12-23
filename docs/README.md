# Abalone Documentation

> **Status:** Early Alpha — **cannot be relied upon for security yet**.
>
> `abalone` is one layer of defense in depth and is not sufficient on its own.
> Combine it with firewall rules, sandboxing, least-privilege permissions,
> secrets isolation, egress controls, and monitoring.

This directory stores specifications, design decisions, and requirements for `abalone`.

## Contents

- [Architecture](architecture.md) — Pipeline overview from shell input to safety decision.
- [IR Specification](ir-spec.md) — Intermediate Representation node definitions and invariants.
- [Permissions Specification](permissions-spec.md) — Declarative permissions script format and evaluation rules.
- [Security Model & Alpha Limitations](security-model.md) — Threat model, fail-closed goals, and current alpha gaps.
- [Trusted Computing Base](tcb.md) — Retained checker TCB and guarantee boundaries.
- [Top 250 External Commands](top-250-commands.md) — Additional external command inventory beyond coreutils, BusyBox, and shell built-ins, including cloud/IaC, language toolchains, and developer tooling.
- [Command Tags](command-tags.md) — Primary-purpose command tags and Cedar tag denylist policies.
- [Decision Log](decisions/README.md) — Chronological record of accepted design decisions.
