# Decision Log

Chronological index of durable project decisions. Each numbered entry records context, alternatives, the accepted choice, rationale, consequences, decision source, and links to proof/verification.

| ID | Date | Status | Title |
| --- | --- | --- | --- |
| [0001](0001-safety-checker-only.md) | 2026-12-21 | Accepted | Restrict abalone to static command safety checking |
| [0002](0002-workspace-subcrates.md) | 2026-12-21 | Accepted | Split the pipeline into workspace sub-crates with a facade |
| [0003](0003-standard-intents-catalog-flavors.md) | 2026-12-21 | Accepted | Standardized Layer 2 intents, source-inventory catalogs, and shell/environment flavor hints |
| [0004](0004-supported-scope-and-unknown.md) | 2026-12-22 | Accepted | ~90% common-command scope, documented known gaps, and policy-visible Unknown effects |
| [0005](0005-top-250-command-catalog.md) | 2026-12-22 | Accepted | Top-250 external command catalog with standardized intents for new tools |
| [0006](0006-command-tags.md) | 2026-12-22 | Accepted | Primary-purpose command tags and Cedar tag denylists |
| [0007](0007-policy-annotations-and-hook-binary.md) | 2026-12-23 | Accepted | Cedar policy annotations and pre-execution hook binary |
| [0008](0008-pr3-syntax-features.md) | 2026-12-22 | Accepted | Port PR #3 static-checker syntax features |
| [0009](0009-license-apache.md) | 2026-12-23 | Accepted | Apache-2.0 license and contribution policy |
| [0010](0010-ssh-remote-command-policy.md) | 2026-12-23 | Accepted | SSH inline remote-command policy visibility and `remote_hosts` |
| [0011](0011-structured-decision-reasons.md) | 2026-12-23 | Accepted | Structured decision reasons and author-defined Cedar explanations |
| [0012](0012-property-tests-for-lean-invariants.md) | 2026-12-23 | Accepted | Deterministic property tests for Lean invariants and Cedar policy evaluation |
| [0013](0013-canonical-dataflow-edges.md) | 2026-12-23 | Accepted | Canonical dataflow graph and semantic equivalence projection |
| [0014](0014-contributor-precision-and-wrapper-lowering.md) | 2026-12-24 | Accepted | Contributor precision, path normalization, wrapper lowering, and dynamic parser acceptance |
| [0015](0015-remaining-issues-and-fixture-contract.md) | 2026-12-24 | Accepted | Remaining issue series: builtins/streams, network/history models, and fixture contract |
| [0016](0016-hardening-issue-fixes.md) | 2026-12-24 | Accepted | Hardening issue fixes: parser separators, indirect evidence, env keys, aliases, proxy policy coverage |
| [0017](0017-qemu-audit-harness.md) | 2026-12-24 | Accepted | Isolated QEMU/eBPF audit harness with cached Nix packages |
| [0018](0018-vm-risk-and-builtin-coverage.md) | 2026-12-24 | Accepted | VM top-quartile risk utility and all-shell builtin coverage |
| [0019](0019-vm-installed-app-probes.md) | 2026-12-24 | Accepted | Installed application probes in the QEMU harness |
| [0020](0020-freebsd-dtrace-audit-harness.md) | 2026-12-30 | Accepted | Native FreeBSD policy and BSD-tool syscall audit with DTrace |
| [0021](0021-freebsd-expanded-policy-and-application-matrix.md) | 2026-12-30 | Accepted | Expanded FreeBSD policy, command and native application matrix |
| [0022](0022-macos-userland-harness.md) | 2027-01-01 | Accepted | Native macOS BSD userland, APFS and Xcode functional harness |
