# Abalone Lean 4 Proofs

This directory contains Lean 4 specifications and proofs that deterministically
define the safety and correctness requirements for `abalone`.

## Structure

- `lean-toolchain`: Pinned Lean 4 toolchain version.
- `lakefile.lean`: Lake build configuration.
- `AbaloneProofs/Invariants.lean`: Formal model of `PermissionPolicy`, IR commands/pipelines, and theorems for fail-closed validation, deny-overrides-allow, and pipeline gating.

## Building

If you have Lean 4 (`elan` / `lake`) installed:

```sh
cd lean
lake build
```
