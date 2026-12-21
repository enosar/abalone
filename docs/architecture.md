# Architecture

`abalone` is structured as a multi-instance, two-layer IR pipeline for coding harnesses:

```text
  shell script (sh/bash/zsh) ──▶ [1. Syntax Parser] ──▶ Layer 1: Syntax IR (IrProgram)
                                                               │
                                                               ▼
                                                        [2. Intent Lowering] ──▶ Layer 2: Intent IR (IntentProgram)
                                                                                       │
  Cedar ValidationSpec ────────────────────────────────────────────────────────────────┼──▶ [3. Scorer (0-99) + Cedar] ──▶ [4. Escaped Assembler]
```

## Stages

1. **Layer 1 Syntax Parser (`src/parser.rs`)**: Parses `sh`, `bash`, and `zsh` scripts (conditionals, variables, command substitutions, pipes, redirections, subshells, and all commands/flags) into `IrProgram`.
2. **Layer 2 Intent Lowering (`src/intent.rs`, `src/coreutils.rs`)**: Converts `IrProgram` into `IntentProgram`, classifying GNU/BSD coreutils, builtins, flags, and targets into semantic intents (`read_files`, `write_files`, `delete_files`, `arbitrary_exec`, etc.).
3. **Risk Scorer (`src/scorer.rs`)**: Scores `IntentProgram` on a `0..=99` risk scale.
4. **Cedar Validator (`src/cedar_engine.rs`)**: Evaluates `IntentProgram` against Cedar `permit`/`forbid` policies and optional risk thresholds.
5. **Escaped Assembler (`src/escape.rs`)**: Renders approved `IrProgram`s into dialect-escaped `sh`, `bash`, or `zsh` commands.
