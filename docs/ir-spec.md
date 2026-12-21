# IR Specification

The Intermediate Representation (`src/ir.rs`) models a restricted, statically analyzable subset of POSIX-like shell commands.

## Core Types

- `IrProgram`: Ordered list of `IrStatement`s.
- `IrStatement::Pipeline(IrPipeline)`: One or more `IrCommand`s connected by `|`.
- `IrCommand`:
  - `env_assignments: Vec<EnvAssignment>` (`KEY=VALUE` prefixes)
  - `program: IrWord`
  - `args: Vec<IrWord>`
  - `redirects: Vec<IrRedirect>` (`<`, `>`, `>>`)
- `IrWord::Literal(String)`: Literal word value (no unexpanded variables or command substitutions in alpha).

## Invariants (To Be Formalized in `lean/`)

1. No `IrWord::Literal` contains NUL (`\0`) bytes.
2. `EnvAssignment.key` is a valid POSIX identifier (`[A-Za-z_][A-Za-z0-9_]*`).
3. Every `IrCommand` in `IrProgram` must be explicitly validated before assembly.
