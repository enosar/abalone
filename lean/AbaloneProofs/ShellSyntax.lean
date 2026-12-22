/-!
# Layer 1 Shell Flavor and Feature Matrix (Lean 4)

This module models the explicit shell flavor hint and the feature support
matrix for the four Layer 1 shell dialects: plain POSIX `sh`, `bash`, `zsh`,
and `ash`.
-/

namespace AbaloneProofs

/-- Shell dialects with explicit Layer 1 flavor support. -/
inductive ShellFlavor where
  | sh
  | bash
  | zsh
  | ash
  deriving Repr, DecidableEq

/-- Syntax/feature flags modeled across the supported shell flavors. -/
inductive ShellFeature where
  | posixFunctions
  | variables
  | conditionals
  | loops
  | functionKeyword
  | extendedTest
  | arithmetic
  | processSubstitution
  | hereString
  | select
  | repeat
  deriving Repr, DecidableEq

/-- Features supported by every modeled flavor, including plain POSIX `sh`. -/
def basePosixFeatures : List ShellFeature :=
  [.posixFunctions, .variables, .conditionals, .loops]

/-- Extensions supported by `bash` and `zsh` but rejected by `sh` and `ash`. -/
def bashZshExtensions : List ShellFeature :=
  [.functionKeyword, .extendedTest, .arithmetic,
    .processSubstitution, .hereString, .select]

/-- Features supported by each shell flavor. -/
def ShellFlavor.supportedFeatures : ShellFlavor -> List ShellFeature
  | .sh => basePosixFeatures
  | .ash => basePosixFeatures
  | .bash => basePosixFeatures ++ bashZshExtensions
  | .zsh => basePosixFeatures ++ bashZshExtensions ++ [.repeat]

/-- Decision procedure for whether a flavor supports a feature. -/
def ShellFlavor.supports (flavor : ShellFlavor) (feature : ShellFeature) : Bool :=
  (flavor.supportedFeatures).contains feature

/-- Explicit shell flavor hint attached to Layer 1 syntax input. -/
structure ShellSyntaxHints where
  flavor : ShellFlavor := .sh
  deriving Repr, DecidableEq

/-- All four flavors support POSIX functions and variables. -/
theorem all_flavors_support_functions_and_variables :
    (ShellFlavor.sh.supports .posixFunctions = true ∧
      ShellFlavor.bash.supports .posixFunctions = true ∧
      ShellFlavor.zsh.supports .posixFunctions = true ∧
      ShellFlavor.ash.supports .posixFunctions = true) ∧
    (ShellFlavor.sh.supports .variables = true ∧
      ShellFlavor.bash.supports .variables = true ∧
      ShellFlavor.zsh.supports .variables = true ∧
      ShellFlavor.ash.supports .variables = true) := by
  decide

/-- All four flavors support conditionals and loops. -/
theorem all_flavors_support_conditionals_and_loops :
    (ShellFlavor.sh.supports .conditionals = true ∧
      ShellFlavor.bash.supports .conditionals = true ∧
      ShellFlavor.zsh.supports .conditionals = true ∧
      ShellFlavor.ash.supports .conditionals = true) ∧
    (ShellFlavor.sh.supports .loops = true ∧
      ShellFlavor.bash.supports .loops = true ∧
      ShellFlavor.zsh.supports .loops = true ∧
      ShellFlavor.ash.supports .loops = true) := by
  decide

/-- `bash` and `zsh` support the function keyword and all listed extensions. -/
theorem bash_zsh_support_extensions :
    (ShellFlavor.bash.supports .functionKeyword = true ∧
      ShellFlavor.zsh.supports .functionKeyword = true ∧
      ShellFlavor.bash.supports .extendedTest = true ∧
      ShellFlavor.zsh.supports .extendedTest = true ∧
      ShellFlavor.bash.supports .arithmetic = true ∧
      ShellFlavor.zsh.supports .arithmetic = true ∧
      ShellFlavor.bash.supports .processSubstitution = true ∧
      ShellFlavor.zsh.supports .processSubstitution = true ∧
      ShellFlavor.bash.supports .hereString = true ∧
      ShellFlavor.zsh.supports .hereString = true ∧
      ShellFlavor.bash.supports .select = true ∧
      ShellFlavor.zsh.supports .select = true) := by
  decide

/-- Plain `sh` and `ash` reject every bash/zsh-only extension. -/
theorem sh_ash_reject_extensions :
    (ShellFlavor.sh.supports .functionKeyword = false ∧
      ShellFlavor.sh.supports .extendedTest = false ∧
      ShellFlavor.sh.supports .arithmetic = false ∧
      ShellFlavor.sh.supports .processSubstitution = false ∧
      ShellFlavor.sh.supports .hereString = false ∧
      ShellFlavor.sh.supports .select = false) ∧
    (ShellFlavor.ash.supports .functionKeyword = false ∧
      ShellFlavor.ash.supports .extendedTest = false ∧
      ShellFlavor.ash.supports .arithmetic = false ∧
      ShellFlavor.ash.supports .processSubstitution = false ∧
      ShellFlavor.ash.supports .hereString = false ∧
      ShellFlavor.ash.supports .select = false) := by
  decide

/-- `repeat` is supported by `zsh` only. -/
theorem repeat_only_in_zsh :
    ShellFlavor.zsh.supports .repeat = true ∧
      ShellFlavor.sh.supports .repeat = false ∧
      ShellFlavor.bash.supports .repeat = false ∧
      ShellFlavor.ash.supports .repeat = false := by
  decide

/-- Concrete executable support-matrix witness across `sh`, `bash`, and `zsh`. -/
theorem shell_flavor_witness :
    ShellFlavor.bash.supports .hereString = true ∧
      ShellFlavor.sh.supports .hereString = false ∧
      ShellFlavor.zsh.supports .repeat = true ∧
      ShellFlavor.bash.supports .repeat = false ∧
      ShellFlavor.ash.supports .select = false := by
  decide

/-- The default explicit shell flavor hint is plain POSIX `sh`. -/
theorem default_shell_syntax_hints_flavor_sh :
    ({} : ShellSyntaxHints).flavor = .sh := rfl

#print axioms all_flavors_support_functions_and_variables
#print axioms all_flavors_support_conditionals_and_loops
#print axioms bash_zsh_support_extensions
#print axioms sh_ash_reject_extensions
#print axioms repeat_only_in_zsh
#print axioms shell_flavor_witness
#print axioms default_shell_syntax_hints_flavor_sh

end AbaloneProofs
