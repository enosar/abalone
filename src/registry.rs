use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::coreutils::{classify_command, CoreutilFamily};

/// High-level effect category for static analysis and capability classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EffectKind {
    FileRead,
    FileWrite,
    FileDelete,
    FileMetadata,
    Network,
    PortBind,
    ProcessSignal,
    ProcessExec,
    PrivilegeChange,
    EnvMutation,
    SystemRead,
}

/// Version of the built-in command semantics registry.
pub const REGISTRY_VERSION: &str = "2026.1.0";

/// Operating system family for platform-specific utility semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlatformOs {
    Linux,
    MacOs,
    FreeBsd,
    OpenBsd,
    Unknown,
}

/// Utility implementation family (GNU, BSD, BusyBox, POSIX, or External/Unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UtilityImpl {
    Posix,
    Gnu,
    Bsd,
    BusyBox,
    External,
}

/// Explicit platform and utility-version hint supplied by the caller or remote target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlatformHint {
    pub os: PlatformOs,
    pub utility_impl: UtilityImpl,
    pub version: Option<String>,
}

impl Default for PlatformHint {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        let os = PlatformOs::Linux;
        #[cfg(target_os = "macos")]
        let os = PlatformOs::MacOs;
        #[cfg(target_os = "freebsd")]
        let os = PlatformOs::FreeBsd;
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        let os = PlatformOs::Unknown;

        let utility_impl = match os {
            PlatformOs::MacOs | PlatformOs::FreeBsd | PlatformOs::OpenBsd => UtilityImpl::Bsd,
            _ => UtilityImpl::Gnu,
        };

        Self {
            os,
            utility_impl,
            version: None,
        }
    }
}

/// Typed classification for command-line flag values and positional operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArgType {
    PathRead,
    PathWrite,
    PathDelete,
    PathAny,
    Pattern,
    Integer,
    StringVal,
    Url,
    Port,
    Signal,
    UserOrGroup,
    Mode,
}

/// Role of a positional operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperandRole {
    Input,
    Output,
    Target,
    Pattern,
    Expression,
}

/// Idempotency classification for safe retry / reconciliation decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IdempotencyClass {
    /// Safe to retry without side-effect drift (e.g. `ls`, `cat`, `sha256sum`, `mkdir -p`).
    Idempotent,
    /// Idempotent only under specific flags or preconditions (e.g. `rm -f`, `ln -sf`).
    Conditional,
    /// Not idempotent; retrying may duplicate or corrupt state (e.g. `mv`, `rm`, `kill`, `curl -X POST`).
    NonIdempotent,
}

/// Specification of a single command flag / option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSpec {
    /// Canonical normalized flag name (e.g. `"--long-format"`, `"--recursive"`).
    pub canonical: String,
    /// Accepted flag spellings (e.g. `["-l", "--format=long"]`).
    pub aliases: Vec<String>,
    /// Whether this flag consumes the next argument (or `=value`).
    pub takes_value: bool,
    /// Expected value type when `takes_value` is `true`.
    pub value_type: Option<ArgType>,
    /// If `Some`, this flag is specific to a particular utility implementation.
    pub impl_specific: Option<UtilityImpl>,
    /// Canonical flags that are mutually exclusive or incompatible with this flag.
    pub incompatible_with: Vec<String>,
    /// Whether this flag introduces irreversible behavior (e.g. `--no-preserve-root`, `-f`).
    pub irreversible: bool,
}

/// Specification of a positional operand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperandSpec {
    pub name: String,
    pub role: OperandRole,
    pub arg_type: ArgType,
    pub required: bool,
    pub variadic: bool,
}

/// Meaning of a command exit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCodeMeaning {
    pub code: i32,
    pub meaning: String,
    pub is_success: bool,
    pub is_indeterminate: bool,
}

/// Canonical normalized operation across GNU/BSD/BusyBox/POSIX utilities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanonicalOp {
    ListDirectory {
        long_format: bool,
        all: bool,
        recursive: bool,
    },
    ReadFile,
    WriteFile {
        append: bool,
        create_only: bool,
    },
    CopyFile {
        recursive: bool,
        force: bool,
    },
    MoveFile {
        force: bool,
        no_clobber: bool,
    },
    RemoveFile {
        recursive: bool,
        force: bool,
    },
    MakeDir {
        parents: bool,
    },
    SearchText {
        extended_regex: bool,
        fixed_strings: bool,
        recursive: bool,
    },
    HashCompute {
        algorithm: String,
    },
    ChangeMode {
        recursive: bool,
    },
    ChangeOwner {
        recursive: bool,
    },
    NetworkFetch {
        method: String,
    },
    Archive {
        mode: String,
    },
    ProcessInspect,
    ProcessSignal {
        signal: String,
    },
    SystemInfo,
    TextOutput,
    NoOp,
    UnknownExecutable {
        program: String,
    },
}

/// Complete machine-readable specification for a utility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtilitySpec {
    pub name: String,
    pub family: CoreutilFamily,
    pub default_impl: UtilityImpl,
    pub min_version: Option<String>,
    pub flags: Vec<FlagSpec>,
    pub operands: Vec<OperandSpec>,
    pub base_effects: Vec<EffectKind>,
    pub exit_codes: Vec<ExitCodeMeaning>,
    pub irreversible: bool,
    pub idempotency: IdempotencyClass,
}

/// Result of resolving a command invocation against the [`UtilityRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedCommandSemantics {
    pub program: String,
    pub canonical_op: CanonicalOp,
    pub known_utility: bool,
    pub normalized_flags: Vec<String>,
    pub input_args: Vec<String>,
    pub output_args: Vec<String>,
    pub effects: Vec<EffectKind>,
    pub irreversible: bool,
    pub idempotency: IdempotencyClass,
    pub exit_codes: Vec<ExitCodeMeaning>,
    pub diagnostics: Vec<String>,
}

/// Versioned registry of command semantics, flag normalizations, and exit-code meanings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtilityRegistry {
    pub version: String,
    specs: BTreeMap<String, UtilitySpec>,
}

impl Default for UtilityRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UtilityRegistry {
    /// Construct the default versioned registry with POSIX, GNU, BSD, and BusyBox specs.
    #[must_use]
    pub fn new() -> Self {
        let mut reg = Self {
            version: REGISTRY_VERSION.to_string(),
            specs: BTreeMap::new(),
        };
        reg.register_builtins();
        reg
    }

    /// Look up a utility specification by basename.
    #[must_use]
    pub fn get(&self, program: &str) -> Option<&UtilitySpec> {
        let base = program.rsplit('/').next().unwrap_or(program);
        self.specs.get(base)
    }

    /// Register or override a [`UtilitySpec`].
    pub fn register(&mut self, spec: UtilitySpec) {
        self.specs.insert(spec.name.clone(), spec);
    }

    /// Resolve and validate a command invocation's flags, operands, canonical operation,
    /// effects, and exit-code semantics under `hint`.
    pub fn resolve_command(
        &self,
        program: &str,
        args: &[String],
        hint: &PlatformHint,
    ) -> Result<ResolvedCommandSemantics, String> {
        let base = program.rsplit('/').next().unwrap_or(program);
        let Some(spec) = self.specs.get(base) else {
            // Fail-closed: unknown executables are explicitly marked unknown with unknown effects.
            let _profile = classify_command(base);
            return Ok(ResolvedCommandSemantics {
                program: base.to_string(),
                canonical_op: CanonicalOp::UnknownExecutable {
                    program: base.to_string(),
                },
                known_utility: false,
                normalized_flags: Vec::new(),
                input_args: args.to_vec(),
                output_args: Vec::new(),
                effects: vec![EffectKind::ProcessExec],
                irreversible: true,
                idempotency: IdempotencyClass::NonIdempotent,
                exit_codes: vec![ExitCodeMeaning {
                    code: 0,
                    meaning: "process exited 0 (semantics unknown)".to_string(),
                    is_success: true,
                    is_indeterminate: true,
                }],
                diagnostics: vec![format!(
                    "unknown executable `{base}`: effects and exit codes cannot be statically guaranteed"
                )],
            });
        };

        let mut normalized_flags = Vec::new();
        let mut flag_set = BTreeSet::new();
        let mut positionals = Vec::new();
        let mut irreversible = spec.irreversible;
        let mut i = 0usize;
        let mut end_of_flags = false;

        while i < args.len() {
            let arg = &args[i];
            if !end_of_flags && arg == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if !end_of_flags && arg.starts_with("--") && arg.len() > 2 {
                let (flag_name, has_eq_val) = match arg.split_once('=') {
                    Some((k, _)) => (k, true),
                    None => (arg.as_str(), false),
                };
                if let Some(fspec) = find_flag(spec, flag_name) {
                    check_flag_impl(base, fspec, hint)?;
                    if fspec.irreversible {
                        irreversible = true;
                    }
                    normalized_flags.push(fspec.canonical.clone());
                    flag_set.insert(fspec.canonical.clone());
                    if fspec.takes_value && !has_eq_val {
                        if i + 1 >= args.len() {
                            return Err(format!(
                                "flag `{flag_name}` for `{base}` requires a value"
                            ));
                        }
                        i += 1;
                    }
                } else {
                    normalized_flags.push(flag_name.to_string());
                    flag_set.insert(flag_name.to_string());
                }
            } else if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
                // Handle single or bundled short flags
                if let Some(fspec) = find_flag(spec, arg) {
                    check_flag_impl(base, fspec, hint)?;
                    if fspec.irreversible {
                        irreversible = true;
                    }
                    normalized_flags.push(fspec.canonical.clone());
                    flag_set.insert(fspec.canonical.clone());
                    if fspec.takes_value {
                        if i + 1 >= args.len() {
                            return Err(format!("flag `{arg}` for `{base}` requires a value"));
                        }
                        i += 1;
                    }
                } else {
                    for ch in arg[1..].chars() {
                        let short = format!("-{ch}");
                        if let Some(fspec) = find_flag(spec, &short) {
                            check_flag_impl(base, fspec, hint)?;
                            if fspec.irreversible {
                                irreversible = true;
                            }
                            normalized_flags.push(fspec.canonical.clone());
                            flag_set.insert(fspec.canonical.clone());
                            if fspec.takes_value {
                                // Remainder of bundled arg or next arg is the value
                                break;
                            }
                        } else {
                            normalized_flags.push(short.clone());
                            flag_set.insert(short);
                        }
                    }
                }
            } else {
                positionals.push(arg.clone());
            }
            i += 1;
        }

        // Check mutually exclusive / incompatible flags
        for fspec in &spec.flags {
            if flag_set.contains(&fspec.canonical) {
                for incompat in &fspec.incompatible_with {
                    if flag_set.contains(incompat) {
                        return Err(format!(
                            "mutually exclusive flags for `{base}`: `{}` and `{incompat}`",
                            fspec.canonical
                        ));
                    }
                }
            }
        }

        let (input_args, output_args) = classify_operands(base, &positionals);
        let canonical_op = normalize_canonical_op(base, &flag_set, hint);

        // Refine idempotency based on flags (e.g. `mkdir -p`, `rm -f`)
        let idempotency = match base {
            "mkdir" if flag_set.contains("--parents") => IdempotencyClass::Idempotent,
            "rm" if flag_set.contains("--force") => IdempotencyClass::Conditional,
            _ => spec.idempotency,
        };

        Ok(ResolvedCommandSemantics {
            program: base.to_string(),
            canonical_op,
            known_utility: true,
            normalized_flags,
            input_args,
            output_args,
            effects: spec.base_effects.clone(),
            irreversible,
            idempotency,
            exit_codes: spec.exit_codes.clone(),
            diagnostics: Vec::new(),
        })
    }

    fn register_builtins(&mut self) {
        let ok_fail = || {
            vec![
                ExitCodeMeaning {
                    code: 0,
                    meaning: "success".to_string(),
                    is_success: true,
                    is_indeterminate: false,
                },
                ExitCodeMeaning {
                    code: 1,
                    meaning: "operation failed".to_string(),
                    is_success: false,
                    is_indeterminate: false,
                },
            ]
        };

        // ls
        self.register(UtilitySpec {
            name: "ls".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag("--long", &["-l"], false, None, &["--one-per-line"], false),
                flag("--one-per-line", &["-1"], false, None, &["--long"], false),
                flag("--all", &["-a"], false, None, &[], false),
                flag("--recursive", &["-R"], false, None, &[], false),
                flag("--human-readable", &["-h"], false, None, &[], false),
            ],
            operands: vec![operand(
                "path",
                OperandRole::Input,
                ArgType::PathRead,
                false,
                true,
            )],
            base_effects: vec![EffectKind::FileMetadata, EffectKind::FileRead],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Idempotent,
        });

        // cat, head, tail
        for name in ["cat", "head", "tail"] {
            self.register(UtilitySpec {
                name: name.to_string(),
                family: CoreutilFamily::SharedCoreutils,
                default_impl: UtilityImpl::Posix,
                min_version: None,
                flags: vec![
                    flag_val("--lines", &["-n"], ArgType::Integer, &[]),
                    flag_val("--bytes", &["-c"], ArgType::Integer, &[]),
                ],
                operands: vec![operand(
                    "file",
                    OperandRole::Input,
                    ArgType::PathRead,
                    false,
                    true,
                )],
                base_effects: vec![EffectKind::FileRead],
                exit_codes: ok_fail(),
                irreversible: false,
                idempotency: IdempotencyClass::Idempotent,
            });
        }

        // touch
        self.register(UtilitySpec {
            name: "touch".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![flag("--no-create", &["-c"], false, None, &[], false)],
            operands: vec![operand(
                "file",
                OperandRole::Output,
                ArgType::PathWrite,
                true,
                true,
            )],
            base_effects: vec![EffectKind::FileWrite, EffectKind::FileMetadata],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Conditional,
        });

        // mkdir
        self.register(UtilitySpec {
            name: "mkdir".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag("--parents", &["-p"], false, None, &[], false),
                flag_val("--mode", &["-m"], ArgType::Mode, &[]),
            ],
            operands: vec![operand(
                "dir",
                OperandRole::Output,
                ArgType::PathWrite,
                true,
                true,
            )],
            base_effects: vec![EffectKind::FileWrite],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Conditional,
        });

        // cp
        self.register(UtilitySpec {
            name: "cp".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag("--recursive", &["-r", "-R"], false, None, &[], false),
                flag(
                    "--force",
                    &["-f"],
                    false,
                    None,
                    &["--no-clobber", "--interactive"],
                    true,
                ),
                flag("--no-clobber", &["-n"], false, None, &["--force"], false),
                flag("--interactive", &["-i"], false, None, &["--force"], false),
            ],
            operands: vec![
                operand("src", OperandRole::Input, ArgType::PathRead, true, true),
                operand("dst", OperandRole::Output, ArgType::PathWrite, true, false),
            ],
            base_effects: vec![EffectKind::FileRead, EffectKind::FileWrite],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Conditional,
        });

        // mv
        self.register(UtilitySpec {
            name: "mv".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag(
                    "--force",
                    &["-f"],
                    false,
                    None,
                    &["--no-clobber", "--interactive"],
                    true,
                ),
                flag("--no-clobber", &["-n"], false, None, &["--force"], false),
                flag("--interactive", &["-i"], false, None, &["--force"], false),
            ],
            operands: vec![
                operand("src", OperandRole::Input, ArgType::PathDelete, true, true),
                operand("dst", OperandRole::Output, ArgType::PathWrite, true, false),
            ],
            base_effects: vec![
                EffectKind::FileRead,
                EffectKind::FileWrite,
                EffectKind::FileDelete,
            ],
            exit_codes: ok_fail(),
            irreversible: true,
            idempotency: IdempotencyClass::NonIdempotent,
        });

        // rm
        self.register(UtilitySpec {
            name: "rm".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag("--recursive", &["-r", "-R"], false, None, &[], true),
                flag("--force", &["-f"], false, None, &["--interactive"], true),
                flag("--interactive", &["-i"], false, None, &["--force"], false),
                flag("--no-preserve-root", &[], false, None, &[], true),
            ],
            operands: vec![operand(
                "path",
                OperandRole::Target,
                ArgType::PathDelete,
                true,
                true,
            )],
            base_effects: vec![EffectKind::FileDelete],
            exit_codes: ok_fail(),
            irreversible: true,
            idempotency: IdempotencyClass::NonIdempotent,
        });

        // grep
        self.register(UtilitySpec {
            name: "grep".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![
                flag(
                    "--extended-regexp",
                    &["-E"],
                    false,
                    None,
                    &["--fixed-strings", "--perl-regexp"],
                    false,
                ),
                flag(
                    "--fixed-strings",
                    &["-F"],
                    false,
                    None,
                    &["--extended-regexp", "--perl-regexp"],
                    false,
                ),
                flag_impl(
                    "--perl-regexp",
                    &["-P"],
                    UtilityImpl::Gnu,
                    &["--extended-regexp", "--fixed-strings"],
                ),
                flag("--recursive", &["-r", "-R"], false, None, &[], false),
                flag("--ignore-case", &["-i"], false, None, &[], false),
                flag("--quiet", &["-q"], false, None, &[], false),
            ],
            operands: vec![
                operand(
                    "pattern",
                    OperandRole::Pattern,
                    ArgType::Pattern,
                    true,
                    false,
                ),
                operand("file", OperandRole::Input, ArgType::PathRead, false, true),
            ],
            base_effects: vec![EffectKind::FileRead],
            exit_codes: vec![
                ExitCodeMeaning {
                    code: 0,
                    meaning: "one or more lines matched".to_string(),
                    is_success: true,
                    is_indeterminate: false,
                },
                ExitCodeMeaning {
                    code: 1,
                    meaning: "no lines matched".to_string(),
                    is_success: true,
                    is_indeterminate: false,
                },
                ExitCodeMeaning {
                    code: 2,
                    meaning: "error occurred".to_string(),
                    is_success: false,
                    is_indeterminate: false,
                },
            ],
            irreversible: false,
            idempotency: IdempotencyClass::Idempotent,
        });

        // sha256sum (GNU), shasum (BSD/macOS), md5sum (GNU), md5 (BSD)
        for (name, family, def_impl) in [
            ("sha256sum", CoreutilFamily::GnuCoreutils, UtilityImpl::Gnu),
            ("md5sum", CoreutilFamily::GnuCoreutils, UtilityImpl::Gnu),
            ("shasum", CoreutilFamily::BsdCoreutils, UtilityImpl::Bsd),
            ("md5", CoreutilFamily::BsdCoreutils, UtilityImpl::Bsd),
        ] {
            self.register(UtilitySpec {
                name: name.to_string(),
                family,
                default_impl: def_impl,
                min_version: None,
                flags: vec![
                    flag("--binary", &["-b"], false, None, &[], false),
                    flag("--check", &["-c"], false, None, &[], false),
                    flag_val("--algorithm", &["-a"], ArgType::StringVal, &[]),
                ],
                operands: vec![operand(
                    "file",
                    OperandRole::Input,
                    ArgType::PathRead,
                    false,
                    true,
                )],
                base_effects: vec![EffectKind::FileRead],
                exit_codes: ok_fail(),
                irreversible: false,
                idempotency: IdempotencyClass::Idempotent,
            });
        }

        // chmod
        self.register(UtilitySpec {
            name: "chmod".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![flag("--recursive", &["-R"], false, None, &[], true)],
            operands: vec![
                operand("mode", OperandRole::Expression, ArgType::Mode, true, false),
                operand("path", OperandRole::Target, ArgType::PathWrite, true, true),
            ],
            base_effects: vec![EffectKind::FileMetadata],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Idempotent,
        });

        // curl
        self.register(UtilitySpec {
            name: "curl".to_string(),
            family: CoreutilFamily::External,
            default_impl: UtilityImpl::External,
            min_version: None,
            flags: vec![
                flag_val("--request", &["-X"], ArgType::StringVal, &[]),
                flag_val("--output", &["-o"], ArgType::PathWrite, &[]),
                flag("--silent", &["-s"], false, None, &[], false),
                flag("--fail", &["-f"], false, None, &[], false),
            ],
            operands: vec![operand("url", OperandRole::Input, ArgType::Url, true, true)],
            base_effects: vec![EffectKind::Network],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::Conditional,
        });

        // kill
        self.register(UtilitySpec {
            name: "kill".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![flag_val(
                "--signal",
                &["-s", "-9", "-15"],
                ArgType::Signal,
                &[],
            )],
            operands: vec![operand(
                "pid",
                OperandRole::Target,
                ArgType::Integer,
                true,
                true,
            )],
            base_effects: vec![EffectKind::ProcessSignal],
            exit_codes: ok_fail(),
            irreversible: true,
            idempotency: IdempotencyClass::NonIdempotent,
        });

        // echo, printf, pwd, uname, true, false, wc, sort, uniq, head, tail, stat, test, [
        for name in ["echo", "printf", "pwd", "uname", "true", "false"] {
            self.register(UtilitySpec {
                name: name.to_string(),
                family: CoreutilFamily::SharedCoreutils,
                default_impl: UtilityImpl::Posix,
                min_version: None,
                flags: Vec::new(),
                operands: Vec::new(),
                base_effects: if name == "uname" || name == "pwd" {
                    vec![EffectKind::SystemRead]
                } else {
                    Vec::new()
                },
                exit_codes: ok_fail(),
                irreversible: false,
                idempotency: IdempotencyClass::Idempotent,
            });
        }

        for name in ["wc", "sort", "uniq", "diff", "stat"] {
            self.register(UtilitySpec {
                name: name.to_string(),
                family: CoreutilFamily::SharedCoreutils,
                default_impl: UtilityImpl::Posix,
                min_version: None,
                flags: vec![
                    flag_impl("--format", &["-c"], UtilityImpl::Gnu, &["-f"]),
                    flag_impl("-f", &[], UtilityImpl::Bsd, &["--format"]),
                ],
                operands: vec![operand(
                    "file",
                    OperandRole::Input,
                    ArgType::PathRead,
                    false,
                    true,
                )],
                base_effects: vec![EffectKind::FileRead],
                exit_codes: ok_fail(),
                irreversible: false,
                idempotency: IdempotencyClass::Idempotent,
            });
        }

        // mktemp
        self.register(UtilitySpec {
            name: "mktemp".to_string(),
            family: CoreutilFamily::SharedCoreutils,
            default_impl: UtilityImpl::Posix,
            min_version: None,
            flags: vec![flag("--directory", &["-d"], false, None, &[], false)],
            operands: vec![operand(
                "template",
                OperandRole::Output,
                ArgType::PathWrite,
                false,
                false,
            )],
            base_effects: vec![EffectKind::FileWrite],
            exit_codes: ok_fail(),
            irreversible: false,
            idempotency: IdempotencyClass::NonIdempotent,
        });
    }
}

fn flag(
    canonical: &str,
    aliases: &[&str],
    takes_value: bool,
    value_type: Option<ArgType>,
    incompatible_with: &[&str],
    irreversible: bool,
) -> FlagSpec {
    FlagSpec {
        canonical: canonical.to_string(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        takes_value,
        value_type,
        impl_specific: None,
        incompatible_with: incompatible_with.iter().map(|s| (*s).to_string()).collect(),
        irreversible,
    }
}

fn flag_val(
    canonical: &str,
    aliases: &[&str],
    value_type: ArgType,
    incompatible_with: &[&str],
) -> FlagSpec {
    flag(
        canonical,
        aliases,
        true,
        Some(value_type),
        incompatible_with,
        false,
    )
}

fn flag_impl(
    canonical: &str,
    aliases: &[&str],
    impl_specific: UtilityImpl,
    incompatible_with: &[&str],
) -> FlagSpec {
    FlagSpec {
        canonical: canonical.to_string(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        takes_value: false,
        value_type: None,
        impl_specific: Some(impl_specific),
        incompatible_with: incompatible_with.iter().map(|s| (*s).to_string()).collect(),
        irreversible: false,
    }
}

fn operand(
    name: &str,
    role: OperandRole,
    arg_type: ArgType,
    required: bool,
    variadic: bool,
) -> OperandSpec {
    OperandSpec {
        name: name.to_string(),
        role,
        arg_type,
        required,
        variadic,
    }
}

fn find_flag<'a>(spec: &'a UtilitySpec, flag_str: &str) -> Option<&'a FlagSpec> {
    spec.flags
        .iter()
        .find(|f| f.canonical == flag_str || f.aliases.iter().any(|a| a == flag_str))
}

fn check_flag_impl(program: &str, fspec: &FlagSpec, hint: &PlatformHint) -> Result<(), String> {
    if let Some(req) = fspec.impl_specific {
        if hint.utility_impl != UtilityImpl::Posix && hint.utility_impl != req {
            return Err(format!(
                "flag `{}` for `{program}` requires {:?} implementation, but target hint is {:?}",
                fspec.canonical, req, hint.utility_impl
            ));
        }
    }
    Ok(())
}

fn classify_operands(program: &str, positionals: &[String]) -> (Vec<String>, Vec<String>) {
    match program {
        "cp" | "mv" => {
            if positionals.len() >= 2 {
                let (inputs, out) = positionals.split_at(positionals.len() - 1);
                (inputs.to_vec(), out.to_vec())
            } else {
                (positionals.to_vec(), Vec::new())
            }
        }
        "touch" | "mkdir" | "mktemp" => (Vec::new(), positionals.to_vec()),
        "rm" => (Vec::new(), positionals.to_vec()),
        "grep" => {
            if positionals.len() > 1 {
                (positionals[1..].to_vec(), Vec::new())
            } else {
                (Vec::new(), Vec::new())
            }
        }
        "chmod" => {
            if positionals.len() > 1 {
                (Vec::new(), positionals[1..].to_vec())
            } else {
                (Vec::new(), Vec::new())
            }
        }
        _ => (positionals.to_vec(), Vec::new()),
    }
}

fn normalize_canonical_op(
    program: &str,
    flags: &BTreeSet<String>,
    _hint: &PlatformHint,
) -> CanonicalOp {
    match program {
        "ls" => CanonicalOp::ListDirectory {
            long_format: flags.contains("--long"),
            all: flags.contains("--all"),
            recursive: flags.contains("--recursive"),
        },
        "cat" | "head" | "tail" | "wc" | "sort" | "uniq" | "diff" | "stat" => CanonicalOp::ReadFile,
        "touch" | "mktemp" => CanonicalOp::WriteFile {
            append: false,
            create_only: program == "mktemp",
        },
        "cp" => CanonicalOp::CopyFile {
            recursive: flags.contains("--recursive"),
            force: flags.contains("--force"),
        },
        "mv" => CanonicalOp::MoveFile {
            force: flags.contains("--force"),
            no_clobber: flags.contains("--no-clobber"),
        },
        "rm" => CanonicalOp::RemoveFile {
            recursive: flags.contains("--recursive"),
            force: flags.contains("--force"),
        },
        "mkdir" => CanonicalOp::MakeDir {
            parents: flags.contains("--parents"),
        },
        "grep" => CanonicalOp::SearchText {
            extended_regex: flags.contains("--extended-regexp"),
            fixed_strings: flags.contains("--fixed-strings"),
            recursive: flags.contains("--recursive"),
        },
        "sha256sum" | "shasum" => CanonicalOp::HashCompute {
            algorithm: "sha256".to_string(),
        },
        "md5sum" | "md5" => CanonicalOp::HashCompute {
            algorithm: "md5".to_string(),
        },
        "chmod" => CanonicalOp::ChangeMode {
            recursive: flags.contains("--recursive"),
        },
        "curl" => CanonicalOp::NetworkFetch {
            method: "GET".to_string(),
        },
        "kill" => CanonicalOp::ProcessSignal {
            signal: "TERM".to_string(),
        },
        "uname" | "pwd" => CanonicalOp::SystemInfo,
        "echo" | "printf" => CanonicalOp::TextOutput,
        "true" | "false" => CanonicalOp::NoOp,
        other => CanonicalOp::UnknownExecutable {
            program: other.to_string(),
        },
    }
}
