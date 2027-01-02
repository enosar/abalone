//! Authored fixtures and evidence records for the standalone macOS harness.
use std::collections::BTreeMap;

use abalone::ShellDialect;
use serde::{Deserialize, Serialize};

pub type Result<T, E = String> = std::result::Result<T, E>;
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_CAPTURE_BYTES: u64 = 1024 * 1024;
pub const APFS_PROBE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../../tools/macos-harness/probes/apfs.c"
));

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    Clt,
    Xcode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Smoke,
    Matrix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaseKind {
    Runtime,
    AnalysisOnly,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolLocation {
    System(String),
    Xcrun(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub family: String,
    pub profile: Profile,
    pub location: ToolLocation,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expected {
    pub intents: Vec<String>,
    pub effects: Vec<String>,
    pub paths: Vec<String>,
    pub require_unknown: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Assertion {
    FileEquals {
        path: String,
        bytes: Vec<u8>,
    },
    FileAbsent {
        path: String,
    },
    FileMode {
        path: String,
        mode: u32,
    },
    SymlinkTarget {
        path: String,
        target: String,
    },
    DifferentInodes {
        left: String,
        right: String,
    },
    FileSize {
        path: String,
        bytes: u64,
    },
    AllocatedLessThan {
        path: String,
        bytes: u64,
    },
    StdoutEquals {
        value: String,
    },
    StdoutContains {
        value: String,
    },
    Command {
        script: String,
        expected_exit: i32,
        stdout: Option<String>,
        contains: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub family: String,
    pub tool: String,
    pub variant: String,
    pub profile: Profile,
    pub smoke: bool,
    pub kind: CaseKind,
    pub dialect: ShellDialect,
    pub shell: String,
    pub setup: String,
    pub script: String,
    pub expected_exit: i32,
    pub timeout_seconds: u64,
    pub expected: Expected,
    pub assertions: Vec<Assertion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    pub case_id: String,
    pub script: String,
    pub parsed: bool,
    pub intents: Vec<String>,
    pub effects: Vec<String>,
    pub paths: Vec<String>,
    pub unknown: bool,
    pub allowed: [bool; 3],
    pub risk: Option<u8>,
    pub findings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResult {
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub output_limited: bool,
    pub stdout: String,
    pub stderr: String,
}
impl CommandResult {
    pub fn succeeded(&self, expected: i32) -> bool {
        !self.timed_out && !self.output_limited && self.exit == Some(expected)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    pub passed: bool,
    pub actual: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Execution {
    pub case_id: String,
    pub setup: CommandResult,
    pub command: CommandResult,
    pub assertions: Vec<AssertionResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeReport {
    pub metadata: BTreeMap<String, String>,
    pub work_root: String,
    pub executions: Vec<Execution>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub probe_source: String,
    pub profile: Profile,
    pub mode: Mode,
    pub cases: Vec<Case>,
    pub analyses: Vec<Analysis>,
    pub native: Option<NativeReport>,
}

pub fn selected(case: &Case, profile: Profile, mode: Mode) -> bool {
    (case.profile == Profile::Clt || profile == Profile::Xcode)
        && (mode == Mode::Matrix || case.smoke)
}

pub fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn render(script: &str, probe: &str) -> String {
    script.replace("@APFS_PROBE@", &quote(probe))
}
