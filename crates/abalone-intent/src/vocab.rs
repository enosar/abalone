use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Environment/userland flavor hint for Layer 2 command resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum EnvironmentFlavor {
    /// Resolve with the default flavor precedence.
    #[default]
    Auto,
    /// GNU coreutils/userland conventions.
    Gnu,
    /// BSD base utilities/userland conventions.
    Bsd,
    /// BusyBox applet environment.
    BusyBox,
}

impl EnvironmentFlavor {
    /// Return the canonical snake_case flavor name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            EnvironmentFlavor::Auto => "auto",
            EnvironmentFlavor::Gnu => "gnu",
            EnvironmentFlavor::Bsd => "bsd",
            EnvironmentFlavor::BusyBox => "busybox",
        }
    }

    /// Returns `true` when no concrete flavor is requested.
    #[must_use]
    pub fn is_auto(&self) -> bool {
        matches!(self, EnvironmentFlavor::Auto)
    }
}

impl fmt::Display for EnvironmentFlavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EnvironmentFlavor {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(EnvironmentFlavor::Auto),
            "gnu" => Ok(EnvironmentFlavor::Gnu),
            "bsd" => Ok(EnvironmentFlavor::Bsd),
            "busybox" => Ok(EnvironmentFlavor::BusyBox),
            _ => Err(format!("unsupported environment flavor: `{s}`")),
        }
    }
}

/// Hints controlling Layer 2 intent lowering and catalog resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct IntentHints {
    /// Requested environment flavor.
    pub flavor: EnvironmentFlavor,
}

impl IntentHints {
    /// Create default intent hints (auto flavor).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the requested environment flavor.
    #[must_use]
    pub fn with_flavor(mut self, flavor: EnvironmentFlavor) -> Self {
        self.flavor = flavor;
        self
    }
}

/// Standardized verb describing what an intent does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntentVerb {
    Read,
    Write,
    Modify,
    Delete,
    Send,
    Receive,
    Resolve,
    Listen,
    Execute,
    Signal,
    Elevate,
    Inspect,
    Output,
    Check,
    Assign,
}

impl IntentVerb {
    /// Return the canonical lowercase verb name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            IntentVerb::Read => "read",
            IntentVerb::Write => "write",
            IntentVerb::Modify => "modify",
            IntentVerb::Delete => "delete",
            IntentVerb::Send => "send",
            IntentVerb::Receive => "receive",
            IntentVerb::Resolve => "resolve",
            IntentVerb::Listen => "listen",
            IntentVerb::Execute => "execute",
            IntentVerb::Signal => "signal",
            IntentVerb::Elevate => "elevate",
            IntentVerb::Inspect => "inspect",
            IntentVerb::Output => "output",
            IntentVerb::Check => "check",
            IntentVerb::Assign => "assign",
        }
    }
}

/// Standardized network operation carried by an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NetworkOperation {
    Send,
    Receive,
    Resolve,
    Listen,
}

impl NetworkOperation {
    /// Return the canonical lowercase operation name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            NetworkOperation::Send => "send",
            NetworkOperation::Receive => "receive",
            NetworkOperation::Resolve => "resolve",
            NetworkOperation::Listen => "listen",
        }
    }
}

/// Raw classification of a network endpoint or target argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkTargetKind {
    Domain,
    IpAddress,
    Url,
    Host,
}

impl NetworkTargetKind {
    /// Return the canonical target-kind name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            NetworkTargetKind::Domain => "domain",
            NetworkTargetKind::IpAddress => "ip_address",
            NetworkTargetKind::Url => "url",
            NetworkTargetKind::Host => "host",
        }
    }
}
