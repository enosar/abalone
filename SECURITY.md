# Security Policy

## Project security posture

`abalone` is an **early-alpha static shell-command safety checker**. It parses
commands, lowers them into semantic intents/effects, and evaluates Cedar
policies before a harness decides whether to run them. It does **not**
generate, sandbox, or execute commands.

`abalone` is **one layer of defense in depth and is not sufficient on its
own**. Treat an `allowed` decision as one input to an overall security posture,
not a proof of safety. Combine it with:

- firewall, egress-proxy, and network-segmentation rules;
- OS, container, or VM sandboxing with minimal filesystem/capability exposure;
- least-privilege users, service accounts, and permissions;
- secrets isolation and short-lived credentials;
- audit logging, monitoring, rate limits, and incident response;
- human review and policy testing for high-impact actions.

See [Security Model](docs/security-model.md),
[Known Gaps](docs/known-gaps.md), and
[Permissions & Cedar Policy](docs/permissions-spec.md) for the current
guarantees, limitations, and policy semantics.

## Supported versions

`abalone` is pre-release software and does not maintain long-lived release
branches. Security fixes target the current `main` branch; older commits,
forks, and downstream distributions are not guaranteed to receive backports.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**. Do not open a public
issue, discussion, or pull request for an unfixed security problem.

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**) if available, or contact the
maintainer privately through the repository. Include:

- a concise description of the issue and its security impact;
- affected version/commit and relevant configuration or policy;
- minimal reproduction steps or command/policy examples;
- expected versus actual behavior;
- any known mitigations or suggested fix.

Redact secrets, credentials, tokens, private hostnames, and customer data from
reports and examples. Use documentation addresses or synthetic values instead.

## In scope

Examples of issues we want to hear about:

- a command or policy that is **allowed when it should be denied** (false
  negative), including parser/lowering gaps, wrapper bypasses, policy-context
  mismatches, or fail-open behavior;
- bypasses of default-deny, `forbid` precedence, syntax checks, `Unknown`
  fail-closed handling, or risk-threshold enforcement;
- credential or sensitive-data disclosure in generated actions, summaries, or
  error/report output beyond the documented raw-evidence contracts;
- hook protocol or exit-code bugs that fail open or misclassify blocked/error
  outcomes;
- dependency or supply-chain vulnerabilities affecting the workspace.

## Out of scope

- **False positives / conservative denials** where the checker refuses a benign
  or uncertain command. These are expected for safety; report them as usability
  or precision issues if they are severe.
- Documented limitations and known gaps in
  [docs/known-gaps.md](docs/known-gaps.md) and
  [docs/security-model.md](docs/security-model.md).
- Attacks that require the host, caller, policy author, or shell environment to
  already be compromised, or misconfigurations such as a wrong `ShellDialect`
  or overly permissive Cedar policy.
- Requests for command execution, sandboxing, or runtime isolation; these are
  intentionally outside `abalone`'s scope.
- Social engineering, spam, or automated scanner output without a concrete
  reproducible impact.

## Disclosure and response

Maintainers will make a best-effort effort to acknowledge reports, assess
impact, and coordinate disclosure. Please allow time for a fix and advisory
before public disclosure. There is no bug-bounty program. Confirmed issues
should receive regression tests and documentation updates like any other
behavior change.
