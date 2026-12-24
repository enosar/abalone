# Generic, exact, and adversarial policy fixtures

Versioned executable test data for the policy contract (issue #14). These
fixtures are **test data only**: `abalone` does not ship a runtime/default
policy pack, and these policies are not production recommendations.

## Layout

- `v1/cases.json` — manifest with `version: 1`, `valid` cases, and `invalid`
  policy fixtures.
- `tests/policy_fixtures.rs` — integration harness running the manifest through
  the public `Abalone` API (`evaluate` or `evaluate_with_history`), asserting
  decisions, generated reason codes, author annotations, canonical edges,
  network request occurrences, history relations, and repetition counts.
- Invalid fixtures assert `Abalone::from_cedar_policy` fails at construction
  with `AbaloneError::CedarSpec`; they are never evaluated for authorization.

## Adding a case

Append to `valid` in `v1/cases.json` (or add a new `vN` manifest and update the
harness version assertion deliberately):

- `id`: unique stable identifier; `category`: `generic`, `exact`, or
  `adversarial`; `issues`: issue number or list covered.
- `policy`: Cedar source; `script`: current command/script under test.
- Optional `history`: array of prior raw command strings. Omit the field to test
  stateless/omitted history; use `[]` to test explicitly empty history.
- `expect`: `"allow"` or `"deny"`. Denied cases must list `reason_codes`
  (canonical generated codes such as `"cedar_deny"` or
  `"cedar_no_matching_permit"`).
- Optional assertions: `annotations` (author explanation texts present),
  `canonical_edges` (`{relation, source, target, operator, program,
  delegated_program, raw_target}` fields), `network_requests` (`program`,
  `delegated_program`, `host`, `method`, `direction`, `unresolved`,
  `url_length`, `payload_contains`), `history_relations`,
  `history_matching_requests`, `history_matching_run`.

Keep cases deterministic and offline; never invoke real network/filesystem
state. Successful decisions must yield no denial reasons. For invalid policy
coverage add to `invalid` with `id` and malformed `policy`; the harness expects
`AbaloneError::CedarSpec` before any authorization call.
