# Supported report formats

This is a strict adapter implementation, not a complete validator for each vendor's
entire schema. Extra metadata is generally ignored. Required consumed fields are
validated; unsupported result shapes fail rather than silently disappear.
Input content is never evaluated as code. Only uncompressed JSON files are accepted.

## Trivy

Expected: `SchemaVersion: 2`, a `Results` array, and per-result `Target` plus
`Vulnerabilities` (array, null, or omitted). Each vulnerability requires
`VulnerabilityID`, `PkgName`, `InstalledVersion`, and `Severity`.
`FixedVersion`, `PkgPath`, `Class`, and `Type` supply additional context.

Only package vulnerabilities are imported. Nonempty `Secrets`, `Misconfigurations`,
or `Licenses` sections mark the run incomplete because those findings were not
imported. Unknown extra future scanner categories are not comprehensively detected;
use vulnerability-only Trivy output. Empty Results is accepted with a coverage warning.
Missing Results is rejected; provide an explicit empty array if the scanner's known
empty-report shape omits it, after verifying the actual scan succeeded.

Target strings participate in identity. A different image tag or target string can
make findings appear new and old findings absent. Prefer consistent, comparable
filesystem/dependency report targets, or deliberately start a new scope. The tool
does not automatically strip image tags or resolve image digests.

## Semgrep JSON

Expected: `results` array and identifying top-level `version` or `errors` when
using autodetection. Each result requires `check_id`, `path`, `start.line`,
`end.line`, and `extra.severity`. Columns are used when supplied. Errors,
nonempty skipped_rules, or skipped paths mark a run incomplete.

Severity mapping: ERROR→high, WARNING→medium, INFO→info. Explicit CRITICAL, HIGH,
MEDIUM, LOW, INFO, and UNKNOWN are also accepted
through the common normalization. Scanner-native severity is not exploitability.

`extra.is_ignored` is recorded; it does not automatically waive findings.
Source lines, metavariables, messages, fixes, and free-form metadata are not stored.
Vendor fingerprints are not trusted as cross-version equivalence proofs; identity
uses the reported source location. This avoids depending on proprietary fingerprint
fields but causes churn if code moves.

## SARIF 2.1.0

Expected: version `2.1.0`; at least one run; `tool.driver.name`; explicit `results`
array per run. Each imported result needs a `ruleId` or valid driver `ruleIndex`,
and exactly one primary physical location with an artifact URI (direct or indexed).
Driver rule metadata can supply the rule's default level and `security-severity`.
Conflicting IDs/indices or artifact references are rejected.

`security-severity` scores 9–10→critical, 7–<9→high, 4–<7→medium, >0–<4→low, 0→info.
Without that score, result/default level error→high, warning→medium, note→low,
none→info. No level defaults to SARIF warning. Scanner score semantics are not
recomputed or verified by ScanLedger.

`pass` and `notApplicable` results are excluded with a diagnostic; fail, review,
open, and informational results are retained. Failed invocations or invocation
notifications mark the run incomplete. Suppressions are recorded but never act as
automatic gate exceptions. Result messages, code flows, stacks, fixes, and embedded
source content are not retained.

Limitations: no SARIF 2.2, external property files, result.rule references,
logical-only locations, multiple primary locations, or semantic/partial-fingerprint
matching. `uriBaseId` is preserved in the identity context but is not resolved
against the originalUriBaseIds map. URI strings are identifiers and are never fetched.
Use consistent URI bases across comparable scans. A positive startLine is required; unlocated results are rejected rather than
collapsed into one identity. Only the first-order physical location is compared.

## Compatibility evidence

The repository includes synthetic fixtures shaped according to official format
documentation. No specific production scanner release has been executed as part
of the initial validation. Test a representative report from your scanner before
adopting the tool in a release pipeline. New or unsupported shapes should produce
an issue with a minimal, scrubbed fixture.

Official references:

- https://trivy.dev/docs/latest/guide/configuration/reporting/
- https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif
- https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
