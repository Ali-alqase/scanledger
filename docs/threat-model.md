# Threat model and operational limits

## Trust boundaries

Scanner reports are untrusted data, including paths, rule IDs, and severity labels.
Input files are user-selected local JSON. Normalized paths are identifiers only;
they are never read, executed, extracted, or requested over a network.
The user's database and exception policies are trusted local state.

## Implemented controls

- Bounded reads (32 MiB), file/run limits, explicit consumed-field validation.
- Duplicate JSON key rejection and non-finite literal rejection.
- Control-character and bidirectional override rejection in stored string fields.
- Bound SQL parameters and read-only connections for read operations.
- Whole-run transactions; parse errors do not commit partial snapshots.
- HTML escaping, no remote report dependencies, and hash-based Content Security Policy.
- Markdown delimiter escaping and CSV formula-prefix neutralization.
- No source snippets, scanner messages, or free-form source metadata retained.
- Exceptions require exact identities and do not automatically cover higher severity.
- POSIX 0600 requested for new database and report files; explicit overwrite required.

## Residual risks

A malicious or broken scanner can supply misleading findings, omit findings, or
lie about coverage. ScanLedger cannot validate scanner honesty or independently
confirm a vulnerability. Explicit diagnostics catch some incomplete scans, not all.
Unrecognized future scanner categories may not be detected. Test your real export
format before adoption.

Reports and databases still contain potentially sensitive project names, file
paths, package identifiers, and exception text. This is not a secret scanner or
redaction guarantee. Input filenames are retained, but full local input paths are
not. No encryption at rest, authentication, cloud service, or multi-user roles exist.
On Windows, filesystem ACLs determine confidentiality. CSV hardening mitigates
common formula interpretation but cannot guarantee every spreadsheet's behavior;
import CSV as text when reviewing untrusted data.

Conservative identity causes churn on moved code; same-location same-rule findings
can merge. Semantically equivalent reports in native and SARIF formats remain
separate. Findings absent from a snapshot are not verified remediations.

Protect the database from other writers. A modified database or policy file is
outside the untrusted-report boundary. Local files are not a tamper-evident audit
trail. This first release has not had an independent security audit.
