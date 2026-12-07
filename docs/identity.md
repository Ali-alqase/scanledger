# Identity and comparison semantics

A fingerprint is SHA-256 over a versioned JSON array, not a hash of an entire
scanner result. Identity version 1 includes scanner, category, rule ID, normalized
artifact, context, start/end line/column, package name, and installed version.
Severity, fixed-version advice, and suppression status are mutable evidence and
are excluded from identity. Their changes produce a `changed` finding.

Trivy context includes Class, Type, and PkgPath. SARIF context includes uriBaseId.
Non-URI paths normalize slash direction and dot segments. No files are opened to
resolve scanner-reported paths, and URL encodings or drive-letter case are not
rewritten. Scanner names remain case-sensitive.

| State | Meaning |
| --- | --- |
| new | Identity is present only in current input |
| changed | Identity is in both runs but recorded evidence differs |
| unchanged | Identity and recorded evidence match |
| absent | Identity appears only in baseline input |

A moved code finding may become new + absent. A new installed package version is
a new identity even if the same advisory still applies, preventing an exception
for an old package version from automatically transferring. Rule renaming, source
path changes, target changes, and changes from native JSON to SARIF also cause churn.

Duplicate identities inside one run are merged. Conflicting severities keep unknown if either is unknown, otherwise the
higher value; conflicting fixed versions become unspecified; a duplicate is marked
scanner-suppressed only if both records agree it is suppressed. Each conflict is
diagnosed. Identical scanner identities do not imply equivalent independent bugs.
No fuzzy matching, cross-scanner merge, or private-report duplicate detection exists.

Comparisons require identical project, scope, and scanner sets. Operators must
keep rules, exclusions, source coverage, target identity, and scan success comparable.
Scanner version differences are surfaced as warnings. A scan result cannot prove
its own completeness, and a matching label does not change that limitation.
