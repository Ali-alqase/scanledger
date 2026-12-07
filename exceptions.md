# Exception lifecycle

An exception is scoped to `(project, scope, exact fingerprint)` and records an
owner, reason, inclusive expiry date, creation/update time, and accepted severity.
Create it using a finding in an existing run. Wildcard rules and shortened hashes
are deliberately unsupported. Prefer a remediation ticket and compensating
controls in the reason, without customer or credential data.

```bash
python -m scanledger --db team.sqlite3 export --run 2 --output findings.json
python -m scanledger --db team.sqlite3 exceptions add --run 2 --fingerprint FULL_FINGERPRINT --owner "Security team" --reason "Ticket SEC-123; temporary compensating control" --expires YYYY-MM-DD
python -m scanledger --db team.sqlite3 exceptions list
python -m scanledger --db team.sqlite3 exceptions remove --run 2 --fingerprint FULL_FINGERPRINT
```

Replace placeholders. Expiry must be today or later when the exception is added.
Adding an existing scoped fingerprint updates its owner/reason/expiry and accepted
severity to that of the selected run; it is an explicit local policy change.
To renew at a higher severity, select a run containing the higher severity.

| Report status | Effect |
| --- | --- |
| none | Normal gate evaluation |
| active | Waives the exact current finding at accepted severity or lower |
| expired | Does not waive; finding is reconsidered even in the `new` gate |
| outgrown | Current severity exceeds acceptance or changes to/from unknown; no waiver |

The list command reports temporal active/expired status only. Outgrown status is
computed against a particular current finding during comparison. An accepted
unknown severity waives only unknown, rather than automatically accepting every
future known severity.

Removing an exception restores normal gate policy. In `new` mode an otherwise
unchanged known finding is still outside the gate unless it escalates; use `all`
mode if every unexcepted current finding must meet the threshold.

Defaults use the UTC date. `diff --on YYYY-MM-DD` allows repeatable expiry testing.
This is not historical policy replay: exceptions are mutable, and old snapshots
are evaluated against the current exception table. Save comparison JSON as evidence
when a decision needs to be preserved. SQLite files are not signed or encrypted;
use protected storage and your organization's approval workflow for authoritative
risk acceptance. This tool does not implement multi-user approvals or an audit log
of every exception revision.
