# Contributing

Use Python 3.10 or newer. Run `python -m unittest discover -s tests -v` before a PR.
Prefer standard-library solutions and focused modules. Explain the user-visible
problem, compatibility implications, and verification in each change.

Parser changes need a synthetic fixture, a primary schema/documentation reference,
and tests for both expected and malformed inputs. Do not silently drop unsupported
findings or downgrade unknown severity. Identity changes require a new fingerprint
version and a documented plan for old snapshots/exceptions. Database schema changes
require explicit versioning and a migration or export/reimport strategy.

Report changes must test HTML/Markdown escaping and CSV formula safety. Keep
scanner snippets, secrets, and personal data out of fixtures and reports. Never
run contributor-supplied report content as code. Preserve offline operation.

Useful future contributions: tested vendor-version fixtures, additional explicit
adapters, optional reviewable identity migration, and signed policy exports.
These are future ideas, not current features.
