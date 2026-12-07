"""Validate all inputs before committing an immutable scan snapshot."""
from dataclasses import replace
from pathlib import Path
from .adapters import parse
from .errors import ScanLedgerError
from .models import RANK
from .storage import save_run
from .validation import MAX_FINDINGS, load_json, text


def ingest(paths, *, database, project, scope, label, input_format="auto", allow_incomplete=False):
    project = text(project, "project", limit=160)
    scope = text(scope, "scope", limit=240)
    label = text(label, "label", limit=160)
    if not 1 <= len(paths) <= 32:
        raise ScanLedgerError("Supply between 1 and 32 report files")
    findings, scanners, versions, sources, diagnostics = {}, set(), {}, [], set()
    incomplete = False
    duplicates = 0
    raw_count = 0
    for path in paths:
        data, digest = load_json(path)
        parsed = parse(data, input_format)
        scanners.update(parsed.scanners)
        for scanner, version in parsed.versions.items():
            if scanner in versions and versions[scanner] != version:
                raise ScanLedgerError("Mixed scanner versions within one run are not supported")
            versions[scanner] = version
        sources.append({"name": text(Path(path).name, "input filename"), "sha256": digest, "format": parsed.format})
        diagnostics.update(parsed.diagnostics)
        incomplete |= parsed.incomplete
        raw_count += len(parsed.findings)
        if raw_count > MAX_FINDINGS:
            raise ScanLedgerError("A run may contain at most 100,000 input findings")
        for finding in parsed.findings:
            previous = findings.get(finding.fingerprint)
            if previous:
                duplicates += 1
                if previous != finding:
                    diagnostics.add("duplicate_evidence_conflict_merged_conservatively")
                    finding = replace(finding,
                        severity="unknown" if "unknown" in (previous.severity, finding.severity) else max((previous.severity, finding.severity), key=RANK.get),
                        fixed=finding.fixed if finding.fixed == previous.fixed else "",
                        scanner_suppressed=previous.scanner_suppressed and finding.scanner_suppressed)
            findings[finding.fingerprint] = finding
    if incomplete and not allow_incomplete:
        raise ScanLedgerError("Report indicates errors, skipped coverage, or unsupported result categories; use --allow-incomplete for review only")
    if not scanners:
        raise ScanLedgerError("No scanner identity found")
    return save_run(database, project=project, scope=scope, label=label, scanners=scanners,
                    versions=versions, sources=sources, diagnostics=diagnostics, incomplete=incomplete,
                    findings=list(findings.values()), duplicates=duplicates)
