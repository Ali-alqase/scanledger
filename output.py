"""Create outputs privately and refuse accidental overwrites by default."""
import os
from pathlib import Path
import tempfile
from .errors import ScanLedgerError


def write_output(path, content, *, overwrite=False):
    path = Path(path)
    try:
        if not overwrite:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
        else:
            fd, name = tempfile.mkstemp(prefix=".scanledger-", dir=path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                    handle.write(content)
                os.replace(name, path)
            finally:
                if os.path.exists(name):
                    os.unlink(name)
    except FileExistsError as exc:
        raise ScanLedgerError("Output already exists; choose a new path or use --overwrite") from exc
    except OSError as exc:
        raise ScanLedgerError("Cannot write output; check its parent directory and permissions") from exc
