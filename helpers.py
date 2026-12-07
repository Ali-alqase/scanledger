import json
from pathlib import Path
import tempfile
import unittest
from scanledger.ingest import ingest

ROOT = Path(__file__).resolve().parents[1]


def fixture(name, phase="baseline"):
    return json.loads((ROOT / "examples" / phase / name).read_text())


class Workspace(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "ledger.db"

    def write(self, data, name="input.json"):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def ingest(self, data=None, *, phase="baseline", project="p", scope="s", **kwargs):
        paths = [self.write(data)] if data is not None else sorted((ROOT / "examples" / phase).glob("*.json"))
        return ingest(paths, database=self.db, project=project, scope=scope, label=phase, **kwargs)
