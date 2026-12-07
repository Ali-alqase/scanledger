import contextlib
import io
import json
import os
import subprocess
import sys
from scanledger.cli import main
from scanledger.errors import ScanLedgerError
from scanledger.output import write_output
from tests.helpers import Workspace, ROOT


class CLITests(Workspace):
    def call(self,*args):
        stdout,stderr=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code=main(["--db",str(self.db),*map(str,args)])
        return code,stdout.getvalue(),stderr.getvalue()

    def test_ingest_export_runs_doctor(self):
        code,out,err=self.call("ingest",ROOT/"examples/baseline/trivy.json","--project","p","--scope","s","--label","baseline")
        self.assertEqual(code,0,err)
        rid=json.loads(out)["run_id"]
        code,out,err=self.call("export","--run",rid)
        self.assertEqual(len(json.loads(out)["findings"]),2)
        code,out,err=self.call("runs")
        self.assertEqual(len(json.loads(out)),1)
        code,out,err=self.call("doctor")
        self.assertEqual(code,0,err)
        self.assertEqual(json.loads(out)["integrity"],"ok")

    def test_diff_failure_writes_report(self):
        a,b=self.ingest(),self.ingest(phase="current")
        output=self.root/"report.html"
        code,out,err=self.call("diff","--base",a,"--current",b,"--format","html","--output",output)
        self.assertEqual(code,1,err)
        self.assertTrue(output.read_text().startswith("<!doctype html>"))
        self.assertEqual(out,"")

    def test_diff_success_exit_zero(self):
        a,b=self.ingest(),self.ingest()
        code,out,err=self.call("diff","--base",a,"--current",b,"--format","json")
        self.assertEqual(code,0,err)
        self.assertTrue(json.loads(out)["gate"]["passed"])

    def test_error_exit_two_no_traceback(self):
        code,out,err=self.call("export","--run","1")
        self.assertEqual(code,2)
        self.assertNotIn("Traceback",err)

    def test_bad_date_error_is_clean(self):
        a,b=self.ingest(),self.ingest()
        code,out,err=self.call("diff","--base",a,"--current",b,"--on","tomorrow")
        self.assertEqual(code,2)
        self.assertIn("YYYY-MM-DD",err)

    def test_output_refuses_overwrite(self):
        path=self.root/"out.txt"
        write_output(path,"original")
        with self.assertRaises(ScanLedgerError):
            write_output(path,"replacement")
        self.assertEqual(path.read_text(),"original")
        write_output(path,"replacement",overwrite=True)
        self.assertEqual(path.read_text(),"replacement")

    def test_database_cannot_be_output(self):
        rid=self.ingest()
        code,out,err=self.call("export","--run",rid,"--output",self.db,"--overwrite")
        self.assertEqual(code,2)
        self.assertIn("must not replace",err)
        self.assertEqual(self.call("doctor")[0],0)

    @__import__('unittest').skipIf(os.name == "nt", "POSIX file permissions")
    def test_private_output_permissions(self):
        path=self.root/"private.txt"
        write_output(path,"secret")
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.ingest()
        self.assertEqual(self.db.stat().st_mode & 0o777,0o600)

    def test_python_module_entrypoint(self):
        result=subprocess.run([sys.executable,"-m","scanledger","--version"],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),"0.1.0")
