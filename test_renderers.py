import csv
import io
import json
from html.parser import HTMLParser
from scanledger.compare import compare
from scanledger.renderers import render
from scanledger.renderers.common import csv_cell, markdown_cell
from tests.helpers import Workspace, fixture


class ReportTests(Workspace):
    def setUp(self):
        super().setUp()
        self.a,self.b = self.ingest(),self.ingest(phase="current")
        self.report = compare(self.db,base_id=self.a,current_id=self.b)

    def test_json_roundtrip(self):
        self.assertEqual(json.loads(render(self.report,"json")),self.report)

    def test_csv_rows_and_formula_protection(self):
        for value in ('=HYPERLINK("x")', '+cmd', '-10', '@SUM(A1)', '  =cmd', '\tvalue'):
            self.assertTrue(csv_cell(value).startswith("'"))
        rows=list(csv.reader(io.StringIO(render(self.report,"csv"))))
        self.assertEqual(len(rows),len(self.report["findings"])+1)
        self.assertIn("fingerprint",rows[0])

    def test_markdown_escapes_html_and_links(self):
        value = markdown_cell('<script>alert(1)</script>[x](javascript:alert(1))|`')
        self.assertNotIn("<script>",value)
        self.assertNotIn("[x]",value)
        self.assertNotIn("|",value)
        self.assertNotIn("`",value)

    def test_hostile_html_identifiers_are_escaped(self):
        self.report["findings"][0]["finding"]["rule"] = '<img src=x onerror=alert(1)>'
        self.report["current"]["project"] = '</title><script>alert(1)</script>'
        output=render(self.report,"html")
        self.assertNotIn('<img src=x',output)
        self.assertNotIn('<script>alert(1)',output)
        self.assertIn('&lt;img',output)
        self.assertIn("default-src &#x27;none&#x27;",output)

    def test_html_has_no_remote_resources(self):
        class Tags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.remote=[]
            def handle_starttag(self,tag,attrs):
                self.remote += [(tag,k,v) for k,v in attrs if k in ("src","href")]
        parser=Tags()
        parser.feed(render(self.report,"html"))
        self.assertEqual(parser.remote,[])

    def test_html_csp_hash_matches_actual_assets(self):
        import base64,hashlib,re,html
        output=render(self.report,"html")
        policy=html.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"',output).group(1))
        for tag in ("style","script"):
            content=re.search(f'<{tag}>(.*?)</{tag}>',output,re.S).group(1)
            digest=base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
            self.assertIn("'sha256-"+digest+"'",policy)

    def test_reports_include_absence_notice(self):
        for format in ("html","markdown","json"):
            self.assertIn("not a verified fix",render(self.report,format))

    def test_source_snippets_not_in_any_report(self):
        for format in ("html","markdown","json","csv"):
            self.assertNotIn("PRIVATE_SOURCE_SNIPPET_NOT_IMPORTED",render(self.report,format))
