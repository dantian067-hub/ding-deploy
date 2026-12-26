import io,json,tempfile,time,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
from scanner import scan_file,scan_url,inspect_zip,normalize_url,run_magic,read_file

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def test_real_file_magic(self):
        self.assertEqual(run_magic(b"plain text\n"),"text/plain")
        f=self.base/"x.png";f.write_bytes(b"plain text\n")
        r=scan_file(f)
        self.assertTrue(any(x["kind"]=="extension_mismatch" for x in r["findings"]))
        self.assertEqual(r["verification"],"partial_static_review")
    def test_executable_static(self):
        f=self.base/"fake.exe";f.write_bytes(b"MZ not executable")
        self.assertEqual(scan_file(f)["risk"],"medium")
    def test_zip_no_extract(self):
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w") as z:
            z.writestr("../escape.exe",b"not a real program");z.writestr("inner.zip",b"x")
        findings,state=inspect_zip(out.getvalue())
        self.assertEqual(state,"incomplete")
        self.assertIn("unsafe_archive_path",[f["kind"] for f in findings])
        self.assertFalse((self.base/"escape.exe").exists())
    def test_symlink_rejected(self):
        f=self.base/"a";f.write_text("x");l=self.base/"l";l.symlink_to(f)
        with self.assertRaises(OSError):read_file(l)
    def test_local_intel_and_redaction(self):
        feed=self.base/"intel.json";feed.write_text(json.dumps({"as_of":time.time(),"domains":["known-risk.invalid"],"urls":[]}))
        res=scan_url("https://KNOWN-RISK.invalid/?secret=private",feed)
        self.assertEqual(res["risk"],"high")
        self.assertNotIn("private",json.dumps(res));self.assertNotIn("known-risk",json.dumps(res))
        self.assertEqual(scan_url("https://unknown.invalid/",feed)["risk"],"no_detection")
    def test_stale_intelligence(self):
        feed=self.base/"intel.json";feed.write_text(json.dumps({"as_of":1,"domains":["known-risk.invalid"]}))
        self.assertEqual(scan_url("https://known-risk.invalid",feed)["engines"]["threat_intel"],"stale")
    def test_short_link_not_visited(self):
        with patch("socket.create_connection",side_effect=AssertionError("network forbidden")):
            r=scan_url("https://bit.ly/fixture")
        self.assertEqual(r["risk"],"medium")
    def test_credentials_and_invalid_schemes(self):
        self.assertEqual(scan_url("https://name:pass@example.invalid")["risk"],"medium")
        for x in ["file:///etc/passwd","javascript:alert(1)","https://bad host.invalid","https://example.invalid:99999"]:
            with self.assertRaises(ValueError):normalize_url(x)
    def test_missing_engine_not_safe(self):
        with patch("scanner.shutil.which",return_value=None):
            f=self.base/"plain.txt"; f.write_text("example")
            res=scan_file(f)
        self.assertEqual(res["engines"]["clamav"],"unavailable")
        self.assertEqual(res["verification"],"partial_static_review")
