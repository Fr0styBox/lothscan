import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from lothscan.audit import audit
from lothscan.cli import fixture, render_html
from lothscan.transport import Page, ScanError, normalize, permitted, resolve_public, fetch, request_page


class URLTests(unittest.TestCase):
    def test_public_normalization(self):
        self.assertEqual(normalize("https://EXAMPLE.COM:443/docs"),"https://example.com/docs")

    def test_disallowed_inputs(self):
        for value in ("file:///etc/passwd","ftp://example.com","http://user:secret@example.com/",
                      "https://example.com:444/","https://example.com/?token=secret","https://example.com/#x",
                      "http://localhost/","http://example.com/hello world","http://example.com\\foo","http://[fe80::1%25eth0]/"):
            with self.subTest(value=value),self.assertRaises(ScanError):
                normalize(value)

    def test_ip_policy(self):
        for value in ("127.0.0.1","10.0.0.2","169.254.169.254","192.168.0.1","100.64.0.1","0.0.0.0",
                      "224.0.0.1","::1","fc00::1","fe80::1","::ffff:8.8.8.8","ff02::1","192.0.0.8","2002:7f00:1::","64:ff9b::7f00:1","2001::1"):
            with self.subTest(value=value):
                self.assertFalse(permitted(value))
        self.assertTrue(permitted("8.8.8.8"))
        self.assertTrue(permitted("2606:4700:4700::1111"))

    def test_mixed_dns_refused(self):
        rows=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443)),(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))]
        with self.assertRaises(ScanError):
            resolve_public("example.com",443,lambda *a,**k:rows)

    def test_dns_deduplicated(self):
        row=(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))
        self.assertEqual(resolve_public("example.com",443,lambda *a,**k:[row,row]),[(socket.AF_INET,("8.8.8.8",443))])

    @patch("lothscan.transport.PinnedConnection")
    @patch("lothscan.transport.resolve_public",side_effect=ScanError("blocked"))
    def test_no_connection_to_private_dns(self,resolve,conn):
        with self.assertRaises(ScanError):
            request_page("https://example.com/")
        conn.assert_not_called()

    @patch("lothscan.transport.PinnedConnection")
    @patch("lothscan.transport.resolve_public",return_value=[(socket.AF_INET,("8.8.8.8",443))])
    def test_transport_bounded_body(self,resolve,connection):
        import io
        conn=connection.return_value
        response=conn.getresponse.return_value
        response.status=200
        response.getheaders.return_value=[("Content-Type","text/html")]
        response.read1.side_effect=io.BytesIO(b"x"*25).read
        result=request_page("https://example.com/",max_bytes=10)
        self.assertEqual(len(result.body),10)
        self.assertTrue(result.truncated)
        connection.assert_called_once_with("https://example.com/",(socket.AF_INET,("8.8.8.8",443)),10)
        self.assertEqual(conn.request.call_args.args,("GET","/"))
        conn.close.assert_called_once()


class RedirectTests(unittest.TestCase):
    def make(self,loc):
        return lambda url,timeout: Page(url,302,[("Location",loc)],b"",1,1)
    def test_cross_host(self):
        with self.assertRaisesRegex(ScanError,"Cross-host"):
            fetch("https://example.com/",request=self.make("https://example.org/"))
    def test_downgrade(self):
        with self.assertRaisesRegex(ScanError,"downgrade"):
            fetch("https://example.com/",request=self.make("http://example.com/"))
    def test_loop(self):
        with self.assertRaisesRegex(ScanError,"loop"):
            fetch("https://example.com/",request=self.make("/"))
    def test_missing_location(self):
        with self.assertRaisesRegex(ScanError,"location"):
            fetch("https://example.com/",request=lambda u,t:Page(u,301,[],b"",1,1))
    def test_same_host_upgrade(self):
        seen=[]
        def mock(url,t):
            seen.append(url)
            if len(seen)==1:
                return Page(url,301,[("Location","https://example.com/docs")],b"",1,1)
            return Page(url,200,[],b"",1,1)
        p=fetch("http://example.com/",request=mock)
        self.assertEqual(p.redirects,1)
        self.assertEqual(seen,["http://example.com/","https://example.com/docs"])
    def test_bounded_redirects(self):
        seen=[]
        def mock(u,t):
            seen.append(u)
            return Page(u,302,[("Location",f"/{len(seen)}")],b"",1,1)
        with self.assertRaisesRegex(ScanError,"limit"):
            fetch("https://example.com/",request=mock)
        self.assertEqual(len(seen),4)


class AuditTests(unittest.TestCase):
    def states(self,p):
        return {x["check"]:x["state"] for x in audit(p)["checks"]}
    def test_fixture(self):
        r=audit(fixture())
        self.assertEqual(sum(r["counts"].values()),len(r["checks"]))
        self.assertEqual(r["counts"],{"pass":14,"review":3,"unknown":0})
    def test_meta_and_alt(self):
        p=fixture()
        p.body=b"<html lang=en><title>one</title><meta name=robots content=noindex><h1>hello</h1><img alt=''>"
        s=self.states(p)
        self.assertEqual(s["Indexing directive"],"review")
        self.assertEqual(s["Image alt attributes"],"pass")
    def test_unknown_charset_does_not_report_missing_html(self):
        p = fixture()
        p.headers = [("Content-Type", "text/html; charset=x-unsupported-test")]
        p.body = b"<title>Present</title><img src='photo.png'>"
        checks = {c["check"]: c for c in audit(p)["checks"]}
        for name in ("Page title", "Image alt attributes"):
            with self.subTest(name=name):
                self.assertEqual(checks[name]["state"], "unknown")
                self.assertIn("HTML unavailable", checks[name]["detail"])
        self.assertEqual(checks["HTTP status"]["state"], "pass")

    def test_duplicate_metadata_considers_both_values_in_either_order(self):
        p = fixture()
        first = b"<meta name=description content=''><meta name=robots content=index>"
        second = b"<meta name=description content=Summary><meta name=robots content=noindex>"
        for body in (first + second, second + first):
            with self.subTest(body=body):
                p.body = body
                checks = {c["check"]: c for c in audit(p)["checks"]}
                self.assertEqual(checks["Meta description"]["state"], "pass")
                self.assertEqual(checks["Meta description"]["detail"], "Description present.")
                self.assertEqual(checks["Indexing directive"]["state"], "review")
                self.assertIn("Noindex/none declared", checks["Indexing directive"]["detail"])

    def test_empty_alt_is_declared_even_beside_an_image_missing_alt(self):
        p = fixture()
        p.body = b"<img src='decoration.png' alt=''><img src='map.png'>"
        check = next(c for c in audit(p)["checks"] if c["check"] == "Image alt attributes")
        self.assertEqual(check["state"], "review")
        self.assertEqual(check["detail"], "1 of 2 observed images lack alt.")

    def test_truncated(self):
        p=fixture();p.truncated=True
        self.assertEqual(self.states(p)["Page title"],"unknown")
    def test_non_html(self):
        p=fixture();p.headers=[("Content-Type","application/json")]
        self.assertEqual(self.states(p)["Page title"],"unknown")
    def test_unsupported_content_encoding(self):
        p=fixture();p.headers.append(("Content-Encoding","gzip"))
        self.assertEqual(self.states(p)["Page title"],"unknown")
    def test_non_success(self):
        p=fixture();p.status=404
        s=self.states(p);self.assertEqual(s["HTTP status"],"review")
        self.assertEqual(s["Page title"],"unknown")
    def test_hsts_zero(self):
        p=fixture();p.headers=[("Strict-Transport-Security","max-age=0")]
        self.assertEqual(self.states(p)["HSTS"],"review")
    def test_print_report_keeps_text_and_embedded_styles(self):
        report = audit(fixture())
        report["checks"][0]["detail"] = "<script>unsafe</script>" + "x" * 200
        result = render_html(report)
        self.assertIn("@media print", result)
        rules = result.split("@media print", 1)[1].split("</style>", 1)[0]
        self.assertIn("table-header-group", rules)
        self.assertIn("break-inside:avoid", rules)
        self.assertIn("overflow-wrap:anywhere", rules)
        self.assertIn("overflow:visible", rules)
        self.assertIn("&lt;script&gt;unsafe&lt;/script&gt;", result)
        self.assertNotRegex(result, r"<(?:script|link|img)\b|@import|url\(")
        for check in report["checks"]:
            self.assertIn(">" + check["state"].upper() + "</span>", result)

    def test_html_escaping(self):
        r=audit(fixture());r["url"]="<script>alert(1)</script>"
        result=render_html(r)
        self.assertNotIn("<script>",result)
        self.assertIn("&lt;script&gt;",result)


class CLITests(unittest.TestCase):
    def run_cli(self,*args):
        return subprocess.run([sys.executable,"-m","lothscan",*args],capture_output=True,text=True)
    def test_demo_json(self):
        result=self.run_cli("--demo","--format","json")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(json.loads(result.stdout)["demo"])
    def test_review_exit(self):
        self.assertEqual(self.run_cli("--demo","--fail-on-review").returncode,2)
    def test_invalid_url(self):
        self.assertEqual(self.run_cli("file:///etc/passwd").returncode,1)
    def test_no_output_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"report.html";p.write_text("original")
            self.assertEqual(self.run_cli("--demo","--format","html","--output",str(p)).returncode,1)
            self.assertEqual(p.read_text(),"original")
    def test_html_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"report.html"
            r=self.run_cli("--demo","--format","html","--output",str(p))
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertIn("Offline fixture",p.read_text())

if __name__=="__main__":
    unittest.main()
