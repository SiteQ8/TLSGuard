"""The whole tool against the servers of lab.py, over real TLS on this machine."""
import contextlib
import io
import json
import shutil
import time
import unittest

from lab import NO_TLS, SILENT, lab
from tlsguard.certs import hostname_matches
from tlsguard.cli import main

EXPECTED = {
    "good.example": ("A+", []),
    "soon.example": ("B", ["Certificate expiring soon"]),
    "very-soon.example": ("C", ["Certificate expiring very soon"]),
    "expired.example": ("F", ["Certificate expired"]),
    "wrong-name.example": ("F", ["Hostname mismatch"]),
    "self-signed.example": ("F", ["Self signed certificate"]),
    "old-versions.example": ("C", ["TLS 1.0 enabled", "TLS 1.1 enabled"]),
    "only-old.example": ("F", ["No modern TLS", "TLS 1.0 enabled", "TLS 1.1 enabled"]),
    "no-secrecy.example": ("B", ["No forward secrecy", "TLS 1.3 not available"]),
    "no-hsts.example": ("A", ["HSTS not set"]),
    "mail.example": ("A+", []),  # no HTTP there, so no HSTS to miss
    SILENT: ("ERR", []),
    NO_TLS: ("ERR", []),
    "nobody.example": ("ERR", []),
}


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class TestLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = lab()
        cls.lab.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.lab.__exit__(None, None, None)

    def scan(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(["scan", "--timeout", "1", *args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def hosts(self, *args):
        return {h["host"]: h for h in json.loads(self.scan("--format", "json", *args)[1])["hosts"]}

    def test_grades_and_findings(self):
        for host, seen in self.hosts(*EXPECTED).items():
            with self.subTest(host=host):
                grade, titles = EXPECTED[host]
                self.assertEqual((seen["grade"], [f["title"] for f in seen["findings"]]), (grade, titles))

    def test_old_versions_are_found_and_not_untested(self):
        seen = self.hosts("old-versions.example", "good.example")
        status = {h: {p["name"]: p["status"] for p in seen[h]["protocols"]} for h in seen}
        self.assertEqual((status["old-versions.example"]["TLS 1.0"], status["good.example"]["TLS 1.0"]), ("supported", "refused"))

    def test_what_is_skipped_is_not_a_fault(self):
        seen = self.hosts("no-hsts.example", "--no-hsts")["no-hsts.example"]
        self.assertEqual((seen["grade"], seen["findings"], seen["http"]), ("A+", [], False))

    def test_a_silent_server_costs_one_wait(self):
        start = time.monotonic()
        self.assertEqual(self.hosts(SILENT)[SILENT]["error"], "no answer in time")
        self.assertLess(time.monotonic() - start, 2)

    def test_fail_under(self):
        self.assertEqual(self.scan("soon.example", "--fail-under", "b")[0], 0)
        self.assertEqual(self.scan("very-soon.example", "--fail-under", "B")[0], 1)
        self.assertEqual(self.scan("nobody.example", "--fail-under", "F")[0], 1)
        code, out, err = self.scan("good.example", "--fail-under", "G")
        self.assertEqual((code, out), (2, ""))

    def test_a_list_that_cannot_be_read_stops_the_run(self):
        code, out, err = self.scan("good.example", "--from-file", "/nowhere/hosts.txt", "--fail-under", "B")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("/nowhere/hosts.txt", err)

    def test_text(self):
        text = self.scan("expired.example", "good.example")[1]
        for part in ("ended 5 days ago", "not trusted  certificate has expired", "Nothing found", "2 hosts: 1 A+, 1 F"):
            self.assertIn(part, text)


class TestAddress(unittest.TestCase):
    def test_a_certificate_for_an_address(self):
        cert = {"subjectAltName": (("IP Address", "2001:DB8:0:0:0:0:0:1\n"), ("IP Address", "192.0.2.7"))}
        self.assertTrue(hostname_matches(cert, "192.0.2.7"))
        self.assertTrue(hostname_matches(cert, "2001:db8::1"))
        self.assertFalse(hostname_matches(cert, "192.0.2.8"))


if __name__ == "__main__":
    unittest.main()
