"""The report has to fit the terminal it is printed in."""
import re
import unittest

from tlsguard.models import CertInfo, Finding, HostAudit, ProtocolResult
from tlsguard.report import format_text


def host():
    versions = [("SSL 3.0", "untested"), ("TLS 1.0", "supported"), ("TLS 1.1", "supported"), ("TLS 1.2", "supported"), ("TLS 1.3", "refused")]
    return HostAudit(
        host="shop.example", reachable=True, trusted=False, grade="F",
        trust_reason="Hostname mismatch, certificate is not valid for 'shop.example'.",
        negotiated_version="TLSv1.2", negotiated_cipher="AES128-GCM-SHA256",
        protocols=[ProtocolResult(n, s) for n, s in versions],
        cert=CertInfo(issuer_org="Lab Authority", sans=["other.example"], days_to_expiry=12, not_after="Jan  4 08:00:00 2027 GMT"),
        findings=[Finding("medium", "No forward secrecy", "", "Put the ECDHE ciphers first, so that recorded traffic stays closed if the key leaks.")],
    )


class TestWidth(unittest.TestCase):
    def test_no_line_is_wider_than_the_terminal(self):
        for width in (50, 66, 80, 120):
            for colour in (False, True):
                text = re.sub("\033\\[[0-9;]*m", "", format_text([host()], use_color=colour, width=width))
                self.assertLessEqual(max(map(len, text.split("\n"))), width, f"{width} columns")

    def test_a_break_keeps_every_word_and_goes_on_under_the_first(self):
        wide, narrow = format_text([host()]), format_text([host()], width=72)
        self.assertEqual(wide.split(), narrow.split())
        lines = narrow.split("\n")
        at = next(i for i, line in enumerate(lines) if line.startswith("  Protocols"))
        self.assertEqual(lines[at + 1], " " * 15 + "TLS 1.3 off")

    def test_a_file_gets_one_line_for_each_thing(self):
        self.assertIn("SSL 3.0 untested   TLS 1.0 on   TLS 1.1 on   TLS 1.2 on   TLS 1.3 off", format_text([host()]))


if __name__ == "__main__":
    unittest.main()
