"""
[INPUT]: Uses synthetic HTTP and HTTPS URLs with reserved domains and IP addresses.
[OUTPUT]: Exercises host normalization, input bounds, validation, and redaction.
[POS]: Verifies the desktop lexical URL Trust contract.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import unittest

from app.local_runtime.offline_url_trust import (
    MAX_URL_LENGTH,
    InvalidOfflineUrl,
    analyze_offline_url,
)


class OfflineUrlTrustTests(unittest.TestCase):
    def test_normalizes_scheme_host_and_explicit_port(self):
        self.assertEqual(analyze_offline_url("HtTp://Example.TEST.:00080/a"), {
            "scheme": "http",
            "canonical_host": "example.test",
            "port": 80,
            "ip_version": None,
            "has_unicode_labels": False,
            "has_punycode_labels": False,
            "has_userinfo": False,
            "reputation": "unavailable",
            "destination_reachability": "unavailable",
        })

    def test_distinguishes_unicode_from_submitted_punycode(self):
        for host, canonical, unicode_labels, punycode_labels in (
            ("BÜCHER.example", "xn--bcher-kva.example", True, False),
            ("XN--BCHER-KVA.Example", "xn--bcher-kva.example", False, True),
            ("faß。XN--BCHER-KVA.example", "xn--fa-hia.xn--bcher-kva.example", True, True),
        ):
            with self.subTest(host=host):
                result = analyze_offline_url(f"https://{host}")
                self.assertEqual(result["canonical_host"], canonical)
                self.assertEqual(result["has_unicode_labels"], unicode_labels)
                self.assertEqual(result["has_punycode_labels"], punycode_labels)

    def test_recognizes_literal_ipv4_and_ipv6(self):
        for url, host, version, port in (
            ("http://192.0.2.18", "192.0.2.18", 4, None),
            ("https://[2001:0DB8:0000::0001]:65535/", "2001:db8::1", 6, 65535),
        ):
            with self.subTest(url=url):
                result = analyze_offline_url(url)
                self.assertEqual(result["canonical_host"], host)
                self.assertEqual(result["ip_version"], version)
                self.assertEqual(result["port"], port)

    def test_rejects_malformed_urls(self):
        for url in (
            None, 123, "", "example.test", "ftp://example.test", "http:/example.test",
            "https:///example.test", "https://exam\tple.test", "https://example.test/a b",
            "https://example.test\\@other.test", "https://example.test/%zz",
            "https://one@two@example.test", "https://example..test", "https://example.test..",
            "https://-example.test", "https://bad_host.test", "https://perc%65nt.test",
            "https://xn--invalid-.test", "https://" + "a" * 64 + ".test",
            "http://256.0.0.1", "http://192.0.2.018", "http://192.1", "http://0xC0000212",
            "http://3221226002", "http://[192.0.2.18]", "https://2001:db8::1",
            "https://[2001:db8::1", "https://[2001:db8::1]extra", "https://[v1.test]",
            "https://[fe80::1%25scope]", "https://example.test:", "https://example.test:0",
            "https://example.test:65536", "https://example.test:+443",
            "https://example.test:４４３", "https://example.test:443:80",
        ):
            with self.subTest(url=url), self.assertRaises(InvalidOfflineUrl):
                analyze_offline_url(url)

    def test_length_limit_applies_to_the_entire_url(self):
        prefix = "https://example.test/"
        largest = prefix + "a" * (MAX_URL_LENGTH - len(prefix))
        self.assertEqual(analyze_offline_url(largest)["canonical_host"], "example.test")
        with self.assertRaises(InvalidOfflineUrl):
            analyze_offline_url(largest + "a")

    def test_reports_userinfo_presence_and_omits_sensitive_components(self):
        sensitive = "user-secret%40alias:password-secret@"
        suffix = "/path-secret?token=query-secret#fragment-secret"
        result = analyze_offline_url(f"https://{sensitive}Example.test{suffix}")
        self.assertEqual(result["canonical_host"], "example.test")
        self.assertTrue(result["has_userinfo"])
        self.assertTrue(analyze_offline_url("https://@example.test")["has_userinfo"])
        self.assertFalse(analyze_offline_url("https://example.test/?email=a@b.test")["has_userinfo"])
        serialized = json.dumps(result)
        for secret in ("user-secret", "password-secret", "path-secret", "query-secret", "fragment-secret"):
            self.assertNotIn(secret, serialized)

        for authority in ("[broken", "bad_host.test", "example.test:port-secret"):
            with self.subTest(authority=authority), self.assertRaises(InvalidOfflineUrl) as caught:
                analyze_offline_url(f"https://{sensitive}{authority}{suffix}")
            self.assertNotIn("secret", repr(caught.exception))
            self.assertIsNone(caught.exception.__context__)
