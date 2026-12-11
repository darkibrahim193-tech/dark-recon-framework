"""Offline unit tests for DARK-RECON-FRAMEWORK. Run: python3 -m unittest discover tests"""
import base64
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main
from modules import common as c
from modules import devsec, misc, recon, scanning, web


class TestValidation(unittest.TestCase):
    def test_valid_domain(self):
        self.assertTrue(c.is_valid_domain("example.com"))
        self.assertTrue(c.is_valid_domain("sub.example.co.uk"))
        self.assertFalse(c.is_valid_domain("-bad.com"))
        self.assertFalse(c.is_valid_domain("no-dot"))
        self.assertFalse(c.is_valid_domain("exa mple.com"))

    def test_metadata_blocked(self):
        self.assertTrue(c.is_metadata_target("169.254.169.254"))
        self.assertTrue(c.is_metadata_target("http://169.254.169.254/latest/"))
        self.assertTrue(c.is_metadata_target("metadata.google.internal"))
        self.assertFalse(c.is_metadata_target("example.com"))
        self.assertIsNone(c.normalize_url("http://169.254.169.254/"))

    def test_shell_metachars_rejected(self):
        for bad in ("example.com;id", "a|b", "$(id)", "-oProxyCommand=x",
                    "a b", "x`id`"):
            valid, _ = c.validate_target_token(bad)
            self.assertFalse(valid, bad)
        valid, _ = c.validate_target_token("example.com")
        self.assertTrue(valid)

    def test_normalize_url(self):
        self.assertEqual(c.normalize_url("example.com"),
                         "https://example.com")
        self.assertIsNone(c.normalize_url("ftp://example.com"))
        self.assertIsNone(c.normalize_url("not a url"))
        self.assertIsNone(c.normalize_url(""))


class TestCidr(unittest.TestCase):
    def test_cidr_hosts(self):
        hosts, err = c.parse_cidr("192.168.1.0/30")
        self.assertEqual(err, "")
        self.assertEqual(len(hosts), 2)

    def test_cidr_cap(self):
        hosts, err = c.parse_cidr("10.0.0.0/8")
        self.assertIsNone(hosts)
        self.assertIn("maximum", err)

    def test_range_forms(self):
        hosts, _ = c.parse_cidr("10.0.0.1-10.0.0.3")
        self.assertEqual(hosts, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        hosts, _ = c.parse_cidr("10.0.0.1-3")
        self.assertEqual(len(hosts), 3)
        hosts, err = c.parse_cidr("10.0.0.5-10.0.0.1")
        self.assertIsNone(hosts)

    def test_metadata_in_range_removed(self):
        hosts, err = c.parse_cidr("169.254.169.254")
        self.assertIsNone(hosts)


class TestMenu(unittest.TestCase):
    def test_menu_has_23_options(self):
        self.assertEqual(sorted(main.ACTIONS), list(range(1, 24)))

    def test_categories(self):
        names = [name for name, _ in main.MENU]
        self.assertEqual(names, ["RECON", "SCANNING", "WEB",
                                 "DEV/API SECURITY", "MISC"])


class TestJwt(unittest.TestCase):
    def _token(self, header, payload):
        def enc(obj):
            raw = json.dumps(obj).encode()
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return f"{enc(header)}.{enc(payload)}.fakesignature"

    def test_decode_and_findings(self):
        token = self._token({"alg": "HS256", "typ": "JWT"},
                            {"sub": "1", "exp": 9999999999})
        result = devsec.decode_jwt(token)
        self.assertEqual(result["payload"]["sub"], "1")
        self.assertTrue(any("iss" in f for f in result["findings"]))

    def test_alg_none_flagged(self):
        token = self._token({"alg": "none"}, {"sub": "1"})
        result = devsec.decode_jwt(token)
        self.assertTrue(any("alg=none" in f for f in result["findings"]))

    def test_invalid_token(self):
        self.assertIn("error", devsec.decode_jwt("not-a-jwt"))

    def test_oauth_review(self):
        findings = devsec.review_oauth_url(
            "https://idp.example.com/auth?response_type=token"
            "&redirect_uri=http://app.example.com/cb")
        text = " ".join(findings)
        self.assertIn("implicit", text)
        self.assertIn("state", text)
        self.assertIn("PKCE", text)


class TestXml(unittest.TestCase):
    def test_parse_ok(self):
        root, err = misc.parse_xml_safe("<root><item id='1'>hi</item></root>")
        self.assertEqual(err, "")
        self.assertEqual(root.tag, "root")
        matches = misc.xml_find_tags(root, "item")
        self.assertEqual(matches[0][1], "hi")

    def test_xxe_rejected(self):
        payload = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe '
                   'SYSTEM "file:///etc/passwd">]><r>&xxe;</r>')
        root, err = misc.parse_xml_safe(payload)
        self.assertIsNone(root)
        self.assertIn("XXE", err)


class TestContainer(unittest.TestCase):
    def test_dockerfile_findings(self):
        text = "FROM ubuntu\nENV API_KEY=abc123\nEXPOSE 8080\n"
        findings = " ".join(devsec.analyze_dockerfile(text))
        self.assertIn("latest", findings)
        self.assertIn("root", findings)
        self.assertIn("ENV", findings)

    def test_compose_findings(self):
        text = "services:\n  app:\n    privileged: true\n    image: x:latest\n"
        findings = " ".join(devsec.analyze_compose(text))
        self.assertIn("privileged", findings)


class TestPayloads(unittest.TestCase):
    def test_marker_payloads(self):
        marker, payloads = misc.marker_payloads("darkreconTEST")
        self.assertEqual(marker, "darkreconTEST")
        self.assertTrue(all("darkreconTEST" in v for v in payloads.values()))

    def test_encodings(self):
        variants = misc.encode_variants("a b<c>")
        self.assertEqual(variants["URL encoded"], "a%20b%3Cc%3E")
        self.assertEqual(base64.b64decode(variants["Base64"]).decode(), "a b<c>")
        self.assertEqual(variants["Hex"], "a b<c>".encode().hex())


class TestWafAndHeaders(unittest.TestCase):
    def test_cloudflare_detected(self):
        detected = devsec.detect_waf({"cf-ray": "abc", "server": "cloudflare"},
                                     [], "")
        self.assertIn("Cloudflare", detected)

    def test_no_waf(self):
        self.assertEqual(devsec.detect_waf({"server": "nginx"}, [], ""), [])

    def test_security_headers(self):
        present, missing = devsec.check_security_headers(
            {"strict-transport-security": "max-age=31536000"})
        self.assertIn("HSTS", present)
        self.assertIn("Content-Security-Policy", missing)

    def test_cors_reflection_with_credentials(self):
        findings = devsec.cors_verdict(
            {"access-control-allow-origin": "https://evil.example.com",
             "access-control-allow-credentials": "true"},
            "https://evil.example.com")
        self.assertTrue(any("POTENTIAL" in f for f in findings))

    def test_cookie_flags(self):
        findings = devsec.cookie_findings(
            [("Set-Cookie", "session=abc; Path=/")])
        self.assertIn("missing HttpOnly", findings[0])


class TestIdorRedirect(unittest.TestCase):
    def _resp(self, status, body):
        return {"status": status, "body": body, "error": None,
                "headers": {}, "header_list": []}

    def test_idor_potential(self):
        verdict, _ = web.compare_responses(self._resp(200, b"user A data"),
                                           self._resp(200, b"user B data!!"))
        self.assertEqual(verdict, "POTENTIAL CANDIDATE")

    def test_idor_protected(self):
        verdict, _ = web.compare_responses(self._resp(200, b"mine"),
                                           self._resp(403, b"denied"))
        self.assertEqual(verdict, "PROTECTED")

    def test_redirect_verdict(self):
        verdict = devsec.redirect_verdict(
            302, "https://darkrecon-redirect-test.example.com/")
        self.assertIn("POTENTIAL CANDIDATE", verdict)
        self.assertIn("No redirect", devsec.redirect_verdict(200, ""))


class TestMiscLogic(unittest.TestCase):
    def test_version_compare(self):
        self.assertTrue(misc.is_newer("v4.0.7", "4.0.6"))
        self.assertFalse(misc.is_newer("v4.0.6", "4.0.6"))
        self.assertFalse(misc.is_newer("v4.0.5", "4.0.6"))

    def test_secret_redaction(self):
        found = c.find_secrets("key = AKIAIOSFODNN7EXAMPLE end")
        self.assertTrue(found)
        self.assertNotIn("IOSFODNN7EXAMPLE", found[0][1])

    def test_config_yaml_parse(self):
        data = c._parse_simple_yaml("timeout: 15\nthreads: 20\n# comment\n")
        self.assertEqual(data["timeout"], 15)
        self.assertEqual(data["threads"], 20)

    def test_bulk_url_cap(self):
        raw = [f"https://example{i}.com" for i in range(30)] + ["bad url"]
        urls, rejected, truncated = web.validate_bulk_urls(raw)
        self.assertEqual(len(urls), c.MAX_BULK_URLS)
        self.assertTrue(truncated)
        self.assertEqual(rejected, ["bad url"])

    def test_cloud_fingerprint(self):
        self.assertEqual(
            devsec.cloud_provider_from_cname(["x.cloudfront.net"]),
            "AWS CloudFront")
        self.assertIsNone(devsec.cloud_provider_from_cname(["example.com"]))

    def test_email_validation(self):
        self.assertTrue(recon.valid_email("a@b.com"))
        self.assertFalse(recon.valid_email("not-an-email"))

    def test_cert_days(self):
        future = datetime.now(timezone.utc) + timedelta(days=90)
        self.assertIn(web.cert_days_remaining(future), (89, 90))

    def test_nmap_args_no_shell(self):
        args = scanning.build_nmap_args("3", "example.com")
        self.assertEqual(args[0], "nmap")
        self.assertIn("banner,http-title,ssl-cert,http-headers", args)
        self.assertIsNone(scanning.build_nmap_args("9", "example.com"))

    def test_combined_score_bounds(self):
        score = devsec.combined_score(["HSTS"] * 6, True, True, [], 0)
        self.assertLessEqual(score, 100)
        self.assertGreater(score, 80)


if __name__ == "__main__":
    unittest.main()
