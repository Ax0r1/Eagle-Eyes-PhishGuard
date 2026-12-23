"""UAE brands, domain intelligence (mocked) and .eml ingestion.

No test here touches the real network: domain findings are monkeypatched.
"""

import base64
import hashlib
import unittest
from datetime import UTC, datetime
from unittest.mock import patch

from app import domain_intel
from app.agents import (
    attachment_agent,
    content_brand_agent,
    domain_intel_agent,
    email_auth_agent,
    url_domain_agent,
)
from app.domain_intel import DomainFindings, inspect_domain, validate_domain
from app.eml_parser import MAX_EML_BYTES, parse_eml
from app.schemas import AnalysisRequest


def codes(result):
    return {e.code for e in result.evidence}


class TestUaeBrands(unittest.TestCase):
    def test_uae_bank_lookalike_flagged(self):
        for url in (
            "https://emiratesnbd-secure-login.top/verify",
            "https://adcb-verify-account.xyz/login",
            "https://bankfab-update.example.com",
            "https://mashreqbank-secure.example.net",
        ):
            result = url_domain_agent(AnalysisRequest(url=url))
            self.assertIn("brand_in_domain", codes(result), url)

    def test_uae_service_and_government_lookalikes_flagged(self):
        for url in (
            "https://salik-fines-pay.com",
            "https://emiratespost-delivery-fee.example.com",
            "https://abudhabipolice-fine-pay.example.com",
            "https://dewa-bill-payment.example.com",
            "https://etisalat-verify.example.com",
            "https://flydubai-refund.example.com",
            "https://noon-prize.example.com",
        ):
            result = url_domain_agent(AnalysisRequest(url=url))
            self.assertIn("brand_in_domain", codes(result), url)

    def test_real_uae_domains_not_flagged(self):
        for url in (
            "https://www.emiratesnbd.com",
            "https://www.bankfab.com",
            "https://www.adcb.com",
            "https://www.mashreqbank.com",
            "https://emiratespost.ae",
            "https://www.etisalat.ae",
            "https://www.du.ae",
            "https://www.dewa.gov.ae",
            "https://www.salik.ae",
            "https://www.rta.ae",
            "https://u.ae",
            "https://www.adpolice.gov.ae",
            "https://www.dubaipolice.gov.ae",
            "https://www.emirates.com",
            "https://www.flydubai.com",
            "https://www.airarabia.com",
            "https://www.noon.com",
            "https://www.amazon.ae",
        ):
            result = url_domain_agent(AnalysisRequest(url=url))
            self.assertNotIn("brand_in_domain", codes(result), url)
            self.assertNotIn("typosquat", codes(result), url)
            self.assertEqual(result.score, 0, url)

    def test_short_brand_names_do_not_match_by_accident(self):
        # "dubai" contains "du"; "fabric" must not trip a short brand.
        for url in ("https://dubai-example.com", "https://fabric-shop.example.com"):
            result = url_domain_agent(AnalysisRequest(url=url))
            self.assertNotIn("brand_in_domain", codes(result), url)

    def test_arabic_display_name_spoof(self):
        result = email_auth_agent(AnalysisRequest(
            sender="شرطة أبوظبي <alert@random-domain.example>"))
        self.assertIn("display_name_spoof", codes(result))

    def test_genuine_uae_brand_message_not_flagged(self):
        result = content_brand_agent(AnalysisRequest(
            text="Emirates NBD: your statement is ready "
                 "https://www.emiratesnbd.com"))
        self.assertNotIn("brand_claim_mismatch", codes(result))


def _eml_bytes() -> bytes:
    attachment = base64.b64encode(b"MZ fake executable bytes").decode()
    return f"""From: Emirates NBD <alert@emiratesnbd-secure.example>
Reply-To: help@other.example
Return-Path: <bounce@other.example>
Subject: URGENT verify your account
Authentication-Results: mx.example; spf=fail dkim=fail dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY"

--BOUNDARY
Content-Type: text/plain; charset="utf-8"

Verify your account now: https://emiratesnbd-secure-login.top/verify
--BOUNDARY
Content-Type: application/octet-stream; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

{attachment}
--BOUNDARY--
""".encode()


class TestEmlParser(unittest.TestCase):
    def test_parses_sender_subject_body_and_auth(self):
        req = parse_eml(_eml_bytes())
        self.assertIn("emiratesnbd-secure.example", req.sender)
        self.assertEqual(req.reply_to, "help@other.example")
        self.assertEqual(req.subject, "URGENT verify your account")
        self.assertIn("emiratesnbd-secure-login.top", req.text)
        self.assertIn("spf=fail", req.email_headers["Authentication-Results"])
        # The parsed request feeds the existing agents directly.
        self.assertTrue(
            {"spf_fail", "dkim_fail", "dmarc_fail", "reply_to_mismatch",
             "display_name_spoof"} <= codes(email_auth_agent(req)))

    def test_attachment_metadata_only(self):
        req = parse_eml(_eml_bytes())
        self.assertEqual(len(req.attachments), 1)
        item = req.attachments[0]
        self.assertEqual(item["filename"], "invoice.pdf.exe")
        self.assertEqual(item["size"], len(b"MZ fake executable bytes"))
        self.assertEqual(
            item["sha256"],
            hashlib.sha256(b"MZ fake executable bytes").hexdigest())
        self.assertNotIn("content_base64", item)
        self.assertTrue(
            {"double_extension", "executable_attachment"}
            <= codes(attachment_agent(req)))

    def test_html_body_links_are_kept_as_text(self):
        raw = (b"From: a@example.com\nSubject: hi\n"
               b"Content-Type: text/html; charset=utf-8\n\n"
               b'<p>Pay now <a href="https://salik-fines-pay.com">here</a></p>')
        req = parse_eml(raw)
        self.assertIn("https://salik-fines-pay.com", req.text)

    def test_oversized_and_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            parse_eml(b"")
        with self.assertRaises(ValueError):
            parse_eml(b"x" * (MAX_EML_BYTES + 1))


class TestDomainIntelAgent(unittest.TestCase):
    def test_network_off_by_default_does_no_network(self):
        with patch.object(domain_intel, "inspect_domain",
                          side_effect=AssertionError("network used")):
            result = domain_intel_agent(
                AnalysisRequest(url="https://example.com"))
        self.assertEqual(result.score, 0)
        self.assertTrue(any("Network checks off" in n for n in result.notes))

    def _run_with_findings(self, findings):
        with patch.object(domain_intel, "inspect_domain",
                          return_value=findings) as mocked:
            result = domain_intel_agent(AnalysisRequest(
                url="https://suspicious.example.com/login",
                network_checks=True))
        mocked.assert_called_once()
        return result

    def test_legit_old_domain_scores_zero(self):
        result = self._run_with_findings(DomainFindings(
            domain="example.com", dns_resolves=True, ips=["93.184.216.34"],
            tls_present=True, tls_issuer="DigiCert", tls_expired=False,
            tls_self_signed=False, tls_cert_age_days=200,
            registered_on="1995-08-14T04:00:00Z", domain_age_days=11000,
            registrar="RESERVED-Internet Assigned Numbers Authority"))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.evidence, [])

    def test_very_new_domain_scores_high(self):
        result = self._run_with_findings(DomainFindings(
            domain="example.com", dns_resolves=True,
            registered_on="2026-12-20T00:00:00Z", domain_age_days=3))
        self.assertIn("domain_very_new", codes(result))
        self.assertGreaterEqual(result.score, 35)

    def test_newish_domain_and_fresh_cert_score_medium(self):
        result = self._run_with_findings(DomainFindings(
            domain="example.com", dns_resolves=True, domain_age_days=90,
            tls_cert_age_days=2, tls_issuer="Let's Encrypt"))
        self.assertTrue({"domain_new", "tls_cert_very_new"} <= codes(result))

    def test_no_dns_and_bad_cert_score(self):
        result = self._run_with_findings(DomainFindings(
            domain="example.com", dns_resolves=False, tls_expired=True))
        self.assertTrue({"dns_no_resolution", "tls_expired"} <= codes(result))
        self.assertGreaterEqual(result.score, 35)

    def test_self_signed_cert_scores(self):
        result = self._run_with_findings(DomainFindings(
            domain="example.com", dns_resolves=True, domain_age_days=900,
            tls_self_signed=True))
        self.assertIn("tls_self_signed", codes(result))


class TestDomainIntelSafety(unittest.TestCase):
    def test_private_and_internal_hosts_rejected(self):
        for host in ("localhost", "127.0.0.1", "10.0.0.5", "printer.local",
                     "db.internal", "not a domain", ""):
            self.assertIsNone(validate_domain(host), host)
        self.assertEqual(validate_domain("Example.COM."), "example.com")

    def test_inspect_rejected_host_never_raises_or_resolves(self):
        with patch.object(domain_intel.socket, "getaddrinfo",
                          side_effect=AssertionError("DNS used")):
            findings = inspect_domain("127.0.0.1")
        self.assertIsNone(findings.dns_resolves)
        self.assertTrue(findings.notes)

    def test_rdap_parsing(self):
        findings = DomainFindings(domain="example.com")
        domain_intel._parse_rdap({  # unit-testing the parser
            "events": [{"eventAction": "registration",
                        "eventDate": "2026-12-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard",
                                         [["fn", {}, "text", "Example Registrar"]]]}],
        }, findings, datetime(2026, 12, 23, tzinfo=UTC))
        self.assertEqual(findings.domain_age_days, 22)
        self.assertEqual(findings.registrar, "Example Registrar")


if __name__ == "__main__":
    unittest.main()
