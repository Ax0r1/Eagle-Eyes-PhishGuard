"""Case history + report export tests (temp DB, no network, no LLM)."""

import os
import tempfile
import unittest
from typing import ClassVar

_TMP = tempfile.mkdtemp(prefix="phishguard-cases-")
os.environ["PHISHGUARD_CASE_DB"] = os.path.join(_TMP, "cases.db")

from fastapi.testclient import TestClient

from app.cases import CaseStore
from app.main import app
from app.report_export import evidence_csv, render_html_report, stix_bundle

PHISH = {
    "url": "https://paypal-secure-login.example.top/verify",
    "text": "URGENT verify your account and send the OTP",
    "use_llm": False,
}


class TestCaseStore(unittest.TestCase):
    def test_memory_store_roundtrip_and_stats(self):
        store = CaseStore(":memory:")
        report = {"verdict": "phishing", "score": 90,
                  "recommended_action": "quarantine", "summary": "bad"}
        case_id = store.save_case(report, {"input_kind": "url",
                                           "url": "https://x.example"})
        self.assertEqual(store.get_case(case_id)["report"]["score"], 90)
        self.assertEqual(len(store.list_cases(verdict="phishing")), 1)
        self.assertEqual(store.list_cases(verdict="benign"), [])
        stats = store.stats()
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["by_verdict"]["phishing"], 1)
        self.assertEqual(stats["last_7_days"], 1)
        self.assertTrue(store.delete_case(case_id))
        self.assertIsNone(store.get_case(case_id))
        self.assertFalse(store.delete_case(case_id))

    def test_secrets_are_redacted_before_storage(self):
        store = CaseStore(":memory:")
        report = {"verdict": "suspicious", "score": 40,
                  "recommended_action": "warn",
                  "summary": "password=hunter2secret sk-1234567890abcdefghij"}
        case_id = store.save_case(
            report, {"input_kind": "message", "subject": "otp=987654"})
        stored = store.get_case(case_id)
        blob = str(stored)
        self.assertNotIn("hunter2secret", blob)
        self.assertNotIn("sk-1234567890abcdefghij", blob)
        self.assertNotIn("987654", blob)


class TestReportExport(unittest.TestCase):
    REPORT: ClassVar[dict] = {
        "verdict": "phishing", "score": 86, "confidence": 0.75,
        "recommended_action": "quarantine",
        "summary": "<script>alert(1)</script> phishing",
        "llm_mode": "off",
        "evidence": [{"agent": "url_domain", "code": "brand_in_domain",
                      "title": "Brand <b>paypal</b>", "detail": "x.example",
                      "points": 45}],
        "agents": [{"agent": "url_domain", "score": 70, "confidence": 0.9,
                    "evidence": [], "notes": ["note"]}],
        "llm_opinions": [],
        "indicators": {"urls": ["https://paypal-secure.example.top/verify"]},
    }

    def test_html_report_escapes_and_is_bilingual(self):
        page = render_html_report(self.REPORT, case={"id": 7})
        self.assertIn("phishing", page)
        self.assertIn("تصيّد", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("86 / 100", page)
        arabic = render_html_report(self.REPORT, lang="ar")
        self.assertIn('dir="rtl"', arabic)

    def test_stix_bundle_shape(self):
        bundle = stix_bundle(self.REPORT, case={"id": 7})
        self.assertEqual(bundle["type"], "bundle")
        kinds = [obj["type"] for obj in bundle["objects"]]
        self.assertIn("identity", kinds)
        self.assertIn("report", kinds)
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        patterns = " ".join(o["pattern"] for o in indicators)
        self.assertIn("[url:value =", patterns)
        self.assertIn("[domain-name:value = 'paypal-secure.example.top']",
                      patterns)
        for obj in bundle["objects"]:
            self.assertEqual(obj["spec_version"], "2.1")

    def test_evidence_csv(self):
        text = evidence_csv(self.REPORT)
        lines = text.strip().splitlines()
        self.assertEqual(lines[0].split(",")[0], "agent")
        self.assertIn("brand_in_domain", lines[1])
        self.assertIn("45", lines[1])


class TestCaseEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_analyse_saves_case_and_exports(self):
        res = self.client.post("/v1/analyse", json=PHISH)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["verdict"], "phishing")
        case_id = data["case_id"]
        self.assertIsInstance(case_id, int)

        listed = self.client.get("/v1/cases").json()["cases"]
        self.assertTrue(any(c["id"] == case_id for c in listed))
        filtered = self.client.get(
            "/v1/cases", params={"verdict": "phishing"}).json()["cases"]
        self.assertTrue(all(c["verdict"] == "phishing" for c in filtered))

        case = self.client.get(f"/v1/cases/{case_id}").json()
        self.assertEqual(case["report"]["verdict"], "phishing")
        self.assertEqual(case["input_kind"], "url")

        stats = self.client.get("/v1/stats").json()
        self.assertGreaterEqual(stats["total"], 1)
        self.assertGreaterEqual(stats["by_verdict"]["phishing"], 1)

        page = self.client.get(f"/v1/cases/{case_id}/report.html")
        self.assertEqual(page.status_code, 200)
        self.assertIn("text/html", page.headers["content-type"])
        self.assertIn("phishing", page.text)

        stix = self.client.get(f"/v1/cases/{case_id}/stix.json").json()
        self.assertEqual(stix["type"], "bundle")

        csv_res = self.client.get(f"/v1/cases/{case_id}/evidence.csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("agent,code,title", csv_res.text)

        deleted = self.client.delete(f"/v1/cases/{case_id}")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(
            self.client.get(f"/v1/cases/{case_id}").status_code, 404)
        self.assertEqual(
            self.client.delete(f"/v1/cases/{case_id}").status_code, 404)

    def test_deep_scan_flag_accepted(self):
        res = self.client.post(
            "/v1/analyse", json={**PHISH, "deep_scan": True})
        self.assertEqual(res.status_code, 200)
        self.assertIn("case_id", res.json())

    def test_eml_upload_saves_case(self):
        eml = (b"From: Salik <noreply@salik-fines-pay.top>\r\n"
               b"Subject: Pay your fine\r\n"
               b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
               b"URGENT pay the fee https://salik-fines-pay.top/login\r\n")
        res = self.client.post(
            "/v1/analyse/eml?use_llm=false",
            files={"file": ("x.eml", eml, "message/rfc822")})
        self.assertEqual(res.status_code, 200)
        case = self.client.get(f"/v1/cases/{res.json()['case_id']}").json()
        self.assertEqual(case["input_kind"], "eml")

    def test_stored_case_has_no_raw_secret(self):
        res = self.client.post("/v1/analyse", json={
            "text": "URGENT verify password=hunter2secret now",
            "subject": "otp=987654", "use_llm": False})
        case = self.client.get(f"/v1/cases/{res.json()['case_id']}").json()
        self.assertNotIn("hunter2secret", str(case))
        self.assertNotIn("987654", str(case))


if __name__ == "__main__":
    unittest.main()
