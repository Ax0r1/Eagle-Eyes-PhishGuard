"""Gulf/UAE scam-pattern families and hard negatives.

The design contract: a scam-pattern phrase alone stays below the warn
threshold (legitimate UAE notices mention fines, parcels and KYC too);
it escalates with an unofficial link and/or a credential/payment ask.
"""

import unittest

from app.agents import content_brand_agent, job_scam_agent
from app.orchestrator import Orchestrator
from app.schemas import AnalysisRequest, Verdict


def codes(result):
    return {e.code for e in result.evidence}


def verdict_of(**kwargs):
    kwargs.setdefault("use_llm", False)
    return Orchestrator().analyse(AnalysisRequest(**kwargs))


class TestScamPatternFamilies(unittest.TestCase):
    def test_delivery_fee_arabic_dialect(self):
        result = content_brand_agent(AnalysisRequest(
            text="بريد الإمارات: طردك محجوز، ادفع رسوم الشحن الحين "
                 "https://emiratespost-fee.example.top/pay"))
        self.assertIn("delivery_fee_scam", codes(result))
        self.assertIn("scam_pattern_unofficial_link", codes(result))

    def test_traffic_fine_gulf_dialect(self):
        result = content_brand_agent(AnalysisRequest(
            text="عليك مخالفة مرورية، سدد المخالفة الحين "
                 "https://rta-fines.example.xyz/login"))
        self.assertIn("traffic_fine_scam", codes(result))

    def test_bank_freeze_and_secret_compound(self):
        result = content_brand_agent(AnalysisRequest(
            text="حسابك بيتسكر اليوم، أدخل الرمز الحين"))
        self.assertIn("bank_freeze_kyc_scam", codes(result))
        self.assertIn("credential_urgency_compound", codes(result))

    def test_id_expiry_and_telecom_points(self):
        self.assertIn("id_expiry_scam", codes(content_brand_agent(
            AnalysisRequest(text="انتهت هويتك، جدد عبر الرابط"))))
        self.assertIn("telecom_points_scam", codes(content_brand_agent(
            AnalysisRequest(text="نقاطك بتخلص اليوم، استبدل نقاطك قبل الانتهاء"))))

    def test_investment_task_prize_families(self):
        self.assertIn("investment_doubling_scam", codes(content_brand_agent(
            AnalysisRequest(text="ضاعف فلوسك، أرباح مضمونة"))))
        self.assertIn("task_scam", codes(content_brand_agent(
            AnalysisRequest(text="مهام واتساب، اكسب يومياً من جوالك"))))
        self.assertIn("prize_lottery_scam", codes(content_brand_agent(
            AnalysisRequest(text="مبروك فزت بجائزة، استلم جائزتك"))))

    def test_utility_school_charity_families(self):
        self.assertIn("utility_disconnection_scam", codes(content_brand_agent(
            AnalysisRequest(text="سيتم قطع الكهرباء اليوم"))))
        self.assertIn("school_visa_fee_scam", codes(content_brand_agent(
            AnalysisRequest(text="ادفع رسوم التأشيرة عبر الرابط"))))
        self.assertIn("charity_pressure_scam", codes(content_brand_agent(
            AnalysisRequest(text="تبرع الحين، صدقة عاجلة"))))

    def test_pattern_alone_stays_below_warn_threshold(self):
        # Topic mention without unofficial link / payment / credential ask.
        result = content_brand_agent(AnalysisRequest(
            text="RTA: You have a traffic fine of AED 600. "
                 "View details in the RTA app or at https://www.rta.ae"))
        self.assertIn("traffic_fine_scam", codes(result))
        self.assertLess(result.score, 35)

    def test_passport_request_escalates_job_scam(self):
        result = job_scam_agent(AnalysisRequest(
            text="Job offer: send your CV and passport copy to start. "
                 "Salary 9000 AED."))
        self.assertIn("passport_request", codes(result))


class TestHardNegatives(unittest.TestCase):
    """Legitimate UAE notices must remain benign end-to-end."""

    def assertBenign(self, **kwargs):
        report = verdict_of(**kwargs)
        self.assertEqual(report.verdict, Verdict.BENIGN, report.summary)
        self.assertLess(report.score, 35)

    def test_legit_salik_and_darb(self):
        self.assertBenign(
            text="Salik: AED 4 toll deducted. Balance AED 42. "
                 "Top up at https://www.salik.ae")
        self.assertBenign(
            text="Darb: AED 4 toll deducted. Details: https://darb.itc.gov.ae")

    def test_legit_police_fine_notice(self):
        self.assertBenign(
            text="شرطة أبوظبي: تم تسجيل مخالفة مرورية على مركبتك. "
                 "للتظلم https://www.adpolice.gov.ae")

    def test_legit_dewa_bill_and_overdue_reminder(self):
        self.assertBenign(
            text="DEWA: Your bill is AED 320. Pay via the app or "
                 "https://www.dewa.gov.ae")
        self.assertBenign(
            text="DEWA reminder: your bill is overdue and service may be "
                 "disconnected. Please pay in the DEWA app.")

    def test_legit_kyc_and_otp_warning(self):
        self.assertBenign(
            text="Emirates NBD: Please update your KYC details in the "
                 "mobile app or at any branch before 31 Dec.")
        self.assertBenign(
            text="ADCB: We will never ask for your password or OTP. "
                 "Never share the OTP with anyone.")

    def test_legit_id_points_delivery_charity(self):
        self.assertBenign(
            text="ICP: Your Emirates ID expires on 15 Jan 2027. "
                 "Renew through the UAE PASS app.")
        self.assertBenign(
            text="etisalat: Your Smiles points expire at the end of this "
                 "month. Redeem them in the etisalat app.")
        self.assertBenign(
            text="Aramex: Your parcel is out for delivery today. "
                 "Track it at https://www.aramex.com")
        self.assertBenign(
            text="Emirates Red Crescent: Donate through official "
                 "channels at https://www.emiratesrc.ae")

    def test_legit_otp_delivery_sms(self):
        self.assertBenign(
            sender="UAE PASS",
            text="Your UAE PASS verification code is 483920. "
                 "Do not share it with anyone.")

    def test_scam_counterparts_are_flagged(self):
        report = verdict_of(
            text="بريد الإمارات: طردك محجوز، ادفع رسوم الشحن الحين "
                 "https://emiratespost-fee.example.top/pay")
        self.assertEqual(report.verdict, Verdict.PHISHING)
        report = verdict_of(
            text="RTA: Unpaid traffic fine is overdue. Pay your fine "
                 "within 24 hours: https://rta-fine-pay.example.xyz/login")
        self.assertEqual(report.verdict, Verdict.PHISHING)


if __name__ == "__main__":
    unittest.main()
