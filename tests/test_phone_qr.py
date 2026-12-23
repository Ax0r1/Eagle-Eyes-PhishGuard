"""v3 phone-checker and QR-payload (quishing) tests."""

from app.cli import main as cli_main
from app.orchestrator import Orchestrator
from app.phone import normalise_phone, phone_agent, qr_agent
from app.schemas import AnalysisRequest


def analyse(**kwargs):
    kwargs.setdefault("use_llm", False)
    return Orchestrator().analyse(AnalysisRequest(**kwargs))


def codes(report):
    return {e.code for e in report.evidence}


def test_official_999_benign():
    report = analyse(phone_number="999")
    assert report.verdict.value == "benign"
    assert report.score == 0
    assert report.recommended_action.value == "allow"
    assert "unverified_number" not in codes(report)


def test_official_rakta_and_aman_benign():
    assert analyse(phone_number="8002626").score == 0
    assert analyse(phone_number="+9718002626").score == 0
    assert analyse(phone_number="901").score == 0


def test_unverified_uae_mobile_guarded_not_safe():
    # Valid format but not an official helpline and no reputation data:
    # unknown must not read as "not a scam".
    report = analyse(phone_number="+971 50 246 8135")
    assert report.score == 15
    assert report.severity == "GUARDED"
    assert "unverified_number" in codes(report)
    assert report.recommended_action.value == "warn"


def test_random_numbers_unverified_or_flagged():
    for number in ("0502468135", "+971502468135"):
        report = analyse(phone_number=number)
        assert "unverified_number" in codes(report)
        assert report.recommended_action.value == "warn"


def test_premium_callback_suspicious():
    report = analyse(phone_number="+19005550199")
    assert report.score == 60
    assert "premium_rate_number" in codes(report)


def test_helpline_lookalike_flagged():
    report = analyse(phone_number="9991234567")
    assert "official_number_lookalike" in codes(report)
    assert report.score >= 50


def test_unknown_uae_prefix_flagged():
    result = phone_agent(AnalysisRequest(phone_number="0512349876"))
    assert any(e.code == "unknown_uae_mobile_prefix" for e in result.evidence)


def test_uae_format_mismatch_flagged():
    result = phone_agent(AnalysisRequest(phone_number="+97112345678"))
    assert any(e.code == "uae_number_format_mismatch" for e in result.evidence)


def test_normalise_phone():
    assert normalise_phone("+971 (50) 246-8135") == ("971502468135", True)
    assert normalise_phone("00971502468135") == ("971502468135", True)


def test_qr_fake_bank_payload_phishing_high():
    report = analyse(
        qr_payload="https://emiratesnbd-secure-login.example.top/verify")
    assert report.verdict.value == "phishing"
    assert report.score >= 85
    assert "quishing_channel" in codes(report)


def test_qr_wifi_and_payment_payloads():
    assert "qr_wifi_payload" in codes(analyse(
        qr_payload="WIFI:T:WPA;S:FreeWiFi;P:12345678;;"))
    assert "qr_payment_payload" in codes(analyse(
        qr_payload="bitcoin:bc1qexample?amount=0.5"))


def test_qr_legit_official_benign():
    report = analyse(qr_payload="https://www.adpolice.gov.ae")
    assert report.verdict.value == "benign"


def test_qr_agent_no_payload():
    result = qr_agent(AnalysisRequest(url="https://example.com"))
    assert result.score == 0 and not result.evidence


def test_cli_phone_and_qr_flags(capsys):
    assert cli_main(["--no-llm", "--phone", "999"]) == 0
    assert cli_main(["--no-llm", "--qr-payload",
                     "https://salik-fines-pay.example.top/pay"]) == 1
    out = capsys.readouterr().out
    assert "quishing_channel" in out
