"""v4 Part B detection modules: BEC, attachment intel, identity, voice."""

from __future__ import annotations

import base64
import io
import zipfile

from app.attachment_intel import (
    analyse_attachment_bytes,
    attachment_intel_agent,
)
from app.bec import bec_agent, valid_iban
from app.identity_intel import identity_agent, levenshtein, lookalike_brand
from app.schemas import AnalysisRequest
from app.voice_intel import voice_agent

VALID_AE_IBAN = "AE070331234567890123456"


def codes(result) -> set[str]:
    return {e.code for e in result.evidence}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def make_zip(entries: dict[str, bytes],
             compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


# --------------------------------------------------------------------- BEC
def test_bec_full_playbook_scores_phishing():
    result = bec_agent(AnalysisRequest(
        sender="CEO Office <ceo@company-payments.example>",
        text=("I am the CEO. Wire transfer today: our bank details have "
              f"changed, pay to the new account {VALID_AE_IBAN}. "
              "Keep this confidential and do not tell anyone. "
              "Skip the approval process.")))
    assert result.score >= 65
    assert {"bank_detail_change", "urgent_wire", "secrecy_pressure",
            "iban_present", "iban_redirection_compound"} <= codes(result)
    # IBAN is only ever reported redacted.
    assert VALID_AE_IBAN not in " ".join(e.detail for e in result.evidence)


def test_bec_arabic_payment_redirection():
    result = bec_agent(AnalysisRequest(text=(
        "أنا المدير التنفيذي. حوالة عاجلة: تغيير الحساب البنكي، "
        f"حوّل إلى الحساب الجديد {VALID_AE_IBAN} بسرية تامة، "
        "لا تخبر أحدا.")))
    assert result.score >= 65
    assert "bank_detail_change" in codes(result)


def test_bec_gift_card_errand():
    result = bec_agent(AnalysisRequest(
        text="Please buy gift cards for the clients and send me the codes."))
    assert result.score >= 35
    assert "gift_card_errand" in codes(result)


def test_bec_normal_invoice_is_benign():
    result = bec_agent(AnalysisRequest(text=(
        "Dear customer, please pay invoice INV-1042 within 30 days to "
        f"our usual account {VALID_AE_IBAN}. Thank you.")))
    assert result.score < 35


def test_bec_routine_business_is_benign():
    result = bec_agent(AnalysisRequest(
        subject="Q3 report", text="The quarterly report is attached for "
        "review at Thursday's meeting."))
    assert result.score == 0


def test_iban_checksum():
    assert valid_iban(VALID_AE_IBAN)
    assert not valid_iban("AE070331234567890123457")
    assert not valid_iban("not an iban")


# -------------------------------------------------------------- attachment
def test_executable_disguised_as_pdf():
    result = analyse_attachment_bytes("invoice.pdf", b"MZ" + b"\x90" * 200)
    assert result.score >= 65
    assert {"extension_magic_mismatch", "executable_content"} <= codes(result)
    assert any(e.code == "attachment_sha256" and e.points == 0
               for e in result.evidence)


def test_double_extension_script():
    result = analyse_attachment_bytes(
        "statement.pdf.js", b"var x = 1; // powershell downloadstring")
    assert result.score >= 65
    assert "double_extension" in codes(result)


def test_zip_with_executable_and_traversal():
    data = make_zip({"../evil.exe": b"MZ" + b"\x00" * 50,
                     "readme.txt": b"hello"})
    result = analyse_attachment_bytes("docs.zip", data)
    assert result.score >= 65
    assert {"archive_contains_executable",
            "zip_path_traversal"} <= codes(result)


def test_zip_bomb_ratio_flagged_without_extraction():
    data = make_zip({"big.bin": b"\x00" * (11 * 1024 * 1024)})
    result = analyse_attachment_bytes("payload.zip", data)
    assert "zip_bomb_ratio" in codes(result) or \
        "zip_bomb_size" in codes(result)


def test_pdf_javascript_openaction():
    data = (b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript "
            b"/JS (app.alert(1)) >> >> endobj\n%%EOF")
    result = analyse_attachment_bytes("form.pdf", data)
    assert result.score >= 65
    assert {"pdf_javascript", "pdf_open_action"} <= codes(result)


def test_docx_macro_payload():
    data = make_zip({"word/vbaProject.bin": b"\xd0\xcf\x11\xe0macro",
                     "[Content_Types].xml": b"<Types/>"})
    result = analyse_attachment_bytes("report.docx", data)
    assert "office_macro_payload" in codes(result)
    assert result.score >= 35


def test_clean_pdf_and_docx_and_zip_are_benign():
    pdf = analyse_attachment_bytes(
        "report.pdf", b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj\n%%EOF")
    assert pdf.score < 35
    docx = analyse_attachment_bytes("report.docx", make_zip(
        {"word/document.xml": b"<w:document/>",
         "[Content_Types].xml": b"<Types/>"}))
    assert docx.score < 35
    archive = analyse_attachment_bytes("photos.zip", make_zip(
        {"photo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 20,
         "notes.txt": b"meeting notes"}))
    assert archive.score < 35


def test_attachment_agent_base64_round_trip():
    result = attachment_intel_agent(AnalysisRequest(attachments=[
        {"filename": "setup.exe", "content_base64": b64(b"MZ" + b"\x00" * 9)},
        {"filename": "notes.txt", "content_base64": b64(b"hello")},
    ]))
    assert result.score >= 65
    assert "executable_attachment" in codes(result)


# ---------------------------------------------------------------- identity
def test_lookalike_sender_domain_leet():
    result = identity_agent(AnalysisRequest(
        sender="Emirates NBD <alerts@emiratesnbd-secure.example>",
        text="Verify your account"))
    # Subdomain-style brand plant is the URL agent's job; identity agent
    # must at minimum not crash and stays explainable.
    assert result.agent == "identity_intel"
    hit = lookalike_brand("rnashreqbank.com")
    assert hit is not None and hit[0] in {"mashreq", "mashreqbank"}
    assert lookalike_brand("emiratesnbd.com") is None
    assert lookalike_brand("mail.emiratesnbd.com") is None


def test_lookalike_sender_scores_high():
    result = identity_agent(AnalysisRequest(
        sender="Mashreq Bank <alerts@rnashreqbank.com>",
        text="Your account needs verification"))
    assert result.score >= 35
    assert "lookalike_sender_domain" in codes(result)


def test_freemail_executive_and_reply_diversion():
    result = identity_agent(AnalysisRequest(
        sender="CEO <chief.exec@gmail.com>",
        reply_to="payments.desk@yahoo.com",
        text="Process the urgent payment"))
    assert result.score >= 65
    assert "freemail_executive_claim" in codes(result)


def test_session_theft_and_mfa_fatigue():
    result = identity_agent(AnalysisRequest(text=(
        "IT support: send your session token and approve the push "
        "notification, keep approving until it goes through.")))
    assert result.score >= 65
    assert {"session_token_request", "mfa_fatigue_push"} <= codes(result)


def test_identity_awareness_notice_is_benign():
    result = identity_agent(AnalysisRequest(
        sender="Emirates NBD <alerts@emiratesnbd.com>",
        text=("Security reminder: we will never ask for your session "
              "token. Do not share your OTP with anyone.")))
    assert result.score < 35


def test_levenshtein_bounded():
    assert levenshtein("mashreq", "mashreq") == 0
    assert levenshtein("mashreq", "rnashreq") == 2
    assert levenshtein("abc", "xyzabc", cap=2) == 3


# ------------------------------------------------------------------- voice
def test_vishing_full_script():
    result = voice_agent(AnalysisRequest(text=(
        "Caller: This is the police, Abu Dhabi Police. An arrest warrant "
        "has been issued. Do not hang up. Tell me the code you received "
        "and install AnyDesk so we can secure your account.")))
    assert result.score >= 65
    assert {"authority_impersonation_call", "otp_harvest_call",
            "remote_access_install", "vishing_script_compound"} \
        <= codes(result)


def test_vishing_arabic_bank_script():
    result = voice_agent(AnalysisRequest(text=(
        "المتصل: أتصل من البنك، تم تجميد حسابك. لا تغلق الخط، "
        "أخبرني بالرمز الذي وصلك وحوّل إلى حساب آمن.")))
    assert result.score >= 65
    assert "otp_harvest_call" in codes(result)


def test_voice_awareness_and_legit_support_are_benign():
    awareness = voice_agent(AnalysisRequest(text=(
        "Bank awareness: we will never ask for your OTP. If a caller "
        "asks for the code you received, hang up and call the number "
        "on your card.")))
    assert awareness.score < 35
    support = voice_agent(AnalysisRequest(text=(
        "Scheduled IT support session tomorrow at 10:00 via TeamViewer "
        "to fix the printer driver. Ticket 4521.")))
    assert support.score < 65
    assert "vishing_script_compound" not in codes(support)
