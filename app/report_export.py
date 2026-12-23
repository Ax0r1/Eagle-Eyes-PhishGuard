"""Professional report export: HTML, STIX 2.1 and CSV.

SOC-ready outputs from an analysis report dict. Everything user-derived
is escaped; the HTML report is a single standalone file (inline CSS, no
external assets) that prints cleanly and carries bilingual
Arabic/English headings.
"""

from __future__ import annotations

import csv
import html
import io
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

_VERDICT_AR = {
    "phishing": "تصيّد احتيالي",
    "suspicious": "مشبوه",
    "benign": "سليم",
    "unknown": "غير معروف",
}
_ACTION_AR = {
    "allow": "السماح",
    "warn": "تحذير المستخدم",
    "quarantine": "الحجر",
    "report": "الإبلاغ",
}
_VERDICT_COLOUR = {
    "phishing": "#b42318",
    "suspicious": "#b54708",
    "benign": "#067647",
    "unknown": "#475467",
}


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _indicators(report: dict[str, Any]) -> dict[str, list[str]]:
    raw = report.get("indicators") or {}
    out: dict[str, list[str]] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            values = value if isinstance(value, list) else [value]
            cleaned = [str(v) for v in values if v not in (None, "")]
            if cleaned:
                out[str(key)] = cleaned
    # Derive domains from URLs when the backend did not supply them.
    if "urls" in out and "domains" not in out:
        domains = []
        for url in out["urls"]:
            host = urlparse(url if "://" in url else f"https://{url}").hostname
            if host and host not in domains:
                domains.append(host)
        if domains:
            out["domains"] = domains
    return out


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #
def render_html_report(report: dict[str, Any],
                       case: dict[str, Any] | None = None,
                       lang: str = "en") -> str:
    """Standalone print-ready bilingual HTML report."""
    rtl = lang == "ar"
    verdict = str(report.get("verdict", "unknown"))
    action = str(report.get("recommended_action", "warn"))
    score = report.get("score", 0)
    colour = _VERDICT_COLOUR.get(verdict, _VERDICT_COLOUR["unknown"])
    case = case or {}

    evidence_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('agent'))}</td>"
        f"<td><strong>{_e(item.get('title') or item.get('code'))}</strong>"
        f"<br><span class='detail'>{_e(item.get('detail'))}</span></td>"
        f"<td class='num'>+{_e(item.get('points', 0))}</td>"
        "</tr>"
        for item in report.get("evidence") or []
    ) or "<tr><td colspan='3'>No risk signals / لا مؤشرات خطر</td></tr>"

    agent_rows = "".join(
        "<tr>"
        f"<td>{_e(agent.get('agent'))}</td>"
        f"<td class='num'>{_e(agent.get('score', 0))} / 100</td>"
        f"<td class='num'>{_e(round(float(agent.get('confidence') or 0) * 100))}%</td>"
        f"<td>{_e('; '.join(agent.get('notes') or []))}</td>"
        "</tr>"
        for agent in report.get("agents") or []
    )

    opinion_rows = ""
    for opinion in report.get("llm_opinions") or []:
        if opinion.get("error"):
            body = f"<span class='detail'>{_e(opinion['error'])}</span>"
        else:
            reasons = "".join(
                f"<li>{_e(reason)}</li>"
                for reason in opinion.get("reasons") or [])
            body = (
                f"{_e(opinion.get('verdict'))} · {_e(opinion.get('score', 0))}"
                f" / 100<ul>{reasons}</ul>"
            )
        opinion_rows += (
            "<tr>"
            f"<td>{_e(opinion.get('provider'))}"
            f"<br><span class='detail'>{_e(opinion.get('model'))}</span></td>"
            f"<td>{body}</td></tr>"
        )
    if not opinion_rows:
        opinion_rows = (
            "<tr><td colspan='2'>Deterministic mode — no AI opinions / "
            "الوضع الحتمي — لا آراء ذكاء اصطناعي</td></tr>"
        )

    indicator_rows = "".join(
        f"<tr><td>{_e(key)}</td><td>"
        + "<br>".join(f"<code dir='ltr'>{_e(value)}</code>" for value in values)
        + "</td></tr>"
        for key, values in _indicators(report).items()
    ) or "<tr><td colspan='2'>—</td></tr>"

    case_line = ""
    if case.get("id") is not None:
        case_line = (
            f"<p class='meta'>Case / الحالة #{_e(case['id'])} · "
            f"{_e(case.get('created_at', ''))} · "
            f"{_e(case.get('input_kind', ''))}</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="{_e(lang)}" dir="{'rtl' if rtl else 'ltr'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Eagle-Eyes-PhishGuard Report / تقرير</title>
<style>
  body {{ font-family: system-ui, 'Segoe UI', Tahoma, sans-serif; margin: 2rem auto;
         max-width: 880px; padding: 0 1rem; color: #101828; line-height: 1.55; }}
  h1 {{ font-size: 1.4rem; margin-bottom: .2rem; }}
  h2 {{ font-size: 1.05rem; margin-top: 1.8rem; border-bottom: 2px solid #eaecf0;
        padding-bottom: .3rem; }}
  .meta {{ color: #475467; font-size: .9rem; }}
  .banner {{ background: {colour}; color: #fff; border-radius: 10px;
             padding: 1rem 1.25rem; display: flex; justify-content: space-between;
             align-items: center; gap: 1rem; flex-wrap: wrap; }}
  .banner .verdict {{ font-size: 1.6rem; font-weight: 700; text-transform: capitalize; }}
  .banner .score {{ font-size: 1.6rem; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: .6rem; }}
  th, td {{ text-align: start; padding: .45rem .6rem; border-bottom: 1px solid #eaecf0;
            vertical-align: top; }}
  th {{ color: #475467; font-size: .85rem; }}
  .num {{ text-align: end; white-space: nowrap; font-variant-numeric: tabular-nums; }}
  .detail {{ color: #475467; font-size: .9em; }}
  code {{ word-break: break-all; }}
  .method {{ background: #f9fafb; border: 1px solid #eaecf0; border-radius: 8px;
             padding: .8rem 1rem; font-size: .92rem; }}
  @media print {{ body {{ margin: 0; }} .banner {{ -webkit-print-color-adjust: exact;
             print-color-adjust: exact; }} }}
</style>
</head>
<body>
<h1>Eagle-Eyes-PhishGuard — Analysis Report / <span lang="ar">تقرير التحليل</span></h1>
<p class="meta">Generated / أُنشئ في {_e(_now())} · LLM mode / وضع النماذج:
{_e(report.get('llm_mode', 'off'))}</p>
{case_line}

<div class="banner">
  <div>
    <div class="verdict">{_e(verdict)} · <span lang="ar">{_e(_VERDICT_AR.get(verdict, ''))}</span></div>
    <div>Recommended action / الإجراء الموصى به:
      <strong>{_e(action)} · {_e(_ACTION_AR.get(action, ''))}</strong>
      · Confidence / الثقة:
      {_e(round(float(report.get('confidence') or 0) * 100))}%</div>
  </div>
  <div class="score">{_e(score)} / 100</div>
</div>

<p>{_e(report.get('summary'))}</p>

<h2>Evidence / <span lang="ar">الأدلة</span></h2>
<table>
  <thead><tr><th>Agent / الوكيل</th><th>Signal / المؤشر</th>
  <th class="num">Points / النقاط</th></tr></thead>
  <tbody>{evidence_rows}</tbody>
</table>

<h2>Per-agent breakdown / <span lang="ar">تفصيل كل وكيل</span></h2>
<table>
  <thead><tr><th>Agent / الوكيل</th><th class="num">Score / الدرجة</th>
  <th class="num">Confidence / الثقة</th><th>Notes / ملاحظات</th></tr></thead>
  <tbody>{agent_rows}</tbody>
</table>

<h2>AI analyst opinions / <span lang="ar">آراء محلّلي الذكاء الاصطناعي</span></h2>
<table><tbody>{opinion_rows}</tbody></table>

<h2>Indicators / <span lang="ar">المؤشرات</span></h2>
<table><tbody>{indicator_rows}</tbody></table>

<h2>Methodology / <span lang="ar">المنهجية</span></h2>
<div class="method">
  Deterministic defensive agents score explainable signals (URL/domain,
  email authentication, content and brand, attachments, job-scam and
  domain intelligence); optional OpenAI/Claude analysts add an independent
  opinion over redacted evidence only and never decide alone. Suspicious
  content is inspected, never fetched, executed or submitted.
  <br><span lang="ar">وكلاء دفاعيون حتميون يقيّمون مؤشرات قابلة للتفسير،
  ومحلّلو الذكاء الاصطناعي يضيفون رأياً مستقلاً على أدلة منقّحة فقط ولا
  يقرّرون وحدهم أبداً. يُفحص المحتوى المشبوه ولا يُجلب أو يُنفَّذ أبداً.</span>
</div>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# STIX 2.1 bundle
# --------------------------------------------------------------------------- #
def _stix_id(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"


def _pattern_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def stix_bundle(report: dict[str, Any],
                case: dict[str, Any] | None = None) -> dict[str, Any]:
    """STIX 2.1 bundle with indicator objects for URLs and domains."""
    case = case or {}
    created = case.get("created_at") or datetime.now(UTC).isoformat()
    verdict = str(report.get("verdict", "unknown"))
    seed_base = f"phishguard-case-{case.get('id', 'adhoc')}-{created}"
    objects: list[dict[str, Any]] = []

    identity_id = _stix_id("identity", "eagle-eyes-phishguard")
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": created,
        "modified": created,
        "name": "Eagle-Eyes-PhishGuard",
        "identity_class": "system",
    })

    indicators = _indicators(report)
    indicator_ids: list[str] = []
    for url in indicators.get("urls", []):
        object_id = _stix_id("indicator", f"{seed_base}-url-{url}")
        indicator_ids.append(object_id)
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": object_id,
            "created": created,
            "modified": created,
            "created_by_ref": identity_id,
            "name": f"Suspicious URL ({verdict}, score {report.get('score', 0)})",
            "description": str(report.get("summary", "")),
            "indicator_types": ["malicious-activity"],
            "pattern": f"[url:value = '{_pattern_escape(url)}']",
            "pattern_type": "stix",
            "valid_from": created,
            "labels": ["phishing", verdict],
        })
    for domain in indicators.get("domains", []):
        object_id = _stix_id("indicator", f"{seed_base}-domain-{domain}")
        indicator_ids.append(object_id)
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": object_id,
            "created": created,
            "modified": created,
            "created_by_ref": identity_id,
            "name": f"Suspicious domain ({verdict}, score {report.get('score', 0)})",
            "description": str(report.get("summary", "")),
            "indicator_types": ["malicious-activity"],
            "pattern": f"[domain-name:value = '{_pattern_escape(domain)}']",
            "pattern_type": "stix",
            "valid_from": created,
            "labels": ["phishing", verdict],
        })

    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": _stix_id("report", seed_base),
        "created": created,
        "modified": created,
        "created_by_ref": identity_id,
        "name": f"Eagle-Eyes-PhishGuard case {case.get('id', '')} — {verdict}",
        "description": str(report.get("summary", "")),
        "published": created,
        "object_refs": indicator_ids or [identity_id],
        "labels": ["phishing", verdict],
    })

    return {
        "type": "bundle",
        "id": _stix_id("bundle", seed_base),
        "objects": objects,
    }


# --------------------------------------------------------------------------- #
# CSV evidence
# --------------------------------------------------------------------------- #
def evidence_csv(report: dict[str, Any]) -> str:
    """Evidence rows as CSV for SOC ticketing / spreadsheet triage."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["agent", "code", "title", "detail", "points",
                     "verdict", "score", "recommended_action"])
    for item in report.get("evidence") or []:
        writer.writerow([
            item.get("agent", ""), item.get("code", ""),
            item.get("title", ""), item.get("detail", ""),
            item.get("points", 0), report.get("verdict", ""),
            report.get("score", ""), report.get("recommended_action", ""),
        ])
    return buffer.getvalue()
