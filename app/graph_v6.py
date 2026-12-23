"""Threat-graph extension + campaign correlation v2 (v6).

Builds on :class:`app.threat_graph.ThreatGraph` (same SQLite tables)
and adds the node types and correlation the v4 graph lacked:

- ``certificate`` nodes keyed by TLS SHA-256 fingerprint when domain
  intel captured one (strong identity), otherwise by a hash of
  issuer + validity window + SAN set (weak identity, labelled as
  such in metadata — never presented as a fingerprint).
- ``issuer``, ``registrar`` and ``nameserver`` infrastructure nodes,
  SAN ``domain`` nodes (``cert_covers``), ``sender`` nodes distinct
  from generic ``email`` indicators.
- Campaign correlation v2: pairwise case scoring from shared
  infrastructure (certificate/IP/hash/phone/sender/domain/URL are
  strong; nameserver/registrar/issuer/brand+pattern are weak) plus a
  temporal-proximity bonus that only counts when some infrastructure
  evidence already links the pair. Every campaign carries scored,
  human-readable evidence lines.

Honesty rule (inherited): shared indicators link events for
investigation; they do not prove a shared attacker.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any, Iterable
from urllib.parse import urlparse

from .threat_graph import SHARED_INDICATOR_NOTE, ThreatGraph, node_id

NODE_TYPES = ("case", "event", "url", "domain", "ip", "email", "sender",
              "phone", "hash", "brand", "qr_payload", "pattern",
              "certificate", "issuer", "registrar", "nameserver",
              "campaign")

# Pairwise link weights. Strong infrastructure overlap dominates;
# weak signals only matter in combination. Temporal bonus is added
# separately and never links cases on its own.
LINK_WEIGHTS: dict[str, int] = {
    "certificate": 40,   # same TLS cert across domains is rare + telling
    "hash": 35,
    "url": 35,
    "domain": 30,
    "phone": 30,
    "ip": 25,
    "sender": 25,
    "email": 20,
    "nameserver": 12,
    "brand_pattern": 10,
    "registrar": 6,
    "issuer": 4,
}
DEFAULT_LINK_THRESHOLD = 30


def _parse_ts(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def certificate_identity(findings: dict) -> tuple[str, str] | None:
    """(node value, identity strength) for a domain-intel findings dict.

    Strong: real SHA-256 fingerprint of the DER certificate.
    Weak: hash of issuer/validity/SAN — groups look-alike certs but
    is not a fingerprint and is labelled accordingly.
    """
    fingerprint = str(findings.get("tls_fingerprint_sha256") or "").lower()
    if len(fingerprint) == 64 and all(c in "0123456789abcdef"
                                      for c in fingerprint):
        return fingerprint, "strong"
    issuer = findings.get("tls_issuer")
    if not issuer and not findings.get("tls_not_before"):
        return None
    material = "|".join([
        str(issuer or ""), str(findings.get("tls_not_before") or ""),
        str(findings.get("tls_not_after") or ""),
        ",".join(sorted(findings.get("tls_san") or [])),
    ])
    return "weak-" + hashlib.sha256(material.encode()).hexdigest(), "weak"


class GraphV6:
    """v6 operations over an existing :class:`ThreatGraph` store."""

    def __init__(self, graph: ThreatGraph):
        self.graph = graph

    # -- ingest ------------------------------------------------------------ #
    def _anchor(self, conn: sqlite3.Connection, case_id: int | None,
                when: str) -> str | None:
        if case_id is None:
            return None
        return self.graph._upsert_node(conn, "case", str(case_id), when)

    def ingest_domain_findings(self, findings: dict | Any,
                               case_id: int | None = None,
                               when: str | None = None) -> dict:
        """Add domain/IP/certificate/issuer/registrar/nameserver nodes
        from a ``DomainFindings`` object or its ``to_dict()`` form."""
        data = findings.to_dict() if hasattr(findings, "to_dict") \
            else dict(findings)
        when = when or datetime.now(UTC).isoformat()
        domain = str(data.get("domain") or "").lower().strip(".")
        created: list[str] = []

        def _write(conn: sqlite3.Connection) -> dict:
            anchor = self._anchor(conn, case_id, when)
            domain_id = None
            if domain:
                domain_id = self.graph._upsert_node(
                    conn, "domain", domain, when,
                    {"registrar": data.get("registrar"),
                     "domain_age_days": data.get("domain_age_days")})
                created.append(domain_id)
                if anchor:
                    self.graph._add_edge(conn, anchor, domain_id,
                                         "contains_domain", 0.9,
                                         "domain_intel", case_id, when)
            for ip in data.get("ips") or []:
                ip_id = self.graph._upsert_node(conn, "ip", str(ip), when)
                created.append(ip_id)
                if domain_id:
                    self.graph._add_edge(conn, domain_id, ip_id,
                                         "resolves_to", 0.95,
                                         "domain_intel:dns", case_id, when)
                if anchor:
                    self.graph._add_edge(conn, anchor, ip_id,
                                         "contains_ip", 0.9,
                                         "domain_intel", case_id, when)
            identity = certificate_identity(data)
            if identity and domain_id:
                cert_value, strength = identity
                metadata = {
                    "identity_strength": strength,
                    "issuer": data.get("tls_issuer"),
                    "not_before": data.get("tls_not_before"),
                    "not_after": data.get("tls_not_after"),
                    "san": list(data.get("tls_san") or []),
                    "self_signed": data.get("tls_self_signed"),
                }
                cert_id = self.graph._upsert_node(
                    conn, "certificate", cert_value, when, metadata)
                # _upsert_node keeps first metadata; refresh it so SAN /
                # issuer evidence stays current.
                conn.execute(
                    "UPDATE graph_nodes SET metadata=? WHERE id=?",
                    (json.dumps(metadata, ensure_ascii=False), cert_id))
                created.append(cert_id)
                self.graph._add_edge(conn, domain_id, cert_id,
                                     "presents_certificate", 0.95,
                                     "domain_intel:tls", case_id, when)
                if anchor:
                    self.graph._add_edge(conn, anchor, cert_id,
                                         "contains_certificate", 0.9,
                                         "domain_intel:tls", case_id, when)
                for san in data.get("tls_san") or []:
                    san_id = self.graph._upsert_node(
                        conn, "domain", str(san).lower().strip("*."),
                        when)
                    created.append(san_id)
                    self.graph._add_edge(conn, cert_id, san_id,
                                         "cert_covers", 0.95,
                                         "domain_intel:tls-san",
                                         case_id, when)
                if data.get("tls_issuer"):
                    issuer_id = self.graph._upsert_node(
                        conn, "issuer", str(data["tls_issuer"]), when)
                    created.append(issuer_id)
                    self.graph._add_edge(conn, cert_id, issuer_id,
                                         "issued_by", 0.9,
                                         "domain_intel:tls", case_id, when)
                    if anchor:
                        self.graph._add_edge(conn, anchor, issuer_id,
                                             "contains_issuer", 0.8,
                                             "domain_intel:tls",
                                             case_id, when)
            if domain_id and data.get("registrar"):
                reg_id = self.graph._upsert_node(
                    conn, "registrar", str(data["registrar"]), when)
                created.append(reg_id)
                self.graph._add_edge(conn, domain_id, reg_id,
                                     "registered_with", 0.85,
                                     "domain_intel:rdap", case_id, when)
                if anchor:
                    self.graph._add_edge(conn, anchor, reg_id,
                                         "contains_registrar", 0.8,
                                         "domain_intel:rdap", case_id, when)
            for ns in data.get("nameservers") or []:
                ns_id = self.graph._upsert_node(
                    conn, "nameserver", str(ns).lower().strip("."), when)
                created.append(ns_id)
                if domain_id:
                    self.graph._add_edge(conn, domain_id, ns_id,
                                         "uses_nameserver", 0.9,
                                         "domain_intel:rdap", case_id, when)
                if anchor:
                    self.graph._add_edge(conn, anchor, ns_id,
                                         "contains_nameserver", 0.8,
                                         "domain_intel:rdap", case_id, when)
            return {"domain": domain, "nodes": sorted(set(created)),
                    "certificate": (identity[0] if identity else None),
                    "certificate_identity": (identity[1] if identity
                                             else None)}

        return self.graph._run(_write)

    def ingest_sender(self, sender: str, case_id: int | None = None,
                      when: str | None = None) -> dict:
        """Sender node (envelope/header identity) + its domain."""
        when = when or datetime.now(UTC).isoformat()
        value = (sender or "").strip().lower()
        # Accept "Display Name <addr@host>" forms.
        if "<" in value and ">" in value:
            value = value.split("<", 1)[1].split(">", 1)[0].strip()
        created: list[str] = []

        def _write(conn: sqlite3.Connection) -> dict:
            anchor = self._anchor(conn, case_id, when)
            if not value:
                return {"sender": None, "nodes": []}
            sender_id = self.graph._upsert_node(conn, "sender", value, when)
            created.append(sender_id)
            if anchor:
                self.graph._add_edge(conn, anchor, sender_id, "sent_by",
                                     0.9, "email_headers", case_id, when)
            if "@" in value:
                host = value.rsplit("@", 1)[1].strip(".")
                if host:
                    domain_id = self.graph._upsert_node(
                        conn, "domain", host, when)
                    created.append(domain_id)
                    self.graph._add_edge(conn, sender_id, domain_id,
                                         "sender_domain", 0.95,
                                         "email_headers", case_id, when)
                    if anchor:
                        self.graph._add_edge(conn, anchor, domain_id,
                                             "contains_domain", 0.85,
                                             "email_headers", case_id, when)
            return {"sender": value, "nodes": sorted(set(created))}

        return self.graph._run(_write)

    def ingest_indicators(self, indicators: dict[str, Iterable[str]],
                          case_id: int | None = None,
                          when: str | None = None) -> dict:
        """Ensure phone/hash/url/domain/ip/email nodes exist for a case
        (the v4 event ingest covers these; this is the direct route)."""
        when = when or datetime.now(UTC).isoformat()
        relation = {"phone": "contains_phone", "hash": "contains_hash",
                    "url": "contains_url", "domain": "contains_domain",
                    "ip": "contains_ip", "email": "contains_email"}
        created: list[str] = []

        def _write(conn: sqlite3.Connection) -> dict:
            anchor = self._anchor(conn, case_id, when)
            for kind, values in (indicators or {}).items():
                if kind not in relation:
                    continue
                for raw in values or []:
                    value = str(raw).strip()
                    if kind == "url":
                        host = (urlparse(value).hostname or "").lower()
                        nid = self.graph._upsert_node(conn, "url", value,
                                                      when)
                        created.append(nid)
                        if anchor:
                            self.graph._add_edge(conn, anchor, nid,
                                                 relation[kind], 0.9,
                                                 "indicators", case_id, when)
                        if host:
                            did = self.graph._upsert_node(
                                conn, "domain", host, when)
                            created.append(did)
                            self.graph._add_edge(conn, nid, did,
                                                 "resolves_to", 0.95,
                                                 "indicators", case_id, when)
                            if anchor:
                                self.graph._add_edge(
                                    conn, anchor, did, "contains_domain",
                                    0.9, "indicators", case_id, when)
                    else:
                        nid = self.graph._upsert_node(
                            conn, kind, value.lower(), when)
                        created.append(nid)
                        if anchor:
                            self.graph._add_edge(conn, anchor, nid,
                                                 relation[kind], 0.9,
                                                 "indicators", case_id, when)
            return {"nodes": sorted(set(created))}

        return self.graph._run(_write)

    # -- campaign correlation v2 ------------------------------------------- #
    def _case_signals(self, conn: sqlite3.Connection) -> dict[int, dict]:
        rows = conn.execute(
            "SELECT e.case_id, e.created_at, n.type, n.value, n.metadata"
            " FROM graph_edges e JOIN graph_nodes n ON n.id = e.target_id"
            " WHERE e.case_id IS NOT NULL").fetchall()
        cases: dict[int, dict] = {}
        for row in rows:
            case = cases.setdefault(row["case_id"], {
                "signals": defaultdict(set), "times": [],
                "brand_pattern": set()})
            ts = _parse_ts(row["created_at"])
            if ts:
                case["times"].append(ts)
            ntype, value = row["type"], row["value"]
            if ntype in LINK_WEIGHTS:
                # Weak certificate identities count less than a real
                # fingerprint match.
                if ntype == "certificate" and value.startswith("weak-"):
                    case["signals"]["certificate_weak"].add(value)
                else:
                    case["signals"][ntype].add(value)
            elif ntype in ("brand", "pattern"):
                case["brand_pattern"].add(f"{ntype}:{value}")
        for case in cases.values():
            brands = [t for t in case["brand_pattern"]
                      if t.startswith("brand:")]
            patterns = [t for t in case["brand_pattern"]
                        if t.startswith("pattern:")]
            case["signals"]["brand_pattern"] = {
                f"{b}+{p}" for b in brands for p in patterns}
        return cases

    @staticmethod
    def _pair_score(a: dict, b: dict, window_hours: float) -> tuple[int, list[str]]:
        score = 0
        weak_score = 0
        evidence: list[str] = []
        weights = {**LINK_WEIGHTS, "certificate_weak": 15}
        weak_kinds = {"nameserver", "registrar", "issuer",
                      "brand_pattern", "certificate_weak"}
        for kind, weight in weights.items():
            shared = a["signals"].get(kind, set()) & \
                b["signals"].get(kind, set())
            for value in sorted(shared):
                label = ("certificate (weak identity)"
                         if kind == "certificate_weak" else kind)
                if kind in weak_kinds:
                    # Commodity infrastructure (same registrar/CA/NS
                    # provider) is common among unrelated sites: cap
                    # the total weak contribution below the link
                    # threshold so it can only corroborate, never link.
                    applied = max(0, min(weight, 15 - weak_score))
                    weak_score += applied
                    evidence.append(
                        f"shared {label} {value} (+{applied} weak, capped)")
                else:
                    score += weight
                    evidence.append(
                        f"shared {label} {value} (+{weight})")
        strong_score = score
        score += weak_score
        # Temporal bonus corroborates strong evidence only; weak
        # commodity overlap + timing must not form a campaign.
        if strong_score > 0 and a["times"] and b["times"]:
            delta_h = min(abs((ta - tb).total_seconds()) / 3600.0
                          for ta in a["times"] for tb in b["times"])
            if delta_h <= 1:
                bonus = 15
            elif delta_h <= 24:
                bonus = 10
            elif delta_h <= window_hours:
                bonus = 5
            else:
                bonus = 0
            if bonus:
                score += bonus
                evidence.append(
                    f"temporal proximity {delta_h:.1f}h apart (+{bonus})")
        return score, evidence

    def campaigns_v2(self, window_hours: float = 72.0,
                     min_score: int = DEFAULT_LINK_THRESHOLD,
                     min_cases: int = 2) -> list[dict]:
        """Scored campaign clusters with explainable evidence.

        Pairs scoring >= ``min_score`` are unioned; a campaign's score
        is the mean of its qualifying pair scores. Temporal proximity
        alone never links cases.
        """
        def _read(conn: sqlite3.Connection) -> list[dict]:
            cases = self._case_signals(conn)
            ids = sorted(cases)
            parent = {i: i for i in ids}

            def find(x: int) -> int:
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            pair_evidence: dict[tuple[int, int], tuple[int, list[str]]] = {}
            for i, a_id in enumerate(ids):
                for b_id in ids[i + 1:]:
                    score, evidence = self._pair_score(
                        cases[a_id], cases[b_id], window_hours)
                    if score >= min_score:
                        pair_evidence[(a_id, b_id)] = (score, evidence)
                        ra, rb = find(a_id), find(b_id)
                        if ra != rb:
                            parent[rb] = ra
            clusters: dict[int, list[int]] = defaultdict(list)
            for case_id in ids:
                clusters[find(case_id)].append(case_id)

            campaigns = []
            for members in clusters.values():
                if len(members) < max(2, int(min_cases)):
                    continue
                members.sort()
                member_set = set(members)
                pairs = [(pair, score, evidence)
                         for pair, (score, evidence) in pair_evidence.items()
                         if pair[0] in member_set and pair[1] in member_set]
                if not pairs:
                    continue
                times = [t for m in members for t in cases[m]["times"]]
                evidence_lines = sorted({
                    line for _pair, _s, lines in pairs for line in lines})
                campaigns.append({
                    "id": f"campaign-v2-{members[0]}-{members[-1]}",
                    "case_ids": members,
                    "case_count": len(members),
                    "score": round(sum(s for _p, s, _e in pairs)
                                   / len(pairs), 1),
                    "max_pair_score": max(s for _p, s, _e in pairs),
                    "evidence": evidence_lines,
                    "pairs": [{"cases": list(pair), "score": score,
                               "evidence": lines}
                              for pair, score, lines in sorted(pairs)],
                    "first_seen": (min(times).isoformat() if times else None),
                    "last_seen": (max(times).isoformat() if times else None),
                    "window_hours": window_hours,
                    "min_score": min_score,
                    "note": SHARED_INDICATOR_NOTE,
                })
            campaigns.sort(key=lambda c: (-c["score"], c["case_ids"]))
            return campaigns

        return self.graph._run(_read)


def campaign_separated_split(cases: list[dict], test_fraction: float = 0.3,
                             campaign_key: str = "campaign",
                             seed: str = "phishguard") -> dict:
    """Split labelled cases so no campaign appears in both partitions.

    Cases sharing a campaign tag (same lure family / infrastructure)
    are assigned as a whole group by a deterministic hash of the tag,
    which prevents near-duplicate lures leaking between train and
    test and inflating measured accuracy. Cases without a campaign
    tag form singleton groups keyed by their id.
    """
    groups: dict[str, list[dict]] = defaultdict(list)
    for case in cases:
        tag = str(case.get(campaign_key) or case.get("id") or "unknown")
        groups[tag].append(case)
    train, test = [], []
    for tag in sorted(groups):
        digest = hashlib.sha256(f"{seed}:{tag}".encode()).hexdigest()
        bucket = int(digest[:8], 16) / 0xFFFFFFFF
        (test if bucket < test_fraction else train).extend(groups[tag])
    train_tags = {str(c.get(campaign_key) or c.get("id")) for c in train}
    test_tags = {str(c.get(campaign_key) or c.get("id")) for c in test}
    return {"train": train, "test": test,
            "train_campaigns": sorted(train_tags),
            "test_campaigns": sorted(test_tags),
            "campaign_overlap": sorted(train_tags & test_tags)}
