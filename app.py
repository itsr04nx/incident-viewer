#!/usr/bin/env python3
"""homelab-incident-viewer: RunUI Incident & Alert Explorer Control Plane.

Reads structured incident markdown files under /home/ubuntu/Memory/incidents/
plus the canonical /home/ubuntu/Memory/incidents.md index, enriches owners and
logged-in operators with LLDAP profile photos/avatars and dynamic LDAP `role`
attributes, correlates live Paperclip tickets and homelab-alert-ingest state,
and lets administrators log addenda or update incident status cleanly.
"""

from __future__ import annotations

import datetime
import html
import json
import logging
import os
import re
import shutil
import sqlite3
import struct
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, "/usr/local/lib")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("homelab-incident-viewer")

HOST = os.getenv("INCIDENT_VIEWER_BIND", "0.0.0.0")
PORT = int(os.getenv("INCIDENT_VIEWER_PORT", "17176"))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DIST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")  # Vite build; served when present, legacy static/ is fallback/rollback
MEMORY_DIR = os.getenv("MEMORY_DIR", "/home/ubuntu/Memory")
INCIDENTS_DIR = os.path.join(MEMORY_DIR, "incidents")
INDEX_FILE = os.path.join(MEMORY_DIR, "incidents.md")
ALERTS_DB = os.getenv("ALERTS_DB_PATH", "/var/lib/homelab-alert-ingest/alerts.db")
LLDAP_DB_PATH = os.getenv("LLDAP_DB_PATH", "/home/ubuntu/Workspace/authelia/data/lldap/users.db")
PORTAL_ICONS_DIR = os.getenv("PORTAL_ICONS_DIR", "/home/ubuntu/Workspace/authelia/nginx/portal/icons")
TRUSTED_PEERS = {"127.0.0.1", "::1", "172.18.0.4", "172.30.0.2", "172.18.0.1", "172.30.0.1"}

FAVICON_SVG = open(os.path.join(STATIC_DIR, "incidents.svg"), "r", encoding="utf-8").read()

BUILTIN_ICONS = {
    "incidents.svg": FAVICON_SVG,
    "jobs.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#0f766e"/><circle cx="32" cy="32" r="18" stroke="#fff" stroke-width="4"/><polyline points="32 21 32 32 40 36" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>""",
    "ai-gateway.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#2563eb"/><path d="M32 14l15 8.5v17L32 48l-15-8.5v-17L32 14z" stroke="#fff" stroke-width="3.5" fill="rgba(255,255,255,0.12)"/><circle cx="32" cy="31" r="6" fill="#fff"/></svg>""",
    "db.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#2563eb"/><ellipse cx="32" cy="19" rx="17" ry="6.5" fill="#fff"/><path d="M15 19v10c0 3.6 7.6 6.5 17 6.5s17-2.9 17-6.5V19" stroke="#fff" stroke-width="3.2"/><path d="M15 29v10c0 3.6 7.6 6.5 17 6.5s17-2.9 17-6.5V29" stroke="#dbeafe" stroke-width="3.2"/></svg>""",
}

PAPERCLIP_CACHE: Dict[str, Any] = {"ts": 0.0, "issues": {}, "agents": {}}
DIRECTORY_CACHE: Dict[str, Any] = {"ts": 0.0, "users": [], "by_key": {}}


def _decode_lldap_attr(raw: Any) -> bytes:
    if raw is None:
        return b""
    b = bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8")
    if len(b) >= 8:
        ln = struct.unpack("<Q", b[:8])[0]
        if 0 <= ln <= len(b) - 8:
            return b[8:8 + ln]
    return b


def load_lldap_directory(force: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    now = time.time()
    if not force and (now - DIRECTORY_CACHE["ts"]) < 60 and DIRECTORY_CACHE["users"]:
        return DIRECTORY_CACHE["users"], DIRECTORY_CACHE["by_key"]

    users: List[Dict[str, Any]] = []
    by_key: Dict[str, Dict[str, Any]] = {}
    if not os.path.isfile(LLDAP_DB_PATH):
        return users, by_key

    try:
        conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=2.0)
        rows = conn.execute("SELECT user_id, email, display_name FROM users ORDER BY user_id").fetchall()
        for uid, email, disp in rows:
            attrs: Dict[str, str] = {}
            has_avatar = False
            for aname, aval in conn.execute(
                "SELECT user_attribute_name, user_attribute_value FROM user_attributes WHERE user_attribute_user_id=?",
                (uid,),
            ):
                dec = _decode_lldap_attr(aval)
                if aname == "avatar":
                    has_avatar = len(dec) > 0
                else:
                    attrs[aname] = dec.decode("utf-8", errors="ignore").strip()

            grp_rows = conn.execute(
                """
                SELECT g.display_name
                FROM memberships m
                JOIN groups g ON g.group_id = m.group_id
                WHERE m.user_id = ?
                ORDER BY (SELECT count(*) FROM memberships m2 WHERE m2.group_id = g.group_id) ASC, g.group_id ASC
                """,
                (uid,),
            ).fetchall()
            groups = [r[0] for r in grp_rows]
            specific = [g for g in groups if not g.startswith("lldap_") and g != "users"]
            fn = attrs.get("first_name", "").strip()
            ln = attrs.get("last_name", "").strip()
            full_name = f"{fn} {ln}".strip() or (disp or uid)
            persona = attrs.get("persona", "").strip()
            role = attrs.get("role", "").strip()
            if not role and persona:
                role = persona.split("—")[0].split(" - ")[0].strip()
            if not role:
                src = specific or groups
                role = " · ".join(src[:3]) if src else "Member"

            is_agent = ("admins" not in groups) and (("agents" in groups) or ("service-accounts" in groups) or uid.endswith("-agent") or uid.startswith("svc-") or (uid in ("ceo", "hr", "itguy", "george")))
            entry = {
                "user": uid,
                "first_name": fn,
                "last_name": ln,
                "full_name": full_name,
                "display_name": disp or full_name,
                "email": email or f"{uid}@rohan.run.place",
                "role": role,
                "persona": persona,
                "groups": groups,
                "is_agent": is_agent,
                "has_avatar": has_avatar,
                "avatar_url": f"/api/avatar/{urllib.parse.quote(uid)}",
            }
            users.append(entry)
            keys = {
                uid.lower(),
                full_name.lower(),
                (disp or "").lower(),
                (email or "").lower(),
                (email or "").split("@", 1)[0].lower(),
            }
            for k in keys:
                if k:
                    by_key[k] = entry

        # Helpful alias mappings for historical incident ownership strings
        alias_map = {
            "michael o'connor (it)": "michael-o-connor",
            "michael o'connor": "michael-o-connor",
            "michael": "michael-o-connor",
            "it admin agent": "it-admin-agent",
            "elizabeth sinclair": "elizabeth-sinclair",
            "jennifer walters": "jennifer-walters",
            "user onboarding agent": "user-onboarding-agent",
            "infra maintenance agent": "infra-maintenance-agent",
            "it operations agent": "it-operations-agent",
            "richard henderson": "itguy",
            "patricia chambers": "hr",
            "charles montgomery": "ceo",
            "rohan pawar": "rohan",
            "rohan": "rohan",
            "infra / human": "rohan",
            "infrastructure engineering / human operator": "rohan",
            "administrator": "admin",
        }
        for alias, target_uid in alias_map.items():
            if target_uid in by_key:
                by_key[alias] = by_key[target_uid]
            else:
                # Match by full_name if user_id is UUID/renamed
                for u in users:
                    if u["full_name"].lower().startswith(alias.split("(")[0].strip()):
                        by_key[alias] = u
                        break
        conn.close()
    except Exception as exc:
        log.warning("LLDAP directory read failed: %s", exc)

    DIRECTORY_CACHE["ts"] = now
    DIRECTORY_CACHE["users"] = users
    DIRECTORY_CACHE["by_key"] = by_key
    return users, by_key


def resolve_person(raw_name: str, fallback_role: str = "Responder") -> Dict[str, Any]:
    _, by_key = load_lldap_directory()
    clean = re.sub(r"\s*\([^)]*\)\s*", " ", raw_name or "").strip()
    cands = [
        (raw_name or "").strip().lower(),
        clean.lower(),
        clean.lower().replace(" ", "-"),
    ]
    for c in cands:
        if c and c in by_key:
            u = by_key[c]
            return {
                "user": u["user"],
                "full_name": u["full_name"],
                "email": u["email"],
                "role": u["role"],
                "persona": u.get("persona", ""),
                "is_agent": u.get("is_agent", False),
                "has_avatar": u.get("has_avatar", False),
                "avatar_url": u["avatar_url"],
            }
    # Partial prefix match
    low_clean = clean.lower()
    if low_clean:
        for k, u in by_key.items():
            if low_clean in k or k in low_clean:
                return {
                    "user": u["user"],
                    "full_name": u["full_name"],
                    "email": u["email"],
                    "role": u["role"],
                    "persona": u.get("persona", ""),
                    "is_agent": u.get("is_agent", False),
                    "has_avatar": u.get("has_avatar", False),
                    "avatar_url": u["avatar_url"],
                }
    label = (raw_name or "Unassigned").strip() or "Unassigned"
    slug = re.sub(r"[^a-z0-9_-]+", "-", label.lower()).strip("-") or "system"
    return {
        "user": slug,
        "full_name": label,
        "email": "",
        "role": fallback_role,
        "persona": "",
        "is_agent": False,
        "has_avatar": False,
        "avatar_url": f"/api/avatar/virtual:{urllib.parse.quote(label)}",
    }


def get_lldap_user_profile(user_id: str, hdr_groups: List[str], hdr_name: str = "", hdr_email: str = "") -> Dict[str, Any]:
    _, by_key = load_lldap_directory()
    if user_id != "local-admin" and user_id.lower() in by_key:
        u = dict(by_key[user_id.lower()])
        return u
    return {
        "user": user_id,
        "first_name": "",
        "last_name": "",
        "full_name": hdr_name or user_id,
        "email": hdr_email or f"{user_id}@rohan.run.place",
        "persona": "",
        "role": " · ".join(hdr_groups) if hdr_groups else "Administrator",
        "groups": hdr_groups,
        "has_avatar": False,
        "avatar_url": f"/api/avatar/virtual:{urllib.parse.quote(hdr_name or user_id)}",
    }


def _initials_svg(label: str) -> bytes:
    parts = [p for p in re.split(r"[\s._-]+", label.strip()) if p]
    initials = "".join(p[0].upper() for p in parts[:2]) or "RR"
    palette = ("#2563eb", "#0f766e", "#7c3aed", "#b45309", "#dc2626", "#0369a1")
    bg = palette[sum(ord(ch) for ch in label) % len(palette)]
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        f'<rect width="64" height="64" rx="32" fill="{bg}"/>'
        f'<text x="32" y="39" text-anchor="middle" font-family="Inter,system-ui,sans-serif" '
        f'font-size="24" font-weight="700" fill="#ffffff">{html.escape(initials)}</text></svg>'
    )
    return svg.encode("utf-8")


def get_avatar_bytes(uid: str) -> Tuple[bytes, str]:
    clean_uid = uid[len("virtual:"):] if uid.startswith("virtual:") else uid
    if not uid.startswith("virtual:") and uid != "local-admin" and os.path.isfile(LLDAP_DB_PATH):
        try:
            conn = sqlite3.connect(f"file:{LLDAP_DB_PATH}?mode=ro", uri=True, timeout=2.0)
            row = conn.execute(
                "SELECT user_attribute_value FROM user_attributes WHERE user_attribute_user_id=? AND user_attribute_name='avatar'",
                (clean_uid,),
            ).fetchone()
            conn.close()
            if row and row[0]:
                raw = _decode_lldap_attr(row[0])
                if raw:
                    if raw.startswith(b"\x89PNG"):
                        return raw, "image/png"
                    if raw.lstrip().startswith(b"<svg"):
                        return raw, "image/svg+xml"
                    return raw, "image/jpeg"
        except Exception:
            pass
    return _initials_svg(clean_uid), "image/svg+xml"


def get_paperclip_cache() -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    now = time.time()
    if (now - PAPERCLIP_CACHE["ts"]) < 30 and PAPERCLIP_CACHE["issues"]:
        return PAPERCLIP_CACHE["issues"], PAPERCLIP_CACHE["agents"]
    try:
        import firm_mail_lib as fml  # noqa: E402
        cfg = fml.load_config()
        cid = cfg["company_id"]
        agents_raw = fml.paperclip_api(cfg, "GET", f"/api/companies/{cid}/agents")
        issues_raw = fml.paperclip_api(cfg, "GET", f"/api/companies/{cid}/issues")
        agents_by_id = {a["id"]: a for a in agents_raw}
        issues_by_ident = {}
        for iss in issues_raw:
            ident = (iss.get("identifier") or "").upper()
            if ident:
                ag = agents_by_id.get(iss.get("assigneeAgentId") or "", {})
                issues_by_ident[ident] = {
                    "identifier": ident,
                    "title": iss.get("title") or "",
                    "status": iss.get("status") or "",
                    "priority": iss.get("priority") or "",
                    "assignee_name": ag.get("name") or "",
                    "assignee": resolve_person(ag.get("name") or "", fallback_role="Paperclip Agent") if ag.get("name") else None,
                    "url": f"https://paperclip.rohan.run.place/ROH/issues/{ident}",
                }
        PAPERCLIP_CACHE["ts"] = now
        PAPERCLIP_CACHE["issues"] = issues_by_ident
        PAPERCLIP_CACHE["agents"] = agents_by_id
    except Exception as exc:
        log.debug("Paperclip cache refresh skipped: %s", exc)
    return PAPERCLIP_CACHE["issues"], PAPERCLIP_CACHE["agents"]


def normalize_severity(raw: str) -> str:
    s = (raw or "").upper()
    if "SEV-1" in s or "CRITICAL" in s or "HIGH" in s:
        return "SEV-1"
    if "SEV-3" in s or "MINOR" in s or "LOW" in s or "WARNING" in s:
        return "SEV-3"
    if "SEV-4" in s or "INFO" in s:
        return "SEV-4"
    return "SEV-2"


def normalize_status(raw: str) -> str:
    s = (raw or "").lower()
    if "resolved" in s or "closed" in s or "fixed" in s or "hardened" in s:
        return "resolved"
    if "escalat" in s:
        return "escalated"
    if "mitigat" in s:
        return "mitigated"
    if "monitor" in s:
        return "monitoring"
    return "investigating"


def _extract_section(md: str, name: str) -> str:
    m = re.search(rf"(?im)^#{{2,4}}\s+{re.escape(name)}\b[^\n]*\n(.*?)(?=^#{{1,4}}\s+|\Z)", md, re.DOTALL | re.MULTILINE)
    if not m:
        return ""
    return m.group(1).strip()


def parse_incident_file(fpath: str, issues_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    fname = os.path.basename(fpath)
    slug = fname[:-3] if fname.endswith(".md") else fname
    raw = open(fpath, "r", encoding="utf-8", errors="replace").read()
    stat = os.stat(fpath)

    # First H1 heading
    h1_m = re.search(r"(?m)^#\s+(.+)$", raw)
    h1 = h1_m.group(1).strip() if h1_m else slug
    title = re.sub(r"^INC-\d{4}-\d{2}-\d{2}-\d+\s*[—–-]\s*", "", h1).strip() or h1

    id_m = re.search(r"\b(INC-\d{4}-\d{2}-\d{2}-\d+)\b", h1, re.I) or re.search(r"\b(INC-\d{4}-\d{2}-\d{2}-\d+)\b", fname, re.I)
    inc_id = id_m.group(1).upper() if id_m else slug.upper()

    def meta_field(key: str) -> str:
        m = re.search(rf"(?im)^[-*]?\s*\*\*{key}\*\*:\s*([^\n]+)", raw)
        return m.group(1).strip() if m else ""

    status_raw = meta_field("Status") or "Unknown"
    sev_raw = meta_field("Severity") or "SEV-2"
    detected = meta_field("Detected") or "—"
    resolved = meta_field("Resolved") or "—"
    owner_raw = meta_field("Owner") or "IT Admin Agent"
    reporter_raw = meta_field("Reporter")

    issue_refs = []
    seen_iss = set()
    for m in re.finditer(r"\b(ROH-\d+)\b", raw):
        ident = m.group(1).upper()
        if ident not in seen_iss:
            seen_iss.add(ident)
            pc = issues_map.get(ident)
            issue_refs.append(pc or {"identifier": ident, "url": f"https://paperclip.rohan.run.place/ROH/issues/{ident}", "status": "", "title": ""})

    summary = _extract_section(raw, "Summary")
    impact = _extract_section(raw, "Impact")
    evidence = _extract_section(raw, "Evidence")
    root_cause = _extract_section(raw, "Root cause")
    remediation = _extract_section(raw, "Remediation")
    addenda = re.findall(r"(?m)^#{3,4}\s+(Addendum[^\n]+|UPDATE[^\n]+)$", raw, re.I)

    first_summary_line = ""
    if summary:
        first_summary_line = re.sub(r"\s+", " ", re.sub(r"[`*_#>]", "", summary)).strip()[:220]

    owner_person = resolve_person(owner_raw, fallback_role="Incident Owner")
    reporter_person = resolve_person(reporter_raw, fallback_role="Reporter") if reporter_raw else None

    return {
        "slug": slug,
        "filename": fname,
        "id": inc_id,
        "title": title,
        "h1": h1,
        "severity": normalize_severity(sev_raw),
        "severity_raw": sev_raw,
        "status": normalize_status(status_raw),
        "status_raw": status_raw,
        "detected": detected,
        "resolved": resolved,
        "owner_raw": owner_raw,
        "owner": owner_person,
        "reporter": reporter_person,
        "issues": issue_refs,
        "primary_issue": issue_refs[0]["identifier"] if issue_refs else "",
        "summary": summary,
        "summary_preview": first_summary_line,
        "impact": impact,
        "evidence": evidence,
        "root_cause": root_cause,
        "remediation": remediation,
        "addenda_count": len(addenda),
        "size_bytes": stat.st_size,
        "mtime": stat.st_mtime,
        "is_drill": bool(re.search(r"\bdrill\b|custom_sender_drill|netdata_pipeline_drill", raw, re.I)),
        "docs_url": f"https://internal.rohan.run.place/docs?path=incidents/{urllib.parse.quote(fname)}",
        "raw_markdown": raw,
    }


def list_all_incidents() -> Dict[str, Any]:
    issues_map, _ = get_paperclip_cache()
    items: List[Dict[str, Any]] = []
    if os.path.isdir(INCIDENTS_DIR):
        files = sorted(
            [os.path.join(INCIDENTS_DIR, f) for f in os.listdir(INCIDENTS_DIR) if f.endswith(".md") and not f.startswith(".")],
            reverse=True,
        )
        for fp in files:
            try:
                items.append(parse_incident_file(fp, issues_map))
            except Exception as exc:
                log.warning("Failed parsing %s: %s", fp, exc)

    # Sort newest incident ID first (detected / ID descending)
    items.sort(key=lambda x: (x["id"], x["slug"]), reverse=True)
    index_bytes = os.path.getsize(INDEX_FILE) if os.path.isfile(INDEX_FILE) else 0
    archive_bytes = sum(x["size_bytes"] for x in items)

    sev_counts = {"SEV-1": 0, "SEV-2": 0, "SEV-3": 0, "SEV-4": 0}
    status_counts = {"resolved": 0, "open": 0, "monitoring": 0, "escalated": 0, "investigating": 0}
    for it in items:
        sev_counts[it["severity"]] = sev_counts.get(it["severity"], 0) + 1
        st = it["status"]
        status_counts[st] = status_counts.get(st, 0) + 1
        if st != "resolved":
            status_counts["open"] += 1

    return {
        "incidents": [{k: v for k, v in it.items() if k != "raw_markdown"} for it in items],
        "stats": {
            "total": len(items),
            "resolved": status_counts["resolved"],
            "open": status_counts["open"],
            "by_severity": sev_counts,
            "index_bytes": index_bytes,
            "archive_bytes": archive_bytes,
        },
    }


def read_alerts_ingest() -> Dict[str, Any]:
    if not os.path.isfile(ALERTS_DB):
        return {"alerts": [], "events": [], "stats": {"tracked": 0, "events": 0}}
    try:
        conn = sqlite3.connect(f"file:{ALERTS_DB}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY last_event_at DESC LIMIT 80").fetchall()]
        events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 120").fetchall()]
        conn.close()
        return {
            "alerts": alerts,
            "events": events,
            "stats": {
                "tracked": len(alerts),
                "events": len(events),
            },
        }
    except Exception as exc:
        log.warning("Read alerts.db failed: %s", exc)
        return {"alerts": [], "events": [], "stats": {"tracked": 0, "events": 0}}


def _next_incident_id_today() -> str:
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    prefix = f"INC-{today}-"
    max_n = 0
    if os.path.isdir(INCIDENTS_DIR):
        for fn in os.listdir(INCIDENTS_DIR):
            m = re.match(rf"^{re.escape(prefix)}(\d+)", fn)
            if m:
                max_n = max(max_n, int(m.group(1)))
    return f"{prefix}{max_n + 1:02d}"


def _upsert_index_row(inc_id: str, fname: str, title: str, ticket: str, detected: str, status: str, sev: str, owner: str, size_bytes: int) -> None:
    if not os.path.isfile(INDEX_FILE):
        return
    txt = open(INDEX_FILE, "r", encoding="utf-8").read()
    lines = txt.splitlines()
    kb = f"{size_bytes/1024:.1f} KB"
    row_str = f"| [{inc_id}](/docs?path=incidents/{fname}) | {title.replace('|', '/')[:78]} | {ticket or '—'} | {detected} | {status.replace('|', '/')[:28]} | {sev} | {owner} | {kb} |"
    replaced = False
    for idx, ln in enumerate(lines):
        if f"incidents/{fname})" in ln or f"[{inc_id}]" in ln:
            lines[idx] = row_str
            replaced = True
            break
    if not replaced:
        for idx, ln in enumerate(lines):
            if ln.startswith("|---"):
                lines.insert(idx + 1, row_str)
                replaced = True
                break
    if not replaced:
        lines.append(row_str)
    with open(INDEX_FILE, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    try:
        shutil.chown(INDEX_FILE, user="paperclip", group="paperclip")
        os.chmod(INDEX_FILE, 0o664)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "homelab-incident-viewer/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        log.info("%s - %s", self.address_string(), fmt % args)

    def _actor(self) -> Tuple[str, List[str]]:
        peer = self.client_address[0] if self.client_address else ""
        if peer in TRUSTED_PEERS or peer.startswith("172.18.") or peer.startswith("172.30."):
            user = (self.headers.get("Remote-User") or "").strip()
            groups_raw = self.headers.get("Remote-Groups") or ""
            groups = [g.strip().lower() for g in groups_raw.split(",") if g.strip()]
            if user:
                return user, groups
        return "local-admin", ["admins"]

    def _check_access(self, require_admin: bool = False) -> Optional[Tuple[str, List[str]]]:
        user, groups = self._actor()
        if user == "local-admin":
            return user, groups
        allowed_read = {"admins", "internal", "apps-all", "service-accounts", "agents"}
        if require_admin and "admins" not in groups:
            self._send_json(403, {"error": "Admins only: write operations require 'admins' group"})
            return None
        if not (set(groups) & allowed_read):
            self._send_json(403, {"error": "Forbidden"})
            return None
        return user, groups

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def _send_bytes(self, code: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj: Any) -> None:
        self._send_bytes(code, json.dumps(obj, default=str).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/health", "/api/health"):
            count = 0
            if os.path.isdir(INCIDENTS_DIR):
                count = sum(1 for f in os.listdir(INCIDENTS_DIR) if f.endswith(".md") and not f.startswith("."))
            self._send_json(200, {"status": "ok", "service": "homelab-incident-viewer", "incidents": count})
            return

        if path in ("/favicon.svg", "/favicon.ico"):
            self._send_bytes(200, FAVICON_SVG.encode("utf-8"), "image/svg+xml", {"Cache-Control": "public, max-age=86400"})
            return

        if path.startswith("/icons/"):
            fname = os.path.basename(urllib.parse.unquote(path[len("/icons/"):]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", fname):
                self._send_json(404, {"error": "Invalid icon"})
                return
            ext = os.path.splitext(fname)[1].lower()
            ctype = {".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}.get(ext, "application/octet-stream")
            disk_fp = os.path.join(PORTAL_ICONS_DIR, fname)
            if os.path.isfile(disk_fp):
                self._send_bytes(200, open(disk_fp, "rb").read(), ctype, {"Cache-Control": "public, max-age=3600"})
                return
            if fname in BUILTIN_ICONS:
                self._send_bytes(200, BUILTIN_ICONS[fname].encode("utf-8"), "image/svg+xml", {"Cache-Control": "public, max-age=3600"})
                return
            self._send_bytes(200, FAVICON_SVG.encode("utf-8"), "image/svg+xml")
            return

        if path == "/":
            dist_idx = os.path.join(DIST_DIR, "index.html")
            idx = dist_idx if os.path.isfile(dist_idx) else os.path.join(STATIC_DIR, "index.html")
            self._send_bytes(200, open(idx, "rb").read(), "text/html; charset=utf-8")
            return

        if path.startswith("/assets/"):
            fname = os.path.basename(urllib.parse.unquote(path[len("/assets/"):]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", fname):
                self._send_json(404, {"error": "Invalid asset"})
                return
            fpath = os.path.join(DIST_DIR, "assets", fname)
            if not os.path.isfile(fpath):
                self._send_json(404, {"error": "Asset not found"})
                return
            ctype = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}.get(os.path.splitext(fname)[1].lower(), "application/octet-stream")
            self._send_bytes(200, open(fpath, "rb").read(), ctype, {"Cache-Control": "public, max-age=31536000, immutable"})
            return

        auth = self._check_access(require_admin=False)
        if not auth:
            return
        user, groups = auth

        if path == "/api/me":
            hdr_name = (self.headers.get("Remote-Name") or "").strip()
            hdr_email = (self.headers.get("Remote-Email") or "").strip()
            prof = get_lldap_user_profile(user, groups, hdr_name, hdr_email)
            prof["can_write"] = (user == "local-admin") or ("admins" in groups)
            self._send_json(200, prof)
            return

        if path.startswith("/api/avatar/"):
            uid = os.path.basename(urllib.parse.unquote(path[len("/api/avatar/"):]))
            raw, ctype = get_avatar_bytes(uid)
            self._send_bytes(200, raw, ctype, {"Cache-Control": "private, max-age=300"})
            return

        if path == "/api/people":
            users, _ = load_lldap_directory(force=True)
            self._send_json(200, {"people": users})
            return

        if path == "/api/incidents":
            self._send_json(200, list_all_incidents())
            return

        if path.startswith("/api/incidents/"):
            slug = os.path.basename(urllib.parse.unquote(path[len("/api/incidents/"):]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", slug):
                self._send_json(400, {"error": "Invalid incident ID"})
                return
            fname = slug if slug.endswith(".md") else f"{slug}.md"
            fpath = os.path.join(INCIDENTS_DIR, fname)
            if not os.path.isfile(fpath):
                self._send_json(404, {"error": "Incident not found"})
                return
            issues_map, _ = get_paperclip_cache()
            item = parse_incident_file(fpath, issues_map)
            alerts_data = read_alerts_ingest()
            matched_alerts = [
                a for a in alerts_data["alerts"]
                if (a.get("issue_ident") or "").upper() in {x["identifier"] for x in item["issues"]}
                or (a.get("target") or "").lower() in item["title"].lower()
            ]
            item["related_alerts"] = matched_alerts
            self._send_json(200, item)
            return

        if path == "/api/alerts":
            self._send_json(200, read_alerts_ingest())
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        auth = self._check_access(require_admin=True)
        if not auth:
            return
        user, _ = auth
        prof = get_lldap_user_profile(user, ["admins"])
        actor_label = prof.get("full_name") or user

        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if path == "/api/incidents":
            title = (body.get("title") or "").strip()
            if not title:
                self._send_json(400, {"error": "title required"})
                return
            sev = normalize_severity(body.get("severity") or "SEV-2")
            status_str = (body.get("status") or "Investigating").strip()
            owner = (body.get("owner") or actor_label).strip()
            ticket = (body.get("ticket") or "").strip().upper()
            summary = (body.get("summary") or "").strip()
            impact = (body.get("impact") or "").strip()
            evidence = (body.get("evidence") or "").strip()
            root_cause = (body.get("root_cause") or "Under investigation.").strip()
            remediation = (body.get("remediation") or "Pending.").strip()
            now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            inc_id = _next_incident_id_today()
            fname = f"{inc_id}.md"
            fpath = os.path.join(INCIDENTS_DIR, fname)
            md = [
                f"[← Back to Incident Index](/docs?path=incidents.md) · File: `incidents/{fname}`",
                "",
                f"# {inc_id} — {title}",
                "",
                f"- **Status:** {status_str}",
                f"- **Severity:** {sev}",
                f"- **Detected:** {now_utc}",
                f"- **Resolved:** —" if "resolv" not in status_str.lower() else f"- **Resolved:** {now_utc}",
                f"- **Owner:** {owner}",
                f"- **Issue:** {ticket or '—'}",
                "",
                "## Summary",
                "",
                summary or "_No summary provided._",
                "",
                "## Impact",
                "",
                impact or "_Not yet assessed._",
                "",
                "## Evidence",
                "",
                evidence or "_No evidence recorded yet._",
                "",
                "## Root cause",
                "",
                root_cause,
                "",
                "## Remediation",
                "",
                remediation,
                "",
            ]
            os.makedirs(INCIDENTS_DIR, exist_ok=True)
            with open(fpath, "w", encoding="utf-8") as fh:
                fh.write("\n".join(md))
            try:
                shutil.chown(fpath, user="paperclip", group="paperclip")
                os.chmod(fpath, 0o664)
            except Exception:
                pass
            _upsert_index_row(inc_id, fname, title, ticket, now_utc, status_str, sev, owner, os.path.getsize(fpath))
            self._send_json(201, {"ok": True, "id": inc_id, "slug": inc_id})
            return

        if path.startswith("/api/incidents/") and path.endswith("/addendum"):
            slug = os.path.basename(urllib.parse.unquote(path[len("/api/incidents/"):-len("/addendum")]))
            if not re.match(r"^[A-Za-z0-9_.-]+$", slug):
                self._send_json(400, {"error": "Invalid incident ID"})
                return
            fname = slug if slug.endswith(".md") else f"{slug}.md"
            fpath = os.path.join(INCIDENTS_DIR, fname)
            if not os.path.isfile(fpath):
                self._send_json(404, {"error": "Incident not found"})
                return
            note = (body.get("note") or "").strip()
            new_status = (body.get("status") or "").strip()
            if not note and not new_status:
                self._send_json(400, {"error": "note or status required"})
                return
            raw = open(fpath, "r", encoding="utf-8").read()
            now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            if new_status:
                raw = re.sub(r"(?im)^([-*]?\s*\*\*Status\*\*:\s*)([^\n]+)$", rf"\g<1>{new_status}", raw, count=1)
                if "resolv" in new_status.lower():
                    if re.search(r"(?im)^[-*]?\s*\*\*Resolved\*\*:", raw):
                        raw = re.sub(r"(?im)^([-*]?\s*\*\*Resolved:\*\*\s*)([^\n]+)$", rf"\g<1>{now_utc}", raw, count=1)
            add_block = f"\n\n#### Addendum {now_utc} — Update by {actor_label}\n\n{note or f'Status updated to `{new_status}`.'}\n"
            with open(fpath, "w", encoding="utf-8") as fh:
                fh.write(raw.rstrip() + add_block)
            try:
                shutil.chown(fpath, user="paperclip", group="paperclip")
                os.chmod(fpath, 0o664)
            except Exception:
                pass
            issues_map, _ = get_paperclip_cache()
            parsed_it = parse_incident_file(fpath, issues_map)
            _upsert_index_row(
                parsed_it["id"], fname, parsed_it["title"], parsed_it["primary_issue"],
                parsed_it["detected"], parsed_it["status_raw"], parsed_it["severity"],
                parsed_it["owner_raw"], os.path.getsize(fpath),
            )
            self._send_json(200, {"ok": True, "incident": parsed_it})
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    load_lldap_directory(force=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    log.info("homelab-incident-viewer listening on http://%s:%s (docs: %s)", HOST, PORT, INCIDENTS_DIR)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
