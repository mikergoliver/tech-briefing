#!/usr/bin/env python3
"""
ADHD-Friendly Cyber Security, Vulnerability & Infrastructure Tech Briefing.

Fetches RSS/Atom feeds + CISA KEV, deduplicates via SQLite so morning (08:00)
and afternoon (13:00) editions never repeat stories, summarizes via Ollama
(with automatic fallback), and sends a clean scannable HTML + plain
text email via Gmail SMTP.
"""

from __future__ import annotations

import argparse
import calendar
import concurrent.futures
import datetime
import email.mime.multipart
import email.mime.text
import email.utils
import hashlib
import html
import html.parser
import json
import logging
import os
import pathlib
import re
import signal
import smtplib
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

import feedparser

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stdout,
)
log = logging.getLogger("tech-briefing")

TZ_NAME = os.environ.get("TZ", "Europe/London")
TZ = ZoneInfo(TZ_NAME)
CONFIG_PATH = pathlib.Path(os.environ.get("FEEDS_CONFIG", "/app/feeds.json"))
DATA_DIR = pathlib.Path(os.environ.get("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "state.sqlite"
HEALTH_FILE = DATA_DIR / "heartbeat"

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma4:latest")
OLLAMA_FALLBACK_MODEL = os.environ.get("OLLAMA_FALLBACK_MODEL", "llama3.1:8b")
OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "240"))

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
GMAIL_USERNAME = os.environ.get("GMAIL_USERNAME", "")
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "")
EMAIL_TO = os.environ.get("EMAIL_TO", "") or GMAIL_USERNAME
EMAIL_FROM_NAME = os.environ.get("EMAIL_FROM_NAME", "Tech Brief")
INSTANCE_NAME = os.environ.get("INSTANCE_NAME", "self-hosted")
SCHEDULE_TIMES = os.environ.get("SCHEDULE_TIMES", "08:00,13:00")

USER_AGENT = "TechBriefingBot/1.0"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

_STOP = False


def _handle_signal(signum, _frame):
    global _STOP
    log.info("Received signal %s, shutting down...", signum)
    _STOP = True


def init_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sent_articles (
            url_hash TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            title TEXT NOT NULL,
            source TEXT NOT NULL,
            sent_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_at TEXT NOT NULL,
            edition TEXT NOT NULL,
            model_used TEXT NOT NULL,
            story_count INTEGER NOT NULL,
            status TEXT NOT NULL
        )
        """
    )
    # Prune sent_articles older than 60 days
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=60)).isoformat()
    conn.execute("DELETE FROM sent_articles WHERE sent_at < ?", (cutoff,))
    conn.commit()
    return conn


def url_hash(url: str) -> str:
    clean = url.strip().split("#")[0].rstrip("/")
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:32]


def clean_text(raw: str, max_len: int = 450) -> str:
    if not raw:
        return ""
    text = html.unescape(TAG_RE.sub(" ", raw))
    text = WS_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rsplit(" ", 1)[0] + "…"
    return text


def fetch_url(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_rss_source(src: dict, cutoff_utc: datetime.datetime) -> list[dict]:
    items: list[dict] = []
    raw = fetch_url(src["url"])
    parsed = feedparser.parse(raw)
    max_items = int(src.get("max_items", 8))

    for entry in parsed.entries[: max_items * 2]:
        link = (entry.get("link") or "").strip()
        title = clean_text(entry.get("title") or "", max_len=200)
        if not link or not title:
            continue

        published_utc: datetime.datetime | None = None
        for ts_field in ("published_parsed", "updated_parsed"):
            st = entry.get(ts_field)
            if st:
                published_utc = datetime.datetime.fromtimestamp(calendar.timegm(st), tz=datetime.timezone.utc)
                break
        if published_utc is None:
            published_utc = datetime.datetime.now(datetime.timezone.utc)

        if published_utc < cutoff_utc:
            continue

        summary_raw = entry.get("summary") or entry.get("description") or ""
        if not summary_raw and entry.get("content"):
            summary_raw = entry["content"][0].get("value", "")
        summary = clean_text(summary_raw, max_len=450)

        items.append(
            {
                "source": src["name"],
                "focus": src.get("focus", "cyber"),
                "weight": float(src.get("weight", 1.0)),
                "title": title,
                "url": link,
                "summary": summary,
                "published_utc": published_utc,
            }
        )
        if len(items) >= max_items:
            break
    return items


def parse_cisa_kev(src: dict, cutoff_utc: datetime.datetime) -> list[dict]:
    items: list[dict] = []
    raw = fetch_url(src["url"])
    data = json.loads(raw.decode("utf-8"))
    vulns = data.get("vulnerabilities") or []
    # Sort newest dateAdded first
    vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    max_items = int(src.get("max_items", 5))
    # KEV updates on business days; look back up to 5 days so recent additions appear once
    kev_cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).date()

    for v in vulns[: max_items * 3]:
        date_str = v.get("dateAdded", "")
        try:
            added = datetime.date.fromisoformat(date_str)
        except ValueError:
            continue
        if added < kev_cutoff:
            break

        cve = v.get("cveID", "").strip()
        vendor = v.get("vendorProject", "").strip()
        product = v.get("product", "").strip()
        vuln_name = v.get("vulnerabilityName", "").strip()
        desc = v.get("shortDescription", "").strip()
        action = v.get("requiredAction", "").strip()
        due = v.get("dueDate", "").strip()
        ransomware = v.get("knownRansomwareCampaignUse", "Unknown")

        title = f"{cve}: {vendor} {product} — {vuln_name}"
        summary = f"{desc} Required action: {action} (Due {due}; ransomware use: {ransomware})."
        url = f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        pub_utc = datetime.datetime(added.year, added.month, added.day, 12, 0, tzinfo=datetime.timezone.utc)

        items.append(
            {
                "source": "CISA KEV",
                "focus": "vuln",
                "weight": float(src.get("weight", 1.6)),
                "title": clean_text(title, 200),
                "url": url,
                "summary": clean_text(summary, 450),
                "published_utc": pub_utc,
            }
        )
        if len(items) >= max_items:
            break
    return items


_KW_REGEX_CACHE: dict[str, re.Pattern[str]] = {}


def _keyword_in_text(kw: str, text: str) -> bool:
    key = kw.lower().strip()
    if not key:
        return False
    pat = _KW_REGEX_CACHE.get(key)
    if pat is None:
        prefix = r"(?<!\w)" if key[0].isalnum() else ""
        suffix = r"(?!\w)" if key[-1].isalnum() else ""
        pat = re.compile(f"{prefix}{re.escape(key)}{suffix}")
        _KW_REGEX_CACHE[key] = pat
    return pat.search(text) is not None


def score_article(art: dict, cfg: dict) -> float:
    blob = f"{art['title']} {art['summary']}".lower()
    score = art["weight"] * 10.0

    # Boost CVEs heavily
    cves = CVE_RE.findall(blob)
    if cves:
        score += 8.0

    # Strongly prioritize articles matching the user's home/work stack
    stack_hits = [kw for kw in cfg.get("stack_keywords", []) if _keyword_in_text(kw, blob)]
    art["stack_matches"] = stack_hits[:5]
    if stack_hits:
        score += 6.0 + min(len(stack_hits), 4) * 3.5

    # General cyber/infra signal (capped so generic buzzwords don't drown out stack relevance)
    prio_hits = sum(1 for kw in cfg.get("priority_keywords", []) if _keyword_in_text(kw, blob))
    score += min(prio_hits, 4) * 2.0

    deprio_hits = sum(1 for kw in cfg.get("deprioritize_keywords", []) if _keyword_in_text(kw, blob))
    score -= min(deprio_hits, 3) * 8.0

    # Recency bonus (0 to +5 pts over 36h)
    age_hours = max(
        0.0,
        (datetime.datetime.now(datetime.timezone.utc) - art["published_utc"]).total_seconds() / 3600.0,
    )
    score += max(0.0, 5.0 - (age_hours / 7.2))
    return score


def collect_candidates(cfg: dict, conn: sqlite3.Connection) -> tuple[list[dict], list[str]]:
    lookback = int(cfg.get("lookback_hours", 36))
    cutoff_utc = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=lookback)
    sent_hashes = {row[0] for row in conn.execute("SELECT url_hash FROM sent_articles")}

    seen_urls: set[str] = set()
    seen_titles: set[str] = set()
    all_items: list[dict] = []
    sources_ok: list[str] = []

    for src in cfg.get("sources", []):
        name = src["name"]
        try:
            if src.get("type") == "cisa_kev":
                fetched = parse_cisa_kev(src, cutoff_utc)
            else:
                fetched = parse_rss_source(src, cutoff_utc)
            sources_ok.append(name)
            log.info("Fetched %d recent items from %s", len(fetched), name)
        except Exception as exc:
            log.warning("Failed to fetch %s: %s", name, exc)
            continue

        for art in fetched:
            h = url_hash(art["url"])
            norm_title = re.sub(r"[^a-z0-9]+", "", art["title"].lower())[:60]
            if h in sent_hashes or h in seen_urls or norm_title in seen_titles:
                continue
            seen_urls.add(h)
            seen_titles.add(norm_title)
            art["url_hash"] = h
            art["score"] = score_article(art, cfg)
            all_items.append(art)

    all_items.sort(key=lambda a: a["score"], reverse=True)
    max_cand = int(cfg.get("max_candidates_for_llm", 24))
    candidates = all_items[:max_cand]
    for idx, art in enumerate(candidates, start=1):
        art["id"] = idx
    return candidates, sources_ok


class _ArticleTextExtractor(html.parser.HTMLParser):
    """Extract readable paragraph text from an HTML article, preferring <article>/<main>."""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "nav", "header", "footer", "aside", "form", "iframe"}

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._in_main_depth = 0
        self._in_p = False
        self._cur: list[str] = []
        self.main_paras: list[str] = []
        self.all_paras: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t in ("article", "main"):
            self._in_main_depth += 1
        elif t in ("p", "li"):
            self._in_p = True
            self._cur = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t in ("article", "main"):
            if self._in_main_depth > 0:
                self._in_main_depth -= 1
        elif t in ("p", "li") and self._in_p:
            self._in_p = False
            text = re.sub(r"\s+", " ", "".join(self._cur)).strip()
            if len(text) >= 40:
                self.all_paras.append(text)
                if self._in_main_depth > 0:
                    self.main_paras.append(text)
            self._cur = []

    def handle_data(self, data: str) -> None:
        if not self._skip_depth and self._in_p:
            self._cur.append(data)


def fetch_article_text(url: str, max_chars: int = 2400) -> str:
    """Fetch and extract clean article body text; return empty string on failure."""
    if not url or not url.startswith(("http://", "https://")):
        return ""
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-GB,en;q=0.9",
            },
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "html" not in ctype and "xml" not in ctype:
                return ""
            raw = resp.read(262144)
        parser = _ArticleTextExtractor()
        parser.feed(raw.decode("utf-8", errors="ignore"))
        paras = parser.main_paras if len(parser.main_paras) >= 2 else parser.all_paras
        if not paras:
            return ""
        joined = " ".join(paras)
        joined = re.sub(r"\s+", " ", joined).strip()
        if len(joined) < 200:
            return ""
        return joined[:max_chars]
    except Exception:
        return ""


def enrich_candidates_with_articles(candidates: list[dict], top_n: int = 10) -> int:
    """Fetch full article text in parallel for top_n scored candidates."""
    targets = candidates[:top_n]
    if not targets:
        return 0
    fetched_count = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {pool.submit(fetch_article_text, c["url"]): c for c in targets}
        for fut in concurrent.futures.as_completed(future_map):
            cand = future_map[fut]
            try:
                body = fut.result()
            except Exception:
                body = ""
            if body:
                cand["article_text"] = body
                fetched_count += 1
    log.info("Fetched full article text for %d/%d top candidates", fetched_count, len(targets))
    return fetched_count


def call_ollama(model: str, system_prompt: str, user_prompt: str) -> dict:
    body: dict = {
        "model": model,
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "options": {
            "temperature": 0.25,
            "num_ctx": 16384 if any(k in model.lower() for k in ("gemma4", "qwen3")) else 4096,
            "num_predict": 3072,
        },
    }
    if any(k in model.lower() for k in ("gemma4", "qwen3", "deepseek-r1")):
        body["think"] = False
    payload = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(
        f"{OLLAMA_URL}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=OLLAMA_TIMEOUT) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    elapsed = time.time() - t0
    content = (raw.get("message") or {}).get("content", "").strip()
    log.info("Ollama model %s responded in %.1fs (%d chars)", model, elapsed, len(content))
    return json.loads(content)


def summarize_with_llm(candidates: list[dict], cfg: dict, edition_label: str) -> tuple[dict, str]:
    max_stories = int(cfg.get("max_stories", 7))
    target_count = min(max_stories, len(candidates))

    enrich_candidates_with_articles(candidates, top_n=min(12, len(candidates)))

    focus_profile = cfg.get("focus_profile") or (
        "Windows stack (Windows Server, Windows 10/11, Active Directory, Entra ID, M365, IIS, Exchange, Intune), "
        "Azure, virtual hosts & virtual machines (Hyper-V, VMware ESXi/vSphere/vCenter, Proxmox, KVM/QEMU), "
        "Linux, and Docker/containers."
    )

    def build_feed(include_full_text: bool) -> list[dict]:
        items = []
        for c in candidates:
            age_h = int(
                max(0, (datetime.datetime.now(datetime.timezone.utc) - c["published_utc"]).total_seconds() // 3600)
            )
            entry = {
                "id": c["id"],
                "source": c["source"],
                "age_hours": age_h,
                "title": c["title"],
                "snippet": c["summary"][:1000] if include_full_text else c["summary"][:320],
            }
            if c.get("stack_matches"):
                entry["stack_matches"] = c["stack_matches"]
            if include_full_text and c.get("article_text"):
                entry["article_text"] = c["article_text"]
            items.append(entry)
        return items

    compact_feed = build_feed(include_full_text=True)

    system_prompt = (
        "You are an expert cybersecurity & infrastructure editor writing a daily tech briefing "
        "specifically designed for someone with ADHD who manages home and work systems.\n"
        f"Reader's target stack: {focus_profile}\n"
        "Writing & selection rules (CRITICAL):\n"
        "- Zero fluff, zero corporate jargon, zero filler phrases ('In a recent development...').\n"
        "- Ultra-scannable, plain English, direct, slightly punchy.\n"
        "- Strongly prioritize stories affecting the reader's target stack (Windows stack, Azure, "
        "virtual hosts/hypervisors and VMs, Linux, Docker/containers): active exploits/CVEs, patches, "
        "outages, security incidents, and meaningful platform/licensing/operational changes.\n"
        "- Still include major internet-wide threats, critical CISA KEVs, or massive breaches if genuinely "
        "significant, but prefer stack-relevant stories over niche off-stack advisories.\n"
        "- Skip off-stack niche vendor/industrial/ERP bugs (e.g. SCADA/PLC, Siemens, Oracle DB, SAP, "
        "WordPress plugins), mobile-only/consumer gadgets, 'top 10' listicles, and duplicate stories "
        "covering the exact same event (pick the best single article if two sources cover the same news).\n"
        "- Always surface concrete technical facts when present in the text: exact CVE IDs, affected products/versions, exploit/attack method, and fixed/patched versions.\n"
        "- Never invent facts, CVEs, versions, or details not in the provided snippets or article_text.\n"
        "- Return ONLY valid JSON matching the exact requested schema."
    )

    user_prompt = (
        f"Prepare the {edition_label} briefing from the {len(compact_feed)} candidate articles below.\n"
        f"Select the top {target_count} most relevant, distinct stories for the reader's stack "
        "(fewer only if fewer are genuinely relevant).\n\n"
        "Return strict JSON with this exact schema:\n"
        "{\n"
        '  "vibe_check": "One short sentence (max 20 words) summing up the threat/infra mood right now.",\n'
        '  "tldr": [\n'
        '    "Bullet 1 (max 14 words, punchy, start with action/topic)",\n'
        '    "Bullet 2 (max 14 words)",\n'
        '    "Bullet 3 (max 14 words)"\n'
        "  ],\n"
        '  "stories": [\n'
        "    {\n"
        '      "id": 1,\n'
        '      "severity": "ACT" | "WATCH" | "FYI",\n'
        '      "category": "VULN" | "CYBER" | "INFRA",\n'
        '      "headline": "Punchy plain-English headline (max 12 words)",\n'
        '      "what_happened": "2-3 crisp plain-English sentences covering the core incident/change with specific technical substance.",\n'
        '      "key_details": [\n'
        '        "Short concrete technical bullet (max 18 words): e.g. Affected versions / CVE ID / attack vector",\n'
        '        "Short concrete technical bullet (max 18 words): e.g. Fix version, workaround, or scope of impact"\n'
        '      ],\n'
        '      "why_it_matters": "1-2 crisp sentences explaining practical impact for Windows/Azure/virtualization work systems or a Linux/Docker homelab.",\n'
        '      "takeaway": "3-8 word quick action, e.g. Patch VMware vCenter ASAP / Check Azure VM backups / No action needed"\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Severity guide:\n"
        "- ACT: Actively exploited CVE (CISA KEV), critical zero-day, urgent patch for Windows/Azure/hypervisors/Linux/Docker, or widespread outage.\n"
        "- WATCH: Serious vulnerability, major breach, or notable platform/virtualization/cloud change to keep an eye on.\n"
        "- FYI: Useful cyber/infra news, release, or ecosystem shift with no immediate action needed.\n\n"
        f"Candidates:\n{json.dumps(compact_feed, ensure_ascii=False)}"
    )

    models_to_try = [OLLAMA_MODEL]
    if OLLAMA_FALLBACK_MODEL and OLLAMA_FALLBACK_MODEL != OLLAMA_MODEL:
        models_to_try.append(OLLAMA_FALLBACK_MODEL)

    last_err = None
    for model in models_to_try:
        try:
            if any(k in model.lower() for k in ("gemma4", "qwen3")):
                prompt_for_model = user_prompt
            else:
                compact_small = build_feed(include_full_text=False)
                prompt_for_model = user_prompt.split("Candidates:\n")[0] + "Candidates:\n" + json.dumps(compact_small, ensure_ascii=False)
            result = call_ollama(model, system_prompt, prompt_for_model)
            validated = validate_llm_output(result, candidates)
            if validated["stories"]:
                return validated, f"Ollama ({model})"
            raise ValueError("LLM returned 0 valid stories")
        except Exception as exc:
            log.warning("LLM attempt with %s failed: %s", model, exc)
            last_err = exc

    log.warning("All LLM models failed (%s); falling back to extractive briefing.", last_err)
    return build_extractive_fallback(candidates, target_count), "Offline Fallback (Ollama unreachable)"


def validate_llm_output(result: dict, candidates: list[dict]) -> dict:
    by_id = {c["id"]: c for c in candidates}
    valid_sev = {"ACT", "WATCH", "FYI"}
    valid_cat = {"VULN", "CYBER", "INFRA"}
    sev_order = {"ACT": 0, "WATCH": 1, "FYI": 2}

    seen_ids: set[int] = set()
    stories: list[dict] = []
    for s in result.get("stories") or []:
        try:
            cid = int(s.get("id"))
        except (TypeError, ValueError):
            continue
        if cid not in by_id or cid in seen_ids:
            continue
        seen_ids.add(cid)
        orig = by_id[cid]

        sev = str(s.get("severity", "FYI")).upper().strip()
        if sev not in valid_sev:
            sev = "FYI"
        cat = str(s.get("category", "CYBER")).upper().strip()
        if cat not in valid_cat:
            cat = "CYBER"

        stories.append(
            {
                "id": cid,
                "url": orig["url"],
                "url_hash": orig["url_hash"],
                "orig_title": orig["title"],
                "source": orig["source"],
                "published_utc": orig["published_utc"],
                "severity": sev,
                "category": cat,
                "headline": clean_text(str(s.get("headline") or orig["title"]), 140),
                "what_happened": clean_text(str(s.get("what_happened") or orig["summary"]), 540),
                "key_details": [
                    clean_text(str(d), 160)
                    for d in (s.get("key_details") or [])
                    if str(d).strip()
                ][:3],
                "why_it_matters": clean_text(str(s.get("why_it_matters") or ""), 340),
                "takeaway": clean_text(str(s.get("takeaway") or "Worth a quick scan"), 100),
            }
        )

    stories.sort(key=lambda x: (sev_order.get(x["severity"], 2), x["id"]))
    tldr = [clean_text(str(b), 140) for b in (result.get("tldr") or []) if str(b).strip()][:3]
    vibe = clean_text(str(result.get("vibe_check") or "Here is your quick cyber & infrastructure scan."), 180)
    return {"vibe_check": vibe, "tldr": tldr, "stories": stories}


def build_extractive_fallback(candidates: list[dict], count: int) -> dict:
    stories = []
    for c in candidates[:count]:
        blob = f"{c['title']} {c['summary']}".lower()
        if c["source"] == "CISA KEV" or "zero-day" in blob or "actively exploited" in blob:
            sev = "ACT"
        elif CVE_RE.search(blob) or "critical" in blob or "ransomware" in blob or "outage" in blob:
            sev = "WATCH"
        else:
            sev = "FYI"

        if c["focus"] == "vuln" or CVE_RE.search(blob):
            cat = "VULN"
        elif c["focus"] == "infra":
            cat = "INFRA"
        else:
            cat = "CYBER"

        stories.append(
            {
                "id": c["id"],
                "url": c["url"],
                "url_hash": c["url_hash"],
                "orig_title": c["title"],
                "source": c["source"],
                "published_utc": c["published_utc"],
                "severity": sev,
                "category": cat,
                "headline": c["title"],
                "what_happened": c["summary"] or "Click through to read the full report.",
                "why_it_matters": "",
                "takeaway": "Read full article",
            }
        )

    sev_order = {"ACT": 0, "WATCH": 1, "FYI": 2}
    stories.sort(key=lambda x: sev_order.get(x["severity"], 2))
    tldr = [f"{s['source']}: {s['headline']}" for s in stories[:3]]
    return {
        "vibe_check": "Quick feed scan (local AI was unreachable, showing top headlines).",
        "tldr": tldr,
        "stories": stories,
    }


def render_email(
    briefing: dict,
    edition_code: str,
    now_local: datetime.datetime,
    model_used: str,
    sources_ok: list[str],
    candidate_count: int,
) -> tuple[str, str, str]:
    stories = briefing["stories"]
    act_n = sum(1 for s in stories if s["severity"] == "ACT")
    watch_n = sum(1 for s in stories if s["severity"] == "WATCH")
    fyi_n = sum(1 for s in stories if s["severity"] == "FYI")

    is_am = edition_code == "AM"
    edition_title = "Morning Tech Brief" if is_am else "Afternoon Tech Brief"
    edition_emoji = "☀️" if is_am else "⚡"
    date_str = now_local.strftime("%a %d %b")

    counts = []
    if act_n:
        counts.append(f"🔴 {act_n} Act")
    if watch_n:
        counts.append(f"🟠 {watch_n} Watch")
    if fyi_n:
        counts.append(f"🔵 {fyi_n} FYI")
    count_summary = " · ".join(counts) if counts else f"{len(stories)} stories"

    subject = f"{edition_emoji} [{edition_code} Brief] {count_summary} — Cyber & Infra ({date_str})"

    sev_styles = {
        "ACT": {"border": "#dc2626", "bg": "#fef2f2", "pill_bg": "#dc2626", "pill_fg": "#ffffff", "label": "🔴 ACT NOW"},
        "WATCH": {"border": "#ea580c", "bg": "#fff7ed", "pill_bg": "#ea580c", "pill_fg": "#ffffff", "label": "🟠 WATCH"},
        "FYI": {"border": "#2563eb", "bg": "#eff6ff", "pill_bg": "#2563eb", "pill_fg": "#ffffff", "label": "🔵 FYI"},
    }
    cat_styles = {
        "VULN": {"bg": "#f3e8ff", "fg": "#6b21a8", "label": "VULN"},
        "CYBER": {"bg": "#fce7f3", "fg": "#9d174d", "label": "CYBER"},
        "INFRA": {"bg": "#e0f2fe", "fg": "#075985", "label": "INFRA"},
    }

    tldr_html = "".join(
        f'<li style="margin:0 0 8px 0;padding:0;line-height:1.45;color:#1e293b;">{html.escape(b)}</li>'
        for b in briefing.get("tldr", [])
    )

    cards_html_parts = []
    plain_lines = [
        f"{edition_title.upper()} — {now_local.strftime('%A %d %B %Y, %H:%M %Z')}",
        f"{briefing['vibe_check']}",
        "",
        "=== 15-SECOND SCAN ===",
    ]
    for b in briefing.get("tldr", []):
        plain_lines.append(f"  * {b}")
    plain_lines.append("")
    plain_lines.append("=== TOP STORIES ===")

    for s in stories:
        st = sev_styles.get(s["severity"], sev_styles["FYI"])
        ct = cat_styles.get(s["category"], cat_styles["CYBER"])
        age_h = int(max(0, (datetime.datetime.now(datetime.timezone.utc) - s["published_utc"]).total_seconds() // 3600))
        age_str = f"{age_h}h ago" if age_h >= 1 else "just now"

        details_block = ""
        if s.get("key_details"):
            bullets = "".join(
                f'<li style="margin:0 0 4px 0;padding:0;line-height:1.45;color:#334155;">{html.escape(d)}</li>'
                for d in s["key_details"]
            )
            details_block = (
                f'<ul style="margin:10px 0 0 0;padding:8px 12px 4px 26px;background:#f8fafc;'
                f'border-radius:6px;font-size:13px;">{bullets}</ul>'
            )

        why_block = ""
        if s.get("why_it_matters"):
            why_block = (
                f'<p style="margin:8px 0 0 0;font-size:14px;line-height:1.5;color:#334155;">'
                f'<strong style="color:#0f172a;">Why it matters:</strong> {html.escape(s["why_it_matters"])}</p>'
            )

        takeaway_block = ""
        if s.get("takeaway"):
            takeaway_block = (
                f'<span style="display:inline-block;background:#f1f5f9;color:#334155;font-size:12px;'
                f'font-weight:600;padding:4px 10px;border-radius:999px;margin-right:8px;">'
                f'👉 {html.escape(s["takeaway"])}</span>'
            )

        cards_html_parts.append(
            f"""
            <div style="background:#ffffff;border:1px solid #e2e8f0;border-left:5px solid {st['border']};
                        border-radius:10px;padding:16px 18px;margin:0 0 14px 0;">
              <div style="margin:0 0 8px 0;">
                <span style="display:inline-block;background:{st['pill_bg']};color:{st['pill_fg']};
                             font-size:11px;font-weight:700;letter-spacing:0.4px;padding:3px 8px;
                             border-radius:4px;margin-right:6px;">{st['label']}</span>
                <span style="display:inline-block;background:{ct['bg']};color:{ct['fg']};
                             font-size:11px;font-weight:700;letter-spacing:0.4px;padding:3px 8px;
                             border-radius:4px;margin-right:8px;">{ct['label']}</span>
                <span style="font-size:12px;color:#64748b;">{html.escape(s['source'])} · {age_str}</span>
              </div>
              <h2 style="margin:0 0 8px 0;font-size:17px;line-height:1.3;color:#0f172a;">
                <a href="{html.escape(s['url'])}" style="color:#0f172a;text-decoration:none;">{html.escape(s['headline'])}</a>
              </h2>
              <p style="margin:0;font-size:14px;line-height:1.55;color:#1e293b;">
                {html.escape(s['what_happened'])}
              </p>
              {details_block}
              {why_block}
              <div style="margin:12px 0 0 0;padding-top:10px;border-top:1px solid #f1f5f9;">
                {takeaway_block}
                <a href="{html.escape(s['url'])}"
                   style="display:inline-block;font-size:13px;font-weight:700;color:{st['border']};
                          text-decoration:none;margin-top:4px;">
                  Read on {html.escape(s['source'])} &rarr;
                </a>
              </div>
            </div>
            """
        )

        plain_lines.extend(
            [
                f"[{s['severity']} | {s['category']}] {s['headline']} ({s['source']}, {age_str})",
                f"  What: {s['what_happened']}",
                *[f"    - {d}" for d in (s.get("key_details") or [])],
                *( [f"  Why:  {s['why_it_matters']}"] if s.get("why_it_matters") else [] ),
                *( [f"  Next: {s['takeaway']}"] if s.get("takeaway") else [] ),
                f"  Link: {s['url']}",
                "",
            ]
        )

    # Deduplicate source names cleanly for footer (merge Register feeds, CISA feeds)
    unique_sources = sorted({s.split(" (")[0] for s in sources_ok})
    sources_str = ", ".join(unique_sources) if unique_sources else "Configured feeds"

    plain_lines.append(f"---")
    plain_lines.append(
        f"Scanned {candidate_count} fresh items from {sources_str} · Summarized by {model_used} ({INSTANCE_NAME})"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html.escape(subject)}</title>
</head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:640px;margin:0 auto;padding:20px 12px;">
    <!-- Header -->
    <div style="background:#0f172a;color:#f8fafc;border-radius:12px;padding:20px 22px;margin-bottom:16px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#94a3b8;margin-bottom:4px;">
        {now_local.strftime('%A, %d %B %Y · %H:%M %Z')} · ~2 min scan
      </div>
      <h1 style="margin:0 0 8px 0;font-size:22px;line-height:1.2;color:#ffffff;">
        {edition_emoji} {edition_title}
      </h1>
      <p style="margin:0;font-size:14px;line-height:1.45;color:#cbd5e1;">
        {html.escape(briefing['vibe_check'])}
      </p>
    </div>

    <!-- TL;DR Box -->
    <div style="background:#fefce8;border:1px solid #fde047;border-radius:10px;padding:15px 18px;margin-bottom:18px;">
      <div style="font-size:12px;font-weight:800;text-transform:uppercase;letter-spacing:0.6px;color:#854d0e;margin-bottom:8px;">
        ⚡ 15-Second Scan — Do I Need To Care?
      </div>
      <ul style="margin:0;padding-left:18px;font-size:14px;">
        {tldr_html}
      </ul>
    </div>

    <!-- Story Cards -->
    {''.join(cards_html_parts)}

    <!-- Footer -->
    <div style="text-align:center;font-size:12px;color:#64748b;padding:12px 8px 4px 8px;line-height:1.5;">
      Filtered {len(stories)} top stories from {candidate_count} fresh items ({html.escape(sources_str)}).<br>
      Summarized by <strong>{html.escape(model_used)}</strong> · Sent from <code>{html.escape(INSTANCE_NAME)}</code>
    </div>
  </div>
</body>
</html>
"""
    return subject, "\n".join(plain_lines), html_body


def send_email(subject: str, plain_body: str, html_body: str) -> None:
    if not GMAIL_USERNAME or not GMAIL_APP_PASSWORD:
        raise RuntimeError("GMAIL_USERNAME or GMAIL_APP_PASSWORD not set in environment")

    msg = email.mime.multipart.MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = email.utils.formataddr((EMAIL_FROM_NAME, GMAIL_USERNAME))
    msg["To"] = EMAIL_TO
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg.attach(email.mime.text.MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(email.mime.text.MIMEText(html_body, "html", "utf-8"))

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(GMAIL_USERNAME, GMAIL_APP_PASSWORD)
        server.sendmail(GMAIL_USERNAME, [EMAIL_TO], msg.as_string())

    log.info("Email sent to %s: %s", EMAIL_TO, subject)


def run_briefing(dry_run: bool = False, no_mark: bool = False, edition_override: str | None = None) -> int:
    now_local = datetime.datetime.now(TZ)
    edition_code = edition_override or ("AM" if now_local.hour < 12 else "PM")
    edition_label = "Morning (8:00 AM)" if edition_code == "AM" else "Afternoon (1:00 PM)"
    log.info("Starting %s tech briefing (dry_run=%s)", edition_label, dry_run)

    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    conn = init_db()

    try:
        candidates, sources_ok = collect_candidates(cfg, conn)
        if not candidates:
            log.info("No unseen articles found across feeds — skipping email.")
            conn.execute(
                "INSERT INTO runs (run_at, edition, model_used, story_count, status) VALUES (?, ?, ?, ?, ?)",
                (datetime.datetime.now(datetime.timezone.utc).isoformat(), edition_code, "none", 0, "skipped_empty"),
            )
            conn.commit()
            return 0

        log.info("Collected %d unseen candidates from %d feeds; summarizing...", len(candidates), len(sources_ok))
        briefing, model_used = summarize_with_llm(candidates, cfg, edition_label)

        subject, plain_body, html_body = render_email(
            briefing, edition_code, now_local, model_used, sources_ok, len(candidates)
        )

        # Always save latest rendered preview for quick inspection
        (DATA_DIR / "last_briefing.html").write_text(html_body, encoding="utf-8")

        if dry_run:
            print(f"\nSUBJECT: {subject}\n")
            print(plain_body)
            return 0

        send_email(subject, plain_body, html_body)

        now_utc_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if not no_mark:
            for s in briefing["stories"]:
                conn.execute(
                    "INSERT OR REPLACE INTO sent_articles (url_hash, url, title, source, sent_at) VALUES (?, ?, ?, ?, ?)",
                    (s["url_hash"], s["url"], s["orig_title"], s["source"], now_utc_iso),
                )
        conn.execute(
            "INSERT INTO runs (run_at, edition, model_used, story_count, status) VALUES (?, ?, ?, ?, ?)",
            (now_utc_iso, edition_code, model_used, len(briefing["stories"]), "sent"),
        )
        conn.commit()
        return 0
    finally:
        conn.close()


def parse_schedule_times(spec: str) -> list[tuple[int, int]]:
    times: list[tuple[int, int]] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        hh, mm = part.split(":")
        times.append((int(hh), int(mm)))
    return sorted(set(times))


def run_daemon() -> int:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    schedule = parse_schedule_times(SCHEDULE_TIMES)
    log.info("Tech Briefing daemon started (TZ=%s, schedule=%s, model=%s)", TZ_NAME, SCHEDULE_TIMES, OLLAMA_MODEL)
    init_db().close()

    last_fired: set[tuple[datetime.date, int, int]] = set()
    while not _STOP:
        now = datetime.datetime.now(TZ)
        HEALTH_FILE.write_text(now.isoformat(), encoding="utf-8")

        # Keep last_fired set small
        last_fired = {k for k in last_fired if k[0] >= now.date() - datetime.timedelta(days=1)}

        key = (now.date(), now.hour, now.minute)
        if (now.hour, now.minute) in schedule and key not in last_fired:
            last_fired.add(key)
            edition = "AM" if now.hour < 12 else "PM"
            try:
                run_briefing(dry_run=False, edition_override=edition)
            except Exception as exc:
                log.exception("Scheduled briefing failed: %s", exc)

        # Sleep in short ticks so SIGTERM is prompt
        for _ in range(15):
            if _STOP:
                break
            time.sleep(1)

    log.info("Daemon stopped cleanly.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ADHD-friendly cyber/vuln/infra tech briefing.")
    parser.add_argument("--daemon", action="store_true", help="Run continuously on schedule (08:00 & 13:00).")
    parser.add_argument("--now", action="store_true", help="Run once immediately and send email.")
    parser.add_argument("--dry-run", action="store_true", help="Fetch & summarize without emailing or marking sent.")
    parser.add_argument("--no-mark", action="store_true", help="Send email without recording articles as sent.")
    parser.add_argument("--edition", choices=["AM", "PM"], help="Override AM/PM edition label.")
    args = parser.parse_args()

    if args.daemon:
        return run_daemon()
    if args.dry_run:
        return run_briefing(dry_run=True, edition_override=args.edition)
    if args.now:
        return run_briefing(dry_run=False, no_mark=args.no_mark, edition_override=args.edition)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
