#!/usr/bin/env python3
"""
Reads a list of brief Markdown paths on stdin (one per line) and emits a
JSON payload for the feed-notifier /dispatch endpoint:

    {"briefs": [{slug, title, description, url, type, severity, ...}, ...]}

Files that don't exist (e.g. deletions) and files without YAML frontmatter
are skipped silently. An advisory about vulnerabilities that have all been
public for more than a week is left out and named on stderr: it is on the site,
but it is no news. The payload is written to stdout.
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

import yaml


SITE = "https://feed.craftedsignal.io"
NEWS_FOR = timedelta(days=7)
CVE_API = "https://cveawg.mitre.org/api/cve/"
CVE_API_SECONDS = 120  # for one batch; what is not known by then is announced


def frontmatter(text: str) -> str | None:
    """Return the YAML between the opening "---" line and the first line that
    is exactly "---". The sequence also occurs inside briefs (Atomic Red Team
    anchors such as "#atomic-test-3---esentutl", titles), so ending at the
    first "---" anywhere dropped tags, vendors, products or even the type."""
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---\n", 3)
    if end == -1:
        if not text.endswith("\n---"):
            return None
        end = len(text) - 4
    return text[4:end]


def read(path: str) -> dict | None:
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        text = f.read()
    raw = frontmatter(text)
    if raw is None:
        return None
    try:
        return yaml.safe_load(raw) or {}
    except yaml.YAMLError:
        return None


def parse(path: str) -> dict | None:
    fm = read(path)
    return None if fm is None else describe(fm)


def describe(fm: dict) -> dict:
    severities = fm.get("severities") or []
    severity = severities[0] if severities else fm.get("severity", "medium")

    return {
        "slug": fm.get("slug", ""),
        "title": fm.get("title", ""),
        "description": fm.get("description", "") or fm.get("summary", ""),
        "url": f"{SITE}/briefs/{fm.get('slug', '')}/",
        "type": fm.get("type", "coverage"),
        "severity": severity,
        "actors": list(fm.get("actors", []) or []),
        "vendors": list(fm.get("vendors", []) or []),
        "products": list(fm.get("products", []) or []),
        "tags": list(fm.get("tags", []) or []),
        "exploited": bool(fm.get("exploited", False)),
        "has_poc": bool(fm.get("has_poc", False)),
    }


def published(cve: str, deadline: float) -> datetime | None:
    """Return when the vulnerability became public, None if that is not known."""
    if time.monotonic() >= deadline:
        return None
    try:
        with urllib.request.urlopen(CVE_API + cve, timeout=10) as response:
            date = datetime.fromisoformat(json.load(response)["cveMetadata"]["datePublished"])
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        return None
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def is_old_news(fm: dict, deadline: float) -> bool:
    """Report whether the brief is only about vulnerabilities that became public
    more than a week ago. An exploited one is news whatever its age."""
    cves = fm.get("cves") or []
    if fm.get("type") != "advisory" or not cves or fm.get("exploited"):
        return False
    if any(str(cve.get("kev_status")).lower() == "true" for cve in cves):
        return False
    oldest_news = datetime.now(timezone.utc) - NEWS_FOR
    return all((date := published(cve["id"], deadline)) and date < oldest_news for cve in cves)


def main() -> int:
    briefs: list[dict] = []
    deadline = time.monotonic() + CVE_API_SECONDS
    for line in sys.stdin:
        path = line.strip()
        if not path or not path.endswith(".md"):
            continue
        fm = read(path)
        if not fm or not fm.get("slug"):
            continue
        if is_old_news(fm, deadline):
            print("not announced, public for more than %d days: %s (%s)" % (NEWS_FOR.days, fm["slug"], ", ".join(cve["id"] for cve in fm["cves"][:5])), file=sys.stderr)
            continue
        briefs.append(describe(fm))
    json.dump({"briefs": briefs}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
