#!/usr/bin/env python3
"""Check taxonomy and vendor-subscription links in generated detail pages."""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
from html.parser import HTMLParser
import os
from pathlib import Path
import sys
from urllib.parse import unquote, urlsplit

DETAIL_SECTIONS = ("briefs", "coverage", "advisory", "rumours", "threats")


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


def check_pages(args: tuple[Path, list[Path]]) -> tuple[int, list[str]]:
    root, pages = args
    taxonomy_links = 0
    errors: list[str] = []
    for page in pages:
        parser = Links()
        parser.feed(page.read_text(encoding="utf-8"))
        for href in parser.hrefs:
            parsed = urlsplit(href)
            path = unquote(parsed.path)
            if not parsed.netloc and path.startswith(("/vendors/", "/products/")):
                taxonomy_links += 1
                target = root / path.lstrip("/") / "index.html"
                if not target.is_file():
                    errors.append(f"{page}: taxonomy link has no generated target: {href}")
            if not parsed.netloc and path == "/subscribe/" and parsed.query:
                target = root / "subscribe" / "index.html"
                if not target.is_file():
                    errors.append(f"{page}: vendor subscription link target is missing")
    return taxonomy_links, errors


def check(root: Path, workers: int = 1) -> list[str]:
    errors: list[str] = []
    pages = [p for section in DETAIL_SECTIONS for p in (root / section).rglob("*.html")]
    pages.extend(p for p in (root / "vendors").glob("*/index.html") if p.is_file())
    if not pages:
        return [f"no generated detail pages found under {root}"]
    taxonomy_links = 0
    # Batching limits process-pool overhead while preserving page and error order.
    batches = [(root, pages[i:i + 64]) for i in range(0, len(pages), 64)]
    if workers == 1 or len(batches) == 1:
        results = map(check_pages, batches)
        for count, page_errors in results:
            taxonomy_links += count
            errors.extend(page_errors)
    else:
        with ProcessPoolExecutor(max_workers=workers) as executor:
            for count, page_errors in executor.map(check_pages, batches):
                taxonomy_links += count
                errors.extend(page_errors)
    if taxonomy_links == 0:
        errors.append("no taxonomy links found in generated detail pages")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, nargs="?", default=Path("site/public"))
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("workers must be positive")
    root = args.root
    errors = check(root, workers=args.workers)
    if errors:
        print("taxonomy link contract failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(f"taxonomy link contract: validated generated detail pages under {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
