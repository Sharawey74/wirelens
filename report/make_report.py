#!/usr/bin/env python3
"""make_report.py — build the WireLens report PDF from report/report.html.

Fills the code placeholders from the committed sources (git HEAD), writes
report/build/report.html, then prints it to report/build/
as WireLens_Report_Abdelrhman_Mohamed_231027247.pdf
with headless Chrome or Edge. Standard library only.

Placeholders in report.html:
    <!--SNIP:src/file.py:51-83-->   lines 51..83 of a file, numbered
    <!--CODE:src/file.py-->         the whole file, numbered

Usage (from the repo root):  python3 report/make_report.py
Set CHROME=/path/to/chrome to choose the browser.
"""
import html
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "report", "report.html")
OUT_DIR = os.path.join(ROOT, "report", "build")
OUT_HTML = os.path.join(OUT_DIR, "report.html")
OUT_PDF = os.path.join(OUT_DIR, "WireLens_Report_Abdelrhman_Mohamed_231027247.pdf")

BROWSERS = [
    os.environ.get("CHROME", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "google-chrome", "chromium", "chromium-browser", "microsoft-edge",
]


def source(path):
    """The committed version of a file, so stray local edits never reach the PDF."""
    try:
        out = subprocess.run(["git", "show", f"HEAD:{path}"], cwd=ROOT,
                             capture_output=True, check=True)
        text = out.stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            text = fh.read()
    return text.replace("\r\n", "\n").split("\n")


def numbered(lines, first):
    width = len(str(first + len(lines) - 1))
    return "\n".join(f'<span class="ln">{n:>{width}}</span>  {html.escape(line)}'
                     for n, line in enumerate(lines, first))


def snip(match):
    path, start, end = match.group(1), int(match.group(2)), int(match.group(3))
    lines = source(path)[start - 1:end]
    return f'<pre class="code">{numbered(lines, start)}</pre>'


def whole(match):
    lines = source(match.group(1))
    while lines and not lines[-1].strip():
        lines.pop()
    return f'<pre class="code full">{numbered(lines, 1)}</pre>'


def find_browser():
    for b in BROWSERS:
        if b and (os.path.isfile(b) or shutil.which(b)):
            return b
    raise SystemExit("[!] no Chrome or Edge found — set CHROME=/path/to/browser")


def main():
    with open(SRC, encoding="utf-8") as fh:
        page = fh.read()
    page = re.sub(r"<!--SNIP:([^:]+):(\d+)-(\d+)-->", snip, page)
    page = re.sub(r"<!--CODE:([^>]+?)-->", whole, page)
    page = page.replace('src="screenshots/', 'src="../screenshots/')

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT_HTML, "w", encoding="utf-8") as fh:
        fh.write(page)

    url = "file:///" + OUT_HTML.replace(os.sep, "/").lstrip("/")
    subprocess.run([find_browser(), "--headless=new", "--disable-gpu",
                    "--no-pdf-header-footer", "--run-all-compositor-stages-before-draw",
                    f"--print-to-pdf={OUT_PDF}", url],
                   check=True, capture_output=True)
    print(f"[+] {os.path.relpath(OUT_PDF, ROOT)}  ({os.path.getsize(OUT_PDF):,} bytes)")

    # One <div class="page"> must print as exactly one A4 page. More PDF pages
    # than page divs means a page overflowed and spilled onto the next sheet.
    expected = len(re.findall(r'<div class="page[ "]', page))
    with open(OUT_PDF, "rb") as fh:
        actual = len(re.findall(rb"/Type\s*/Page[^s]", fh.read()))
    print(f"    page divs: {expected}, PDF pages: {actual}")
    if expected and actual != expected:
        raise SystemExit("[!] a page overflowed — trim its content until the counts match")


if __name__ == "__main__":
    sys.exit(main())
