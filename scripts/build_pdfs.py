"""Render the submission documents in docs/submission/ to PDF (and the diagram to PNG).

Uses a headless Chromium browser (Chrome, Edge or Chromium); no Python packages needed.

    python scripts/build_pdfs.py            # writes docs/submission/out/
    CHROME=/path/to/chrome python scripts/build_pdfs.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "docs" / "submission"
OUT = SRC / "out"

DOCUMENTS = {
    "proposal.html": "Dwarpal-Technical-Proposal.pdf",
    "evaluation-report.html": "Dwarpal-Security-Evaluation-Report.pdf",
    "supplementary-index.html": "Dwarpal-Supplementary-Materials-Index.pdf",
    "architecture.html": "Dwarpal-Architecture-Diagram.pdf",
}

CANDIDATES = [
    os.environ.get("CHROME", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
]


def find_browser() -> str:
    for c in CANDIDATES:
        if not c:
            continue
        if Path(c).is_file():
            return c
        found = shutil.which(c)
        if found:
            return found
    sys.exit("no Chromium-based browser found; set CHROME=/path/to/chrome")


def run(browser: str, profile: str, *args: str) -> None:
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}", *args]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)


def main() -> None:
    browser = find_browser()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as profile:
        for src, dst in DOCUMENTS.items():
            target = OUT / dst
            run(browser, profile, "--no-pdf-header-footer", f"--print-to-pdf={target}", (SRC / src).as_uri())
            print(f"wrote {target.relative_to(ROOT)}")
        png = OUT / "Dwarpal-Architecture-Diagram.png"
        run(browser, profile, "--hide-scrollbars", "--force-device-scale-factor=2", "--window-size=1240,720",
            f"--screenshot={png}", (SRC / "architecture.svg").as_uri())
        print(f"wrote {png.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
