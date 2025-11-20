"""
sandbox_validation.py

Small helper script to validate CSP nonce handling on the local
Flask sandbox endpoints (/unique, /reused, /inject).

It:
  - Fetches each sandbox URL
  - Captures status code and CSP header
  - Extracts all <script nonce="..."> attributes from the HTML
  - Compares header-declared nonces with DOM nonces
  - Writes a CSV summary for quick inspection

Usage (from project root):
    python -m measurement.sandbox_validation
or
    python measurement/sandbox_validation.py

Optionally:
    python measurement/sandbox_validation.py --base-url http://127.0.0.1:5000 \
        --out sandbox_validation_results.csv
"""

import argparse
import csv
import re
from typing import List, Tuple

import requests
from bs4 import BeautifulSoup


def extract_header_nonces(csp_header: str) -> List[str]:
    """
    Extract nonce values from a CSP header string.

    Looks for tokens like: 'nonce-<value>'
    and returns the <value> parts.
    """
    if not csp_header:
        return []
    # Matches: 'nonce-.....' with anything except quote/semicolon/space
    pattern = r"'nonce-([^';\s]+)'"
    return re.findall(pattern, csp_header)


def extract_dom_nonces(html: str) -> List[str]:
    """
    Extract nonce attributes from all <script> tags in the HTML.
    """
    soup = BeautifulSoup(html, "html.parser")
    nonces = []
    for script in soup.find_all("script"):
        nonce_val = script.get("nonce")
        if nonce_val is not None:
            nonces.append(nonce_val)
    return nonces


def fetch_and_analyze(url: str, timeout: int = 10) -> Tuple[dict, str]:
    """
    Fetch a URL and compute nonce information.

    Returns:
        row_dict: dict with summary info for CSV
        debug_str: human-readable string for console output
    """
    try:
        resp = requests.get(url, timeout=timeout)
        status = resp.status_code
        csp = resp.headers.get("Content-Security-Policy", "")

        header_nonces = extract_header_nonces(csp)
        dom_nonces = extract_dom_nonces(resp.text)

        # any overlap?
        match = bool(set(header_nonces) & set(dom_nonces))

        row = {
            "url": url,
            "status_code": status,
            "csp_header": csp,
            "header_nonces": ";".join(header_nonces),
            "dom_nonces": ";".join(dom_nonces),
            "any_header_dom_match": int(match),
        }

        debug = (
            f"[{status}] {url}\n"
            f"  CSP: {csp or '<none>'}\n"
            f"  Header nonces: {header_nonces or '[]'}\n"
            f"  DOM nonces:    {dom_nonces or '[]'}\n"
            f"  Any match?     {'YES' if match else 'NO'}\n"
        )
        return row, debug

    except Exception as e:
        row = {
            "url": url,
            "status_code": -1,
            "csp_header": "",
            "header_nonces": "",
            "dom_nonces": "",
            "any_header_dom_match": 0,
        }
        debug = f"[ERROR] {url} -> {e}"
        return row, debug


def main():
    parser = argparse.ArgumentParser(
        description="Validate CSP nonce handling on local sandbox endpoints."
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:5000",
        help="Base URL where the Flask sandbox is running.",
    )
    parser.add_argument(
        "--out",
        default="sandbox_validation_results.csv",
        help="Output CSV file path (relative to project root).",
    )
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    endpoints = ["/unique", "/reused", "/inject"]
    urls = [base + ep for ep in endpoints]

    rows: List[dict] = []

    print("=== CSP Sandbox Validation ===")
    print(f"Base URL: {base}")
    print("Endpoints:", ", ".join(endpoints))
    print("-------------------------------")

    for url in urls:
        row, debug = fetch_and_analyze(url)
        print(debug)
        rows.append(row)

    # Write CSV
    fieldnames = [
        "url",
        "status_code",
        "csp_header",
        "header_nonces",
        "dom_nonces",
        "any_header_dom_match",
    ]
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print("-------------------------------")
    print(f"Saved sandbox validation results to: {args.out}")


if __name__ == "__main__":
    main()
