#!/usr/bin/env python3
# nonce_spotcheck.py
# Usage:
#   python nonce_spotcheck.py --csv ./output/urls_with_csp.csv --out out_nonce/ --n 40 --workers 16

import argparse, os, time, re, requests, warnings, random
import pandas as pd
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from tqdm import tqdm
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
      "AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/120.0.0.0 Safari/537.36")


def extract_header_nonce(csp_header: str):
    if not csp_header:
        return None
    m = re.search(r"nonce-([A-Za-z0-9+/=:-]+)", csp_header)
    return m.group(1) if m else None


def extract_html_nonces(html: str):
    soup = BeautifulSoup(html or "", "lxml")
    vals = []
    for s in soup.find_all("script"):
        if s.has_attr("nonce"):
            vals.append(s["nonce"])
    return vals


def fetch_one(url: str, timeout: int = 12):
    """
    Fetch a single URL and extract CSP nonce + HTML nonces.

    This is designed to be safely used from multiple threads.
    """
    headers = {"User-Agent": UA}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        status = resp.status_code
        csp = (
            resp.headers.get("Content-Security-Policy")
            or resp.headers.get("content-security-policy")
            or ""
        )
        header_nonce = extract_header_nonce(csp)
        html_nonces = extract_html_nonces(resp.text)
        matched = (header_nonce in html_nonces) if header_nonce else None

        return {
            "url": url,
            "status": status,
            "header_nonce": header_nonce or "",
            "n_script_nonce_tags": len(html_nonces),
            "matched_header_nonce_in_html": matched if matched is not None else "",
            "example_html_nonce": html_nonces[0] if html_nonces else "",
            "error": "",
        }
    except Exception as e:
        return {
            "url": url,
            "status": "",
            "header_nonce": "",
            "n_script_nonce_tags": "",
            "matched_header_nonce_in_html": "",
            "example_html_nonce": "",
            "error": str(e),
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="./output/urls_with_csp.csv")
    ap.add_argument("--out", default="out_nonce")
    ap.add_argument("--n", type=int, default=None, help="sample size")
    ap.add_argument(
        "--workers",
        type=int,
        default=16,
        help="number of parallel workers (threads) for HTTP requests",
    )
    args = ap.parse_args()
    
    out_dir = os.path.dirname(args.out)
    os.makedirs(out_dir, exist_ok=True)

    df = pd.read_csv(args.csv)
    
    print(df.head())

    if args.n is None:
        args.n = len(df)

    # Effective CSP
    header = df.get("csp_header_value", pd.Series([""] * len(df))).fillna("")
    meta = df.get("meta_csp", pd.Series([""] * len(df))).fillna("")
    rep = df.get("csp_report_only_value", pd.Series([""] * len(df))).fillna("")
    eff = header.where(header.str.len() > 0, meta).where(lambda s: s.str.len() > 0, rep)
    df["effective_csp"] = eff

    # Filter candidates that suggest nonce/strict-dynamic
    candidates = df[
        df["effective_csp"].str.contains(
            r"nonce-|\'strict-dynamic\'", case=False, regex=True, na=False
        )
    ].copy()

    # Sample
    if len(candidates) > args.n:
        candidates = candidates.sample(args.n, random_state=42)
        
    print(candidates.columns)

    # Decide which URL column to use (prefer final_url if present)
    if "final_url" in candidates.columns:
        candidates["target_url"] = candidates["final_url"].fillna(candidates["url"])
    else:
        candidates["target_url"] = candidates["url"]

    urls = candidates["target_url"].astype(str).tolist()

    rows = []
    if urls:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futures = [ex.submit(fetch_one, u) for u in urls]
            for fut in tqdm(
                as_completed(futures),
                total=len(futures),
                desc="Nonce spot-check",
            ):
                rows.append(fut.result())

    
    pd.DataFrame(rows).to_csv(args.out, index=False)
    print("Wrote:", args.out)


if __name__ == "__main__":
    # Suppress lxml HTML parser recovery warnings, if any
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        main()
