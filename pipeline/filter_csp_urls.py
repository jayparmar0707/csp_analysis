import re
import os
import requests
import argparse
import warnings
from tqdm import tqdm
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from publicsuffix2 import PublicSuffixList
from datetime import datetime, timezone

# SSL + Retry Handling
import certifi
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib3.exceptions import InsecureRequestWarning

from get_urls import get_urls
from threading import BoundedSemaphore
from collections import defaultdict

# ---------------------------
# CONFIG / GLOBAL OBJECTS
# ---------------------------
HOST_LIMIT = 4
host_sems = defaultdict(lambda: BoundedSemaphore(HOST_LIMIT))
psl = PublicSuffixList()

CSP_HEADERS = [
    "Content-Security-Policy", "content-security-policy",
    "X-Content-Security-Policy", "X-WebKit-CSP"
]

REPORT_ONLY_HEADERS = [
    "Content-Security-Policy-Report-Only",
    "content-security-policy-report-only"
]

FIELDNAMES = [
    "dataset", "dataset_csv", "visit_id", "fetched_at",
    "input_url", "url", "final_url", "redirect_chain_len", "status_code", "etld1",
    "csp_header_name", "csp_header_value",
    "csp_report_only_name", "csp_report_only_value",
    "meta_csp", "has_nonce",
    "sf_nonce","sf_strict_dynamic","sf_unsafe_inline","sf_unsafe_eval",
    "sf_wildcard","sf_uses_data","sf_uses_blob",
    "ssl_verify_fallback", "tried_http",
    "strict_transport_security","x_frame_options","x_content_type_options",
    "referrer_policy","permissions_policy",
    "error"
]

# ---------------------------
# UTILS
# ---------------------------
def debug(msg):
    """Unified debugging logger."""
    print(f"[DEBUG] {msg}")

def host_of(u):
    try:
        return urlparse(u).hostname or ""
    except:
        return ""

def etld1(url):
    try:
        host = urlparse(url).hostname or ""
        return psl.get_public_suffix(host)
    except:
        return ""

def normalize_url(u):
    u = str(u).strip()
    parsed = urlparse(u)
    if parsed.scheme in ("http", "https"):
        return u
    return f"https://{u}"

# ---------------------------
# HTML Parsing
# ---------------------------
def extract_meta_csp(html_text, content_type):
    if not html_text:
        return ""
    ct = (content_type or "").lower()

    if "xml" in ct or html_text.lstrip().startswith("<?xml"):
        return ""

    try:
        soup = BeautifulSoup(html_text, "lxml")
    except Exception:
        soup = BeautifulSoup(html_text, "html.parser")

    metas = soup.find_all("meta", attrs={"http-equiv": True, "content": True})
    for m in metas:
        try:
            if m["http-equiv"].lower() == "content-security-policy":
                return m["content"]
        except:
            pass
    return ""

# ---------------------------
# CSP Parsing
# ---------------------------
def parse_directives(policy):
    d = {}
    if not policy:
        return d
    for block in policy.split(";"):
        block = block.strip()
        if not block:
            continue
        parts = block.split()
        d[parts[0]] = parts[1:]
    return d

def script_flags(policy):
    d = parse_directives(policy)
    srcs = " ".join(d.get("script-src", []) + d.get("script-src-elem", []))

    def has(t): return re.search(r"(?i)"+re.escape(t), srcs or "") is not None

    return {
        "sf_nonce": has("nonce-"),
        "sf_strict_dynamic": has("'strict-dynamic'"),
        "sf_unsafe_inline": has("'unsafe-inline'"),
        "sf_unsafe_eval": has("'unsafe-eval'"),
        "sf_wildcard": "*" in srcs,
        "sf_uses_data": "data:" in srcs,
        "sf_uses_blob": "blob:" in srcs,
    }

def contains_nonce(csp):
    return bool("nonce-" in str(csp))

def get_csp_from_resp(resp):
    for h in CSP_HEADERS:
        if h in resp.headers:
            return h, resp.headers[h]
    return "", ""

def get_report_only(resp):
    for h in REPORT_ONLY_HEADERS:
        if h in resp.headers:
            return h, resp.headers[h]
    return "", ""

# ---------------------------
# HTTP Session
# ---------------------------
SESSION_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        " AppleWebKit/537.36 (KHTML, like Gecko)"
        " Chrome/121.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive"
}

def make_session():
    s = requests.Session()
    s.headers.update(SESSION_HEADERS)
    s.verify = certifi.where()

    retry = Retry(
        total=2, connect=2, read=2,
        backoff_factor=0.3,
        status_forcelist=[429,500,502,503,504],
        allowed_methods=["GET","HEAD","OPTIONS"]
    )
    adapter = HTTPAdapter(pool_connections=100, pool_maxsize=100, max_retries=retry)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s

# ---------------------------
# RESULT TEMPLATE
# ---------------------------
def base_result(input_url, orig, dataset, dataset_csv, visit_id):
    return {
        k: "" for k in FIELDNAMES
    } | {
        "dataset": dataset,
        "dataset_csv": dataset_csv,
        "visit_id": visit_id,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "input_url": input_url,
        "url": orig,
        "etld1": etld1(orig),
        "ssl_verify_fallback": False,
        "tried_http": False,
        "sf_nonce": False, "sf_strict_dynamic": False, "sf_unsafe_inline": False,
        "sf_unsafe_eval": False, "sf_wildcard": False,
        "sf_uses_data": False, "sf_uses_blob": False,
    }

# ---------------------------
# PROBE FUNCTION
# ---------------------------
def probe_url(url, dataset, dataset_csv, visit_id, timeout=15):

    orig = normalize_url(url)
    debug(f"[probe] URL={orig}")

    host = host_of(orig)

    with host_sems[host]:
        session = make_session()
        tried_http = False
        ssl_fallback = False

        def do_get(u, verify=True):
            if verify:
                return session.get(u, timeout=timeout, allow_redirects=True)
            else:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", InsecureRequestWarning)
                    return session.get(u, timeout=timeout, allow_redirects=True, verify=False)

        # -- Attempt HTTPS then fallback logic
        try:
            resp = do_get(orig, verify=True)

        except requests.exceptions.SSLError:
            ssl_fallback = True
            debug(f"[probe] SSL failure on {orig}, retrying with verify=False")
            try:
                resp = do_get(orig, verify=False)

            except Exception:
                if orig.startswith("https://"):
                    tried_http = True
                    debug(f"[probe] Trying HTTP fallback for {orig}")
                    try:
                        resp = do_get("http://" + orig[8:], verify=False)
                    except Exception as e3:
                        out = base_result(url, orig, dataset, dataset_csv, visit_id)
                        out["error"] = f"SSL+HTTP fail: {str(e3)}"
                        return out
                else:
                    out = base_result(url, orig, dataset, dataset_csv, visit_id)
                    out["error"] = "SSL failure"
                    return out

        except Exception as e:
            if orig.startswith("https://"):
                tried_http = True
                debug(f"[probe] HTTPS failed, using HTTP fallback for {orig}")
                try:
                    resp = do_get("http://" + orig[8:], verify=False)
                except Exception as e2:
                    out = base_result(url, orig, dataset, dataset_csv, visit_id)
                    out["error"] = f"https+http fail: {e} / {e2}"
                    return out
            else:
                out = base_result(url, orig, dataset, dataset_csv, visit_id)
                out["error"] = str(e)
                return out

        # ------ SUCCESS PATH ------
        out = base_result(url, orig, dataset, dataset_csv, visit_id)
        out["ssl_verify_fallback"] = ssl_fallback
        out["tried_http"] = tried_http

        final_url = resp.url
        out["final_url"] = final_url
        out["redirect_chain_len"] = len(resp.history)
        out["status_code"] = resp.status_code
        out["etld1"] = etld1(final_url)

        hname, hvalue = get_csp_from_resp(resp)
        roname, rovalue = get_report_only(resp)
        meta_csp = extract_meta_csp(resp.text, resp.headers.get("Content-Type",""))

        effective = hvalue or meta_csp or rovalue
        flags = script_flags(effective)

        out |= {
            "csp_header_name": hname,
            "csp_header_value": hvalue,
            "csp_report_only_name": roname,
            "csp_report_only_value": rovalue,
            "meta_csp": meta_csp,
            "has_nonce": contains_nonce(effective),
            **flags,
            "strict_transport_security": resp.headers.get("Strict-Transport-Security",""),
            "x_frame_options": resp.headers.get("X-Frame-Options",""),
            "x_content_type_options": resp.headers.get("X-Content-Type-Options",""),
            "referrer_policy": resp.headers.get("Referrer-Policy",""),
            "permissions_policy": resp.headers.get("Permissions-Policy",""),
        }

        debug(f"[probe] Success status={resp.status_code} url={final_url}")
        return out

# ---------------------------
# MAIN CRAWLER
# ---------------------------
def filter_csp_urls(
    input_dir="./input",
    output_path="./output/urls_with_csp.csv",
    concurrency=32,
    dataset_name="github1000",
    dataset_csv="github1000.csv",
    in_rows=0,
    out_rows=5000,
    chunks=0,
    visit_id=1
):
    debug("[filter] Loading URLs...")
    urls = get_urls(input_dir, only_file=dataset_csv)
    
    debug(f"[filter] Loaded {len(urls)} URLs from {dataset_csv}")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    if chunks > 0 and in_rows > 0:
        raise Exception("Cannot use both chunks and in_rows")

    with open(output_path, "w", newline="", encoding="utf-8") as fout:
        writer = csv.DictWriter(fout, FIELDNAMES, extrasaction="ignore")
        writer.writeheader()

        debug("[filter] Starting thread pool...")
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = {
                executor.submit(probe_url, u, dataset_name, dataset_csv, visit_id): u
                for u in urls
            }

            for future in tqdm(as_completed(futures), total=len(futures), desc="Probing"):
                result = future.result()
                writer.writerow(result)

    print(f"\n[filter] Finished. Saved → {output_path}")

# ---------------------------
# STATS
# ---------------------------
def get_stats(csv_path="output/urls_with_csp.csv"):
    import pandas as pd
    from urllib.parse import urlparse

    print(f"[stats] Loading {csv_path} ...")
    df = pd.read_csv(csv_path)
    print(f"[stats] Rows: {len(df)}")

    # Normalize error column
    if "error" not in df.columns:
        df["error"] = ""
    df["error"] = df["error"].fillna("")

    # -----------------------------
    # Basic
    # -----------------------------
    n_err = (df["error"] != "").sum()
    print("\n=== Basic ===")
    print(f"Total rows: {len(df)}")
    print(f"Rows with error: {n_err} ({n_err / max(len(df),1):.2%})")

    # Dataset / visit breakdown if present
    ds_cols = [c for c in ["dataset", "dataset_csv", "visit_id"] if c in df.columns]
    if ds_cols:
        print("\n=== Rows by dataset / visit ===")
        print(df.groupby(ds_cols).size())

    # -----------------------------
    # Status codes
    # -----------------------------
    print("\n=== Status Codes (top 20) ===")
    print(df["status_code"].fillna("").astype(str).value_counts().head(20))

    # -----------------------------
    # Raw error distribution
    # -----------------------------
    err_df = df[df["error"] != ""]
    print("\n=== Raw error distribution (top 20) ===")
    if not err_df.empty:
        print(err_df["error"].value_counts().head(20))
    else:
        print("No errors 🎉")

    # -----------------------------
    # Error buckets (non-overlapping)
    # -----------------------------
    print("\n=== Error buckets ===")
    if not err_df.empty:
        patterns = [
            ("TLS/SSL",        r"SSL|CERTIFICATE|TLS"),
            ("Timeout",        r"timed out|ConnectTimeout"),
            ("DNS failure",    r"NameResolutionError|getaddrinfo failed"),
            ("429/503 rate",   r"too many 429 error responses|too many 503 error responses"),
            ("Connection err", r"Failed to establish a new connection|Connection aborted|Max retries exceeded"),
        ]

        # Each row gets at most one bucket, assigned in priority order
        err_df = err_df.copy()
        err_df["bucket"] = "Other/uncategorized"

        for label, pat in patterns:
            mask = err_df["bucket"].eq("Other/uncategorized") & \
                   err_df["error"].str.contains(pat, case=False, regex=True, na=False)
            err_df.loc[mask, "bucket"] = label

        print(err_df["bucket"].value_counts())
    else:
        print("No errors to bucket 🎉")

    # -----------------------------
    # SSL / HTTP fallback usage
    # -----------------------------
    for col in ["ssl_verify_fallback", "tried_http"]:
        if col in df.columns:
            print(f"\n=== {col} ===")
            print(df[col].fillna(False).value_counts())
        else:
            print(f"\n=== {col} ===")
            print("Column missing")

    # -----------------------------
    # CSP presence by status code
    # -----------------------------
    hdr = df.get("csp_header_value", "").fillna("")
    meta = df.get("meta_csp", "").fillna("")
    rep  = df.get("csp_report_only_value", "").fillna("")
    has_csp = (hdr != "") | (meta != "") | (rep != "")

    print("\n=== CSP presence ===")
    for code in [200, 403, 400, 404]:
        mask = df["status_code"] == code
        if mask.any():
            pct = has_csp[mask].mean() * 100
            print(f"CSP on HTTP {code}s: {pct:.2f}% (n={mask.sum()})")
    overall_pct = has_csp.mean() * 100
    print(f"CSP overall: {overall_pct:.2f}%")

    # -----------------------------
    # Nonce coverage
    # -----------------------------
    eff = hdr.where(hdr != "", meta)
    eff = eff.where(eff != "", rep)
    has_nonce = eff.str.contains(r"nonce-", case=False, regex=True, na=False)

    print("\n=== Nonce coverage ===")
    mask200 = df["status_code"] == 200
    if mask200.any():
        pct_nonce_200 = has_nonce[mask200].mean() * 100
        print(f"Nonce present on HTTP 200s: {pct_nonce_200:.2f}% (n={mask200.sum()})")
    print(f"Nonce present overall: {has_nonce.mean() * 100:.2f}%")

    # -----------------------------
    # Top error hosts
    # -----------------------------
    print("\n=== Top error hosts ===")
    df["host"] = df["final_url"].fillna(df["url"]).astype(str).apply(
        lambda u: urlparse(u).hostname or ""
    )
    if not err_df.empty:
        print(
            df[df["error"] != ""]
            .groupby("host")["error"]
            .count()
            .sort_values(ascending=False)
            .head(15)
        )

    # -----------------------------
    # Example nonce candidates
    # -----------------------------
    print("\n=== Example nonce candidates (top 10) ===")
    cand = df[has_nonce & df["status_code"].between(200, 399, inclusive="both")]
    print(cand[["final_url", "csp_header_value"]].head(10))



# ---------------------------
# ENTRY POINT
# ---------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Crawl and analyze CSP URLs")
    parser.add_argument("--input", type=str, default="input/github1000.csv", help="Path to input CSV file")
    parser.add_argument("--output", type=str, default="output/urls_with_csp.csv", help="Path to output CSV file")
    parser.add_argument("--stats-only", action="store_true", help="Only run stats, no crawl")
    parser.add_argument("--concurrency", type=int, default=128, help="Number of concurrent requests")
    parser.add_argument("--visit-id", type=int, default=1, help="Visit ID")
    parser.add_argument("--in-rows", type=int, default=0, help="Number of rows to sample from input dataset")
    parser.add_argument("--out-rows", type=int, default=5000, help="Number of rows to sample from output dataset")
    parser.add_argument("--chunks", type=int, default=0, help="Number of chunks to split the dataset into")
    args = parser.parse_args()

    if args.stats_only:
        print("[main] Starting stats only")
        get_stats(args.output)
    else:
        print("[main] Starting crawl + stats")
        filter_csp_urls(
            input_dir=os.path.dirname(args.input),
            output_path=args.output,
            concurrency=args.concurrency,
            dataset_name=os.path.basename(args.input).split(".")[0],
            dataset_csv=os.path.basename(args.input),
            in_rows=args.in_rows,
            out_rows=args.out_rows,
            chunks=args.chunks,
            visit_id=args.visit_id,
        )
