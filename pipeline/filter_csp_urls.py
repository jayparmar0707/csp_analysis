# -*- coding: utf-8 -*-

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
from get_stats import get_stats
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
    
def is_valid_domain(url):
    domain_regex = r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)$"
    return re.match(domain_regex, url) is not None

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
        total=1, connect=1, read=1,
        backoff_factor=0.2,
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
def probe_url(url, dataset, dataset_csv, visit_id, timeout=(5, 10)):

    orig = normalize_url(url)
    debug(f"[probe] URL={orig}")

    host = host_of(orig)

    with host_sems[host]:
        session = make_session()
        session.max_redirects = 5

        tried_http = False
        ssl_fallback = False

        def do_get(u, verify=True):
            if verify:
                return session.get(u, timeout=(5, 10), allow_redirects=True)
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
    concurrency=128,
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
        
    # No resume: if output exists, delete and start fresh
    if os.path.exists(output_path):
        os.remove(output_path)
        print(f"[filter] Removed existing output file: {output_path}")
    
    # Just filter to valid domains
    urls = [x for x in urls if is_valid_domain(x)]
    print(f"[filter] Valid domains to crawl: {len(urls)}")



    file_exists = os.path.exists(output_path)
    
    url_len = len(urls)

    with open(output_path, "w", newline="", encoding="utf-8", buffering=1) as fout:
        writer = csv.DictWriter(fout, FIELDNAMES, extrasaction="ignore")
        writer.writeheader()

        debug("[filter] Starting thread pool...")
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = {
                executor.submit(probe_url, u, dataset_name, dataset_csv, visit_id): u
                for u in urls
            }

            for i, future in enumerate(tqdm(as_completed(futures), total=len(futures), desc="Probing"), start=1):
                if i == 5000:
                    continue
                try:
                    result = future.result(timeout=45.0)  # not a tuple
                except Exception as e:
                    u = futures[future]
                    result = base_result(u, normalize_url(u), dataset_name, dataset_csv, visit_id)
                    result["error"] = f"future-timeout-or-error: {e}"
                writer.writerow(result)
                if (i % 25) == 0:
                    fout.flush()


    print(f"\n[filter] Finished. Saved → {output_path}")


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
