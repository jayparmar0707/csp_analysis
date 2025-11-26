import argparse

# ---------------------------
# STATS
# ---------------------------
def get_stats(csv_path="output/urls_with_csp.csv"):
    import pandas as pd
    from urllib.parse import urlparse

    print("="*80)
    print(f"[DEBUG] Starting get_stats()")
    print(f"[DEBUG] CSV path = {csv_path}")
    print("="*80)

    # Load CSV
    print(f"[DEBUG] Loading CSV...")
    df = pd.read_csv(csv_path, low_memory=False)
    print(f"[DEBUG] Loaded. Shape = {df.shape}")

    # Normalize error column
    if "error" not in df.columns:
        print("[DEBUG] Column 'error' missing, creating empty column")
        df["error"] = ""
    else:
        print("[DEBUG] 'error' column found")

    df["error"] = df["error"].fillna("")
    print(f"[DEBUG] Error rows count = {(df['error'] != '').sum()}")

    # -----------------------------
    # Basic
    # -----------------------------
    print("\n=== Basic ===")
    total = len(df)
    n_err = (df["error"] != "").sum()
    print(f"Total rows: {total}")
    print(f"Rows with error: {n_err} ({n_err/max(total,1):.2%})")

    # Dataset breakdown
    ds_cols = [c for c in ["dataset", "dataset_csv", "visit_id"] if c in df.columns]
    print(f"[DEBUG] Dataset columns found = {ds_cols}")
    if ds_cols:
        print("\n=== Rows by dataset / visit ===")
        print(df.groupby(ds_cols).size())

    # -----------------------------
    # Status codes
    # -----------------------------
    print("\n=== Status Codes (top 20) ===")
    if "status_code" not in df.columns:
        print("[DEBUG] WARNING: 'status_code' column missing")
    else:
        print(f"[DEBUG] Unique status codes = {df['status_code'].nunique()}")
    print(df["status_code"].fillna("").astype(str).value_counts().head(20))

    # -----------------------------
    # Raw error distribution
    # -----------------------------
    print("\n=== Raw error distribution (top 20) ===")
    err_df = df[df["error"] != ""]
    print(f"[DEBUG] err_df rows = {len(err_df)}")
    if not err_df.empty:
        print(err_df["error"].value_counts().head(20))
    else:
        print("No errors ??")

    # -----------------------------
    # Error buckets
    # -----------------------------
    print("\n=== Error buckets ===")
    if not err_df.empty:
        print("[DEBUG] Assigning error buckets")

        patterns = [
            ("TLS/SSL",        r"SSL|CERTIFICATE|TLS"),
            ("Timeout",        r"timed out|ConnectTimeout"),
            ("DNS failure",    r"NameResolutionError|getaddrinfo failed"),
            ("429/503 rate",   r"too many 429 error responses|too many 503 error responses"),
            ("Connection err", r"Failed to establish a new connection|Connection aborted|Max retries exceeded"),
        ]

        err_df = err_df.copy()
        err_df["bucket"] = "Other/uncategorized"

        for label, pat in patterns:
            mask = err_df["bucket"].eq("Other/uncategorized") & \
                   err_df["error"].str.contains(pat, case=False, regex=True, na=False)
            count = mask.sum()
            print(f"[DEBUG] Bucket '{label}' matched {count} rows")
            err_df.loc[mask, "bucket"] = label

        print(err_df["bucket"].value_counts())
    else:
        print("No errors to bucket ??")

    # -----------------------------
    # SSL / HTTP fallback usage
    # -----------------------------
    for col in ["ssl_verify_fallback", "tried_http"]:
        print(f"\n=== {col} ===")
        if col in df.columns:
            print(f"[DEBUG] Column '{col}' found")
            print(df[col].fillna(False).value_counts())
        else:
            print(f"[DEBUG] Column '{col}' missing")
            print("Column missing")

    # -----------------------------
    # CSP presence
    # -----------------------------
    print("\n=== CSP presence ===")
    print("[DEBUG] Checking CSP header fields")

    hdr  = df.get("csp_header_value", "").fillna("")
    meta = df.get("meta_csp", "").fillna("")
    rep  = df.get("csp_report_only_value", "").fillna("")

    has_csp = (hdr != "") | (meta != "") | (rep != "")
    print(f"[DEBUG] Total CSP-present rows = {has_csp.sum()}")

    for code in [200, 403, 400, 404]:
        mask = df["status_code"] == code
        print(f"[DEBUG] Rows with code {code}: {mask.sum()}")
        if mask.any():
            pct = has_csp[mask].mean() * 100
            print(f"CSP on HTTP {code}s: {pct:.2f}% (n={mask.sum()})")

    print(f"CSP overall: {has_csp.mean() * 100:.2f}%")

    # -----------------------------
    # Nonce coverage
    # -----------------------------
    print("\n=== Nonce coverage ===")
    eff = hdr.where(hdr != "", meta)
    eff = eff.where(eff != "", rep)

    has_nonce = eff.str.contains(r"nonce-", case=False, regex=True, na=False)

    print(f"[DEBUG] Total nonce rows = {has_nonce.sum()}")

    mask200 = df["status_code"] == 200
    print(f"[DEBUG] Rows with status 200: {mask200.sum()}")
    if mask200.any():
        print(f"Nonce present on HTTP 200s: {has_nonce[mask200].mean() * 100:.2f}%")
    print(f"Nonce present overall: {has_nonce.mean() * 100:.2f}%")

    # -----------------------------
    # Top error hosts
    # -----------------------------
    print("\n=== Top error hosts ===")
    print("[DEBUG] Extracting hosts")
    df["host"] = df["final_url"].fillna(df["url"]).astype(str).apply(
        lambda u: urlparse(u).hostname or ""
    )

    if not err_df.empty:
        host_counts = (
            df[df["error"] != ""]
            .groupby("host")["error"]
            .count()
            .sort_values(ascending=False)
            .head(15)
        )
        print(host_counts)
    else:
        print("No error hosts ??")

    # -----------------------------
    # Nonce examples
    # -----------------------------
    print("\n=== Example nonce candidates (top 10) ===")
    cand = df[has_nonce & df["status_code"].between(200, 399, inclusive="both")]
    print(f"[DEBUG] Nonce candidate count = {len(cand)}")
    print(cand[["final_url", "csp_header_value"]].head(10))

    print("="*80)
    print("[DEBUG] Finished get_stats()")
    print("="*80)


# CLI
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Crawl and analyze CSP URLs")
    parser.add_argument("--output", type=str, default="output/urls_with_csp.csv", help="Path to output CSV file")
    args = parser.parse_args()

    get_stats(args.output)
