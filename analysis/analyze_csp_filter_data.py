#!/usr/bin/env python3
# enhance_security_plots.py
# Usage: python enhance_security_plots.py --csv output/urls_with_csp.csv --outdir out_sec/

import argparse, os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt

def s_col(df, name):
    return df[name].fillna("").astype(str) if name in df.columns else pd.Series([""]*len(df))

def make_security_flags(df: pd.DataFrame) -> pd.DataFrame:
    """
    Derive booleans and simple quality checks from security headers.
    Works even if some columns are missing (treated as empty).
    """
    hsts = s_col(df, "strict_transport_security")
    xfo  = s_col(df, "x_frame_options")
    xcto = s_col(df, "x_content_type_options")
    rp   = s_col(df, "referrer_policy")
    pp   = s_col(df, "permissions_policy")  # aka feature/perm policy

    # HSTS quality: present? preload? max-age >= 15552000 (180 days)
    has_hsts = hsts.str.len() > 0
    hsts_preload = hsts.str.contains(r"\bpreload\b", case=False, na=False)
    # extract max-age (first occurrence)
    hsts_ma = pd.to_numeric(
        hsts.str.extract(r"max-age\s*=\s*(\d+)", expand=False),
        errors="coerce"
    ).fillna(0).astype(int)
    hsts_ma_6m = hsts_ma >= 15552000

    # XFO: deny or sameorigin are protective (not perfect iframes but common)
    xfo_lower = xfo.str.lower()
    xfo_protect = xfo_lower.isin(["deny", "sameorigin"])

    # XCTO: must be "nosniff"
    xcto_nosniff = xcto.str.lower().str.contains(r"\bnosniff\b", na=False)

    # Referrer-Policy: any policy present is better than none; also mark strong ones
    rp_any = rp.str.len() > 0
    rp_strong = rp.str.lower().str.contains(
        r"\bno-referrer\b|\bstrict-origin-when-cross-origin\b", na=False
    )

    # Permissions-Policy: non-empty is a start (quality depends on directives)
    pp_any = pp.str.len() > 0

    out = pd.DataFrame({
        "has_hsts": has_hsts,
        "hsts_preload": hsts_preload,
        "hsts_ma_6m": hsts_ma_6m,
        "xfo_protect": xfo_protect,
        "xcto_nosniff": xcto_nosniff,
        "rp_any": rp_any,
        "rp_strong": rp_strong,
        "pp_any": pp_any,
    })
    return out

def csp_flags(df: pd.DataFrame) -> pd.DataFrame:
    eff = df.get("effective_csp")
    if eff is None:
        # build effective CSP from parts if needed
        header = df.get("csp_header_value", pd.Series([""]*len(df))).fillna("")
        meta   = df.get("meta_csp", pd.Series([""]*len(df))).fillna("")
        rep    = df.get("csp_report_only_value", pd.Series([""]*len(df))).fillna("")
        eff = header.where(header.str.len()>0, meta).where(lambda s: s.str.len()>0, rep)
    s = eff.fillna("").astype(str)
    return pd.DataFrame({
        "f_nonce":           s.str.contains(r"nonce-", case=False, na=False),
        "f_strict_dynamic":  s.str.contains(r"'strict-dynamic'", case=False, na=False),
        "f_unsafe_inline":   s.str.contains(r"'unsafe-inline'", case=False, na=False),
        "f_unsafe_eval":     s.str.contains(r"'unsafe-eval'", case=False, na=False),
        "f_wildcard":        s.str.contains(r"(?:^|\s)\*(?:\s|$)", case=False, na=False),
    })

def strictness_score(cf: pd.DataFrame) -> pd.Series:
    """
    A simple, explainable CSP score you can plot/correlate:
      +2 nonce, +2 strict-dynamic, -2 unsafe-inline, -1 unsafe-eval, -1 wildcard
    """
    score = (cf["f_nonce"].astype(int)*2
           + cf["f_strict_dynamic"].astype(int)*2
           - cf["f_unsafe_inline"].astype(int)*2
           - cf["f_unsafe_eval"].astype(int)
           - cf["f_wildcard"].astype(int))
    return score

def replace_file_extension(filepath, new_ext):
    """Replace the file extension with a new one."""
    # Remove leading dot if present
    new_ext = new_ext.lstrip('.')
    base, _ = os.path.splitext(filepath)
    return f"{base}.{new_ext}"

def bar_adoption(sec: pd.DataFrame, out_png: str):
    metrics = {
        "HSTS present": sec["has_hsts"].mean(),
        "HSTS max-age ≥ 6 mo": sec["hsts_ma_6m"].mean(),
        "HSTS preload": sec["hsts_preload"].mean(),
        "X-Frame-Options (protect)": sec["xfo_protect"].mean(),
        "X-Content-Type-Options nosniff": sec["xcto_nosniff"].mean(),
        "Referrer-Policy (any)": sec["rp_any"].mean(),
        "Referrer-Policy (strong)": sec["rp_strong"].mean(),
        "Permissions-Policy (any)": sec["pp_any"].mean(),
    }
    s = (pd.Series(metrics)*100).round(2)
    plt.figure(figsize=(8,4))
    s.sort_values(ascending=False).plot(kind="bar")
    plt.ylabel("Adoption (% of URLs)")
    plt.title("Adoption of Security Headers")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()

def compare_groups(cf: pd.DataFrame, sec: pd.DataFrame, out_png: str):
    """
    Compare CSP risky directives in two cohorts: with vs without HSTS (or pick another header).
    """
    grp = pd.concat([cf, sec], axis=1)
    def pct(s): return (s.mean()*100).round(2)

    rows = []
    for label, subset in [("HSTS=yes", grp[sec["has_hsts"]]), ("HSTS=no", grp[~sec["has_hsts"]])]:
        rows.append((label, "unsafe-inline", pct(subset["f_unsafe_inline"])))
        rows.append((label, "unsafe-eval", pct(subset["f_unsafe_eval"])))
        rows.append((label, "wildcard *", pct(subset["f_wildcard"])))
        rows.append((label, "nonce", pct(subset["f_nonce"])))
        rows.append((label, "strict-dynamic", pct(subset["f_strict_dynamic"])))
    plot_df = pd.DataFrame(rows, columns=["group","feature","percent"])

    # grouped bar
    pivot = plot_df.pivot(index="feature", columns="group", values="percent").fillna(0)
    pivot = pivot.loc[["unsafe-inline","unsafe-eval","wildcard *","nonce","strict-dynamic"]]
    pivot.plot(kind="bar", figsize=(8,4))
    plt.ylabel("Percent of URLs")
    plt.title("CSP features by HSTS cohort")
    plt.xticks(rotation=0)
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()

def corr_heatmap(cf: pd.DataFrame, sec: pd.DataFrame, out_png: str):
    """
    Correlate CSP strictness with other headers. Pearson on binary/ordinal.
    """
    df = pd.DataFrame({
        "strictness": strictness_score(cf),
        "has_hsts": sec["has_hsts"].astype(int),
        "hsts_ma_6m": sec["hsts_ma_6m"].astype(int),
        "xfo_protect": sec["xfo_protect"].astype(int),
        "xcto_nosniff": sec["xcto_nosniff"].astype(int),
        "rp_any": sec["rp_any"].astype(int),
        "pp_any": sec["pp_any"].astype(int),
    })
    C = df.corr(numeric_only=True)
    plt.figure(figsize=(6,5))
    plt.imshow(C.values, vmin=-1, vmax=1, aspect="equal")
    plt.colorbar(label="Pearson r")
    plt.xticks(range(len(C.columns)), C.columns, rotation=45, ha="right")
    plt.yticks(range(len(C.index)), C.index)
    plt.title("Correlation: CSP strictness vs other headers")
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()

def main():
    ap = argparse.ArgumentParser(
        description="Analyze CSP filter data and generate security header plots"
    )
    ap.add_argument(
        "--csv",
        type=str,
        default="output/urls_with_csp.csv",
        help="Path to input CSV file (default: output/urls_with_csp.csv)"
    )
    ap.add_argument(
        "--outdir",
        type=str,
        default="analysis_out",
        help="Output directory for plots and CSV files (default: analysis_out)"
    )
    ap.add_argument(
        "--file-type",
        type=str,
        default=None,
        choices=["eps", "jpeg", "jpg", "pdf", "png", "ps", "raw", "rgba", "svg", "svgz", "tif", "tiff", "webp"],
        help="File format for saving plots (eps, jpeg, jpg, pdf, png, ps, raw, rgba, svg, svgz, tif, tiff, webp). "
             "If specified, replaces the extension in all plot output paths. (default: use extension from plot paths)"
    )
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    df = pd.read_csv(args.csv)

    # Build CSP flags (works even if you didn't store effective_csp yet)
    cf = csp_flags(df)

    # Build security-header flags (works even if some columns are missing)
    sec = make_security_flags(df)

    # Determine plot file paths with optional file type override
    adoption_plot = os.path.join(args.outdir, "security_header_adoption.png")
    cohort_plot = os.path.join(args.outdir, "csp_vs_hsts_cohorts.png")
    correlation_plot = os.path.join(args.outdir, "strictness_correlations.png")
    
    if args.file_type:
        adoption_plot = replace_file_extension(adoption_plot, args.file_type)
        cohort_plot = replace_file_extension(cohort_plot, args.file_type)
        correlation_plot = replace_file_extension(correlation_plot, args.file_type)

    # 1) Security header adoption bar
    bar_adoption(sec, adoption_plot)

    # 2) Cohort comparison (HSTS yes/no vs CSP features)
    compare_groups(cf, sec, cohort_plot)

    # 3) Correlation heatmap: strictness vs headers
    corr_heatmap(cf, sec, correlation_plot)

    # 4) Optional: export a combined CSV for table making
    out = pd.concat([cf, sec], axis=1)
    out.to_csv(os.path.join(args.outdir, "csp_security_flags_rowwise.csv"), index=False)

    print("Wrote plots to", os.path.abspath(args.outdir))

if __name__ == "__main__":
    main()
