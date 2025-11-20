# match_vs_mismatch_summary.py
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import argparse
import os
from math import sqrt


def norm(x):
    """Normalize match status values."""
    x = str(x).strip().lower()
    if x in ("true", "1", "yes"):
        return "matched"
    if x in ("false", "0", "no"):
        return "mismatch"
    return "no-header-nonce"


def col(df, name):
    """Extract and normalize a column from dataframe."""
    return df[name].fillna("").astype(str) if name in df.columns else pd.Series([""]*len(df))


def join_key(df):
    """Create a join key from URL columns."""
    return (df["final_url"].fillna(df.get("url", "")) if "final_url" in df.columns else df.get("url", "")).astype(str)


def wilson(k, n, z=1.96):
    """Calculate Wilson confidence interval for a proportion."""
    if n == 0:
        return (0.0, 0.0)
    p = k/n
    denom = 1 + z**2/n
    centre = p + z*z/(2*n)
    adj = z*sqrt((p*(1-p)+z*z/(4*n))/n)
    low = (centre - adj)/denom
    high = (centre + adj)/denom
    return (max(0.0, low), min(1.0, high))


def replace_file_extension(filepath, new_ext):
    """Replace the file extension with a new one."""
    # Remove leading dot if present
    new_ext = new_ext.lstrip('.')
    base, _ = os.path.splitext(filepath)
    return f"{base}.{new_ext}"


def stacked_for(feature, subset, out_png):
    """Generate stacked bar plot for a feature."""
    # contingency table
    tbl = subset.groupby([feature, "match_status"]).size().unstack(fill_value=0)
    for col in ["matched", "mismatch"]:
        if col not in tbl.columns:
            tbl[col] = 0
    # ensure False/True order (and handle missing)
    if tbl.index.dtype == bool:
        tbl = tbl.reindex([False, True], fill_value=0)
    pct = tbl[["matched", "mismatch"]].div(tbl.sum(axis=1), axis=0).mul(100)

    ax = pct.plot(kind="bar", stacked=True, figsize=(6, 4))
    # annotate n on top of each bar
    for i, (idx, row) in enumerate(tbl.iterrows()):
        n = int(row.sum())
        ax.text(i, 102, f"n={n}", ha="center", va="bottom", fontsize=9)

    ax.set_ylim(0, 110)
    ax.set_ylabel("Percent")
    ax.set_title(f"Nonce check: {feature} cohorts")

    # --- FIX: set ticks *and* labels explicitly ---
    ticks = range(len(pct.index))
    labels = [f"{feature}=False", f"{feature}=True"] if len(pct.index) == 2 else [str(x) for x in pct.index]
    ax.set_xticks(ticks)
    ax.set_xticklabels(labels, rotation=0)

    ax.legend(loc="upper right")
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()


def main(args):
    """Main processing function."""
    # Apply file type to plot outputs if specified
    hsts_plot = args.hsts_plot
    xcto_plot = args.xcto_plot
    forest_plot = args.forest_plot
    
    if args.file_type:
        hsts_plot = replace_file_extension(args.hsts_plot, args.file_type)
        xcto_plot = replace_file_extension(args.xcto_plot, args.file_type)
        forest_plot = replace_file_extension(args.forest_plot, args.file_type)
    
    # Read input files
    spot = pd.read_csv(args.spotcheck_csv, keep_default_na=False)
    crawl = pd.read_csv(args.crawl_csv, keep_default_na=False)

    # --- normalize match status ---
    spot["match_status"] = spot.get("matched_header_nonce_in_html", "").apply(norm)

    # --- build security-header cohorts from crawl ---
    crawl["_key"] = join_key(crawl)
    spot["_key"] = join_key(spot)

    sec = pd.DataFrame({
        "_key": crawl["_key"],
        "has_hsts": (col(crawl, "strict_transport_security").str.len() > 0),
        "hsts_ma_6m": pd.to_numeric(col(crawl, "strict_transport_security").str.extract(r"max-age\s*=\s*(\d+)", expand=False),
                                     errors="coerce").fillna(0).astype(int) >= 15552000,
        "xfo_protect": col(crawl, "x_frame_options").str.lower().isin(["deny", "sameorigin"]),
        "xcto_nosniff": col(crawl, "x_content_type_options").str.lower().str.contains(r"\bnosniff\b", na=False),
        "rp_any": (col(crawl, "referrer_policy").str.len() > 0),
        "pp_any": (col(crawl, "permissions_policy").str.len() > 0),
    })

    merged = spot.merge(sec, on="_key", how="left")

    # -------- core metric: restrict to rows that actually had a header nonce --------
    subset = merged[merged["match_status"].isin(["matched", "mismatch"])].copy()
    print("Sample size for true checks (has header nonce):", len(subset))

    # Overall match rate with CI
    k = int((subset["match_status"] == "matched").sum())
    n = len(subset)
    low, high = wilson(k, n)
    print(f"Overall match rate: {k}/{n} = {k/n:.3f}  (95% CI {low:.3f}–{high:.3f})")

    # Cohort breakdowns with n, rate, CI
    flags = ["has_hsts", "hsts_ma_6m", "xfo_protect", "xcto_nosniff", "rp_any", "pp_any"]
    rows = []
    for f in flags:
        for val, grp in subset.groupby(subset[f].fillna(False)):
            n = len(grp)
            k = int((grp["match_status"] == "matched").sum())
            rate = k/n if n else np.nan
            lo, hi = wilson(k, n) if n else (np.nan, np.nan)
            rows.append({"feature": f, "cohort": bool(val), "n": n, "match_rate": rate, "ci_low": lo, "ci_high": hi})
    cohort = pd.DataFrame(rows).sort_values(["feature", "cohort"])
    # print("\nCohort match rates (only where header nonce exists):")
    # print(cohort)
    cohort.to_csv(args.cohort_output, index=False)

    # --------- Plots ---------
    stacked_for("has_hsts", subset, hsts_plot)
    stacked_for("xcto_nosniff", subset, xcto_plot)
    # (add more: "xfo_protect", "rp_any", "pp_any", "hsts_ma_6m")

    # 2) Forest plot: match rates with 95% CIs across all cohorts
    plt.figure(figsize=(7, 4.5))
    plot_df = cohort.copy()
    plot_df["label"] = plot_df["feature"] + " = " + plot_df["cohort"].astype(str)
    plot_df = plot_df.sort_values("match_rate")
    y = np.arange(len(plot_df))
    plt.errorbar(plot_df["match_rate"], y, xerr=[plot_df["match_rate"]-plot_df["ci_low"], plot_df["ci_high"]-plot_df["match_rate"]],
                 fmt='o', capsize=3)
    plt.yticks(y, plot_df["label"])
    plt.xlabel("Match rate (proportion)")
    plt.title("Nonce header ↔ HTML match: cohort rates with 95% CI")
    plt.tight_layout()
    plt.savefig(forest_plot, dpi=200)
    plt.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyze CSP nonce match vs mismatch by security header cohorts"
    )
    parser.add_argument(
        "--spotcheck-csv",
        type=str,
        default="./out_nonce/nonce_spotcheck.csv",
        help="Path to nonce spotcheck CSV file (default: ./out_nonce/nonce_spotcheck.csv)"
    )
    parser.add_argument(
        "--crawl-csv",
        type=str,
        default="./output/urls_with_csp.csv",
        help="Path to crawl results CSV file (default: ./output/urls_with_csp.csv)"
    )
    parser.add_argument(
        "--cohort-output",
        type=str,
        default="./analysis_out/csp_vs_hsts_cohots.pdf",
        help="Path to output cohort CSV file (default: ./analysis_out/csp_vs_hsts_cohots.pdf)"
    )
    parser.add_argument(
        "--hsts-plot",
        type=str,
        default="./analysis_out/nonce_match_by_hsts.png",
        help="Path to output HSTS plot (default: ./analysis_out/nonce_match_by_hsts.png)"
    )
    parser.add_argument(
        "--xcto-plot",
        type=str,
        default="./analysis_out/nonce_match_by_xcto.png",
        help="Path to output XCTO plot (default: ./analysis_out/nonce_match_by_xcto.png)"
    )
    parser.add_argument(
        "--forest-plot",
        type=str,
        default="./analysis_out/nonce_match_forest.png",
        help="Path to output forest plot (default: ./analysis_out/nonce_match_forest.png)"
    )
    parser.add_argument(
        "--file-type",
        type=str,
        default=None,
        choices=["eps", "jpeg", "jpg", "pdf", "png", "ps", "raw", "rgba", "svg", "svgz", "tif", "tiff", "webp"],
        help="File format for saving plots (eps, jpeg, jpg, pdf, png, ps, raw, rgba, svg, svgz, tif, tiff, webp). "
             "If specified, replaces the extension in all plot output paths. (default: use extension from plot paths)"
    )

    args = parser.parse_args()
    main(args)

