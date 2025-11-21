#!/usr/bin/env python3
"""
Static CSP/Nonce Analysis Pipeline Runner

This script runs the complete static pipeline including crawl, analysis, and nonce processing.
It mirrors the functionality of the Makefile targets but provides a Python interface.

Usage:
    python run_static_pipeline.py                    # Run full pipeline
    python run_static_pipeline.py --crawl            # Run only crawl
    python run_static_pipeline.py --analysis         # Run only analysis
    python run_static_pipeline.py --nonce            # Run only nonce processing
    python run_static_pipeline.py --crawl --analysis # Run crawl + analysis
"""

import argparse
import os
import sys
import subprocess
from pathlib import Path


# Default paths (matching Makefile)
DEFAULT_INPUT_CSV = "input/github1000.csv"
DEFAULT_CRAWL_CSV = "output/urls_with_csp.csv"
DEFAULT_ANALYSIS_DIR = "analysis_out"
DEFAULT_NONCE_OUT_DIR = "out_nonce"
DEFAULT_NONCE_SPOT_CSV = "out_nonce/nonce_spotcheck.csv"
DEFAULT_VISIT_ID = 1
DEFAULT_CONCURRENCY = 128
DEFAULT_FILE_TYPE = "png"
DEFAULT_NONCE_SPOT_WORKERS = 128
DEFAULT_IN_ROWS = 0
DEFAULT_OUT_ROWS = 5000
DEFAULT_CHUNKS = 1

def run_command(cmd, description):
    """Run a command and handle errors."""
    print(f"\n[Pipeline] {description}")
    print(f"[Pipeline] Running: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, check=True, capture_output=False)
        print(f"[Pipeline] ✓ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[Pipeline] ✗ {description} failed with exit code {e.returncode}")
        return False
    except FileNotFoundError:
        print(f"[Pipeline] ✗ Command not found: {cmd[0]}")
        print(f"[Pipeline] Make sure Python is in your PATH")
        return False


def ensure_dir(path):
    """Ensure directory exists."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)


def run_crawl(args):
    """Run CSP crawl."""
    ensure_dir(args.crawl_csv)
    cmd = [
        sys.executable,
        "./pipeline/filter_csp_urls.py",
        "--input", args.input_csv,
        "--output", args.crawl_csv,
        "--visit-id", str(args.visit_id),
        "--concurrency", str(args.concurrency),
        "--in-rows", str(args.in_rows),
        "--out-rows", str(args.out_rows),
        "--chunks", str(args.chunks),
    ]
    return run_command(cmd, "Crawl (filter_csp_urls.py)")


def run_stats(args):
    """Run stats only (no crawl)."""
    if not os.path.exists(args.crawl_csv):
        print(f"[Pipeline] Warning: {args.crawl_csv} not found. Run crawl first.")
        return False
    
    cmd = [
        sys.executable,
        "./pipeline/filter_csp_urls.py",
        "--input", args.input_csv,
        "--output", args.crawl_csv,
        "--visit-id", str(args.visit_id),
        "--concurrency", str(args.concurrency),
        "--in-rows", str(args.in_rows),
        "--out-rows", str(args.out_rows),
        "--chunks", str(args.chunks),
        "--stats-only",
    ]
    return run_command(cmd, "Stats (filter_csp_urls.py --stats-only)")


def run_analysis_security(args):
    """Run security header analysis."""
    if not os.path.exists(args.crawl_csv):
        print(f"[Pipeline] Error: {args.crawl_csv} not found. Run crawl first.")
        return False
    
    ensure_dir(f"{args.analysis_dir}/dummy")
    cmd = [
        sys.executable,
        "./analysis/analyze_csp_filter_data.py",
        "--csv", args.crawl_csv,
        "--outdir", args.analysis_dir,
    ]
    if args.file_type:
        cmd.extend(["--file-type", args.file_type])
    
    return run_command(cmd, "Security-header analysis (analyze_csp_filter_data.py)")


def run_nonce_candidates(args):
    """Run nonce candidate extraction."""
    if not os.path.exists(args.crawl_csv):
        print(f"[Pipeline] Error: {args.crawl_csv} not found. Run crawl first.")
        return False
    
    # nonce_candidates.py doesn't have CLI args, so we'll modify it or run as-is
    # For now, we'll run it directly (it uses hardcoded paths)
    # In a production version, you might want to modify nonce_candidates.py to accept args
    cmd = [
        sys.executable,
        "./nonce/nonce_candidates.py",
    ]
    return run_command(cmd, "Nonce candidates (nonce_candidates.py)")


def run_nonce_spotcheck(args):
    """Run nonce spotcheck."""
    if not os.path.exists(args.crawl_csv):
        print(f"[Pipeline] Error: {args.crawl_csv} not found. Run crawl first.")
        return False
    
    ensure_dir(args.nonce_spot_csv)
    cmd = [
        sys.executable,
        "./nonce/nonce_spotcheck.py",
        "--csv", args.crawl_csv,
        "--out", args.nonce_out_dir,
        "--workers", str(args.nonce_spot_workers),
    ]
    if args.nonce_spot_n:
        cmd.extend(["--n", str(args.nonce_spot_n)])
    
    return run_command(cmd, "Nonce spotcheck (nonce_spotcheck.py)")


def run_nonce_match(args):
    """Run nonce match analysis."""
    if not os.path.exists(args.nonce_spot_csv):
        print(f"[Pipeline] Error: {args.nonce_spot_csv} not found. Run nonce-spotcheck first.")
        return False
    if not os.path.exists(args.crawl_csv):
        print(f"[Pipeline] Error: {args.crawl_csv} not found. Run crawl first.")
        return False
    
    ensure_dir(f"{args.analysis_dir}/dummy")
    cmd = [
        sys.executable,
        "./analysis/match_vs_mismatch_headers.py",
        "--spotcheck-csv", args.nonce_spot_csv,
        "--crawl-csv", args.crawl_csv,
        "--cohort-output", f"{args.analysis_dir}/csp_vs_hsts_cohorts.{args.file_type or 'png'}",
        "--hsts-plot", f"{args.analysis_dir}/nonce_match_by_hsts.{args.file_type or 'png'}",
        "--xcto-plot", f"{args.analysis_dir}/nonce_match_by_xcto.{args.file_type or 'png'}",
        "--forest-plot", f"{args.analysis_dir}/nonce_match_forest.{args.file_type or 'png'}",
    ]
    if args.file_type:
        cmd.extend(["--file-type", args.file_type])
    
    return run_command(cmd, "Nonce-match cohort analysis (match_vs_mismatch_headers.py)")


def main():
    parser = argparse.ArgumentParser(
        description="Run the static CSP/nonce analysis pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run full pipeline
  python run_static_pipeline.py

  # Run only crawl
  python run_static_pipeline.py --crawl

  # Run only analysis
  python run_static_pipeline.py --analysis

  # Run crawl + analysis (no nonce processing)
  python run_static_pipeline.py --crawl --analysis

  # Run nonce processing only (requires crawl CSV)
  python run_static_pipeline.py --nonce

  # Custom paths
  python run_static_pipeline.py --input-csv input/tranco1m.csv --crawl-csv output/my_crawl.csv
        """
    )
    
    # Pipeline stage flags
    parser.add_argument("--crawl", action="store_true", help="Run crawl stage")
    parser.add_argument("--stats", action="store_true", help="Run stats only (no crawl)")
    parser.add_argument("--analysis", action="store_true", help="Run security-header analysis")
    parser.add_argument("--nonce", action="store_true", help="Run nonce processing (candidates + spotcheck + match)")
    parser.add_argument("--nonce-candidates", action="store_true", help="Run only nonce candidate extraction")
    parser.add_argument("--nonce-spotcheck", action="store_true", help="Run only nonce spotcheck")
    parser.add_argument("--nonce-match", action="store_true", help="Run only nonce match analysis")
    
    # Path arguments
    parser.add_argument("--input-csv", type=str, default=DEFAULT_INPUT_CSV,
                       help=f"Input CSV file (default: {DEFAULT_INPUT_CSV})")
    parser.add_argument("--crawl-csv", type=str, default=DEFAULT_CRAWL_CSV,
                       help=f"Crawl output CSV file (default: {DEFAULT_CRAWL_CSV})")
    parser.add_argument("--analysis-dir", type=str, default=DEFAULT_ANALYSIS_DIR,
                       help=f"Analysis output directory (default: {DEFAULT_ANALYSIS_DIR})")
    parser.add_argument("--nonce-out-dir", type=str, default=DEFAULT_NONCE_OUT_DIR,
                       help=f"Nonce output directory (default: {DEFAULT_NONCE_OUT_DIR})")
    parser.add_argument("--nonce-spot-csv", type=str, default=DEFAULT_NONCE_SPOT_CSV,
                       help=f"Nonce spotcheck CSV file (default: {DEFAULT_NONCE_SPOT_CSV})")
    
    # Configuration arguments
    parser.add_argument("--visit-id", type=int, default=DEFAULT_VISIT_ID,
                       help=f"Visit ID (default: {DEFAULT_VISIT_ID})")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY,
                       help=f"Number of concurrent requests (default: {DEFAULT_CONCURRENCY})")
    parser.add_argument("--file-type", type=str, default=DEFAULT_FILE_TYPE,
                       choices=["eps", "jpeg", "jpg", "pdf", "png", "ps", "raw", "rgba", "svg", "svgz", "tif", "tiff", "webp"],
                       help=f"File format for plots (default: {DEFAULT_FILE_TYPE})")
    parser.add_argument("--nonce-spot-workers", type=int, default=DEFAULT_NONCE_SPOT_WORKERS,
                       help=f"Number of workers for nonce spotcheck (default: {DEFAULT_NONCE_SPOT_WORKERS})")
    parser.add_argument("--nonce-spot-n", type=int, default=None,
                       help="Sample size for nonce spotcheck (default: None, use all)")
    
    # Dataset size arguments
    parser.add_argument("--in-rows", type=int, default=DEFAULT_IN_ROWS,
                        help=f"Number of rows to sample from input dataset (default: {DEFAULT_IN_ROWS})")
    parser.add_argument("--out-rows", type=int, default=DEFAULT_OUT_ROWS,
                        help=f"Number of rows to sample from output dataset (default: {DEFAULT_OUT_ROWS})") 
    parser.add_argument("--chunks", type=int, default=DEFAULT_CHUNKS,
                        help=f"Number of chunks to split the dataset into (default: {DEFAULT_CHUNKS})")
    
    args = parser.parse_args()
    
    # If no specific stages are requested, run the full pipeline
    run_full_pipeline = not any([
        args.crawl, args.stats, args.analysis, args.nonce,
        args.nonce_candidates, args.nonce_spotcheck, args.nonce_match
    ])
    
    success = True
    
    if run_full_pipeline:
        print("[Pipeline] Running full static pipeline (all stages)")
        print("=" * 60)
        
        # Full pipeline: crawl -> stats -> analysis -> nonce (candidates -> spotcheck -> match)
        success = run_crawl(args) and success
        success = run_stats(args) and success
        success = run_analysis_security(args) and success
        success = run_nonce_candidates(args) and success
        success = run_nonce_spotcheck(args) and success
        success = run_nonce_match(args) and success
        
    else:
        # Run requested stages
        if args.crawl:
            success = run_crawl(args) and success
        
        if args.stats:
            success = run_stats(args) and success
        
        if args.analysis:
            success = run_analysis_security(args) and success
        
        if args.nonce:
            # Run all nonce stages
            success = run_nonce_candidates(args) and success
            success = run_nonce_spotcheck(args) and success
            success = run_nonce_match(args) and success
        
        if args.nonce_candidates:
            success = run_nonce_candidates(args) and success
        
        if args.nonce_spotcheck:
            success = run_nonce_spotcheck(args) and success
        
        if args.nonce_match:
            success = run_nonce_match(args) and success
    
    print("\n" + "=" * 60)
    if success:
        print("[Pipeline] ✓ Pipeline completed successfully")
        return 0
    else:
        print("[Pipeline] ✗ Pipeline completed with errors")
        return 1


if __name__ == "__main__":
    sys.exit(main())


