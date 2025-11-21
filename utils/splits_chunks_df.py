#!/usr/bin/env python3
"""
split_csv_chunks.py

Split a large CSV file into smaller chunk files (default: 5000 rows each).

Example:
    python split_csv_chunks.py \
        --input input/tranco1m.csv \
        --out-dir input/tranco1m_chunks \
        --chunk-size 5000
"""

import os
import argparse
import math
import pandas as pd


def split_csv_into_chunks(input_path: str,
                          out_dir: str,
                          chunk_size: int = 5000) -> int:
    """
    Split `input_path` CSV into multiple chunk files in `out_dir`,
    each with at most `chunk_size` rows (header repeated in each).

    Returns
    -------
    int
        Number of chunk files created.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0")

    os.makedirs(out_dir, exist_ok=True)

    base_name = os.path.splitext(os.path.basename(input_path))[0]

    # First pass just to estimate number of rows for nicer logging / zero padding
    # If file is gigantic and you care about avoiding this pass, you can skip it.
    print(f"[split] Counting rows in {input_path} ...")
    total_rows = sum(1 for _ in open(input_path, "r", encoding="utf-8", errors="ignore")) - 1
    total_chunks_est = max(1, math.ceil(total_rows / chunk_size))
    pad_width = len(str(total_chunks_est))

    print(f"[split] Total data rows (excluding header): {total_rows}")
    print(f"[split] Estimated chunks @ {chunk_size} rows: {total_chunks_est}")

    chunk_count = 0
    reader = pd.read_csv(input_path, chunksize=chunk_size)

    for i, chunk in enumerate(reader, start=1):
        chunk_count += 1
        chunk_filename = f"{base_name}_chunk_{str(i).zfill(pad_width)}.csv"
        chunk_path = os.path.join(out_dir, chunk_filename)

        print(f"[split] Writing chunk {i} → {chunk_path} "
              f"(rows={len(chunk)})")

        chunk.to_csv(chunk_path, index=False)

    print(f"[split] Done. Created {chunk_count} chunk file(s) in {out_dir}")
    return chunk_count


def main():
    parser = argparse.ArgumentParser(
        description="Split a CSV file into chunked CSVs.")
    parser.add_argument(
        "--input",
        required=True,
        help="Path to input CSV file (e.g., input/tranco1m.csv)",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory to store chunked CSV files.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=5000,
        help="Number of rows per chunk (default: 5000).",
    )

    args = parser.parse_args()

    print(f"[split] Input : {args.input}")
    print(f"[split] Outdir: {args.out_dir}")
    print(f"[split] Chunk : {args.chunk_size} rows")

    split_csv_into_chunks(
        input_path=args.input,
        out_dir=args.out_dir,
        chunk_size=args.chunk_size,
    )


if __name__ == "__main__":
    main()
