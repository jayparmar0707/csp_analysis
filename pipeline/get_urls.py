import os
import pandas as pd

def get_urls(input_dir="./input", only_file: str | None = None):
    """
    Read .csv files in input_dir, or a single CSV if only_file is given.
    Return deduplicated URL list.
    """
    urls = []
    if not os.path.isdir(input_dir):
        raise Exception(f"Input directory not found: {input_dir}")

    for filename in os.listdir(input_dir):
        if not filename.lower().endswith(".csv"):
            continue
        if only_file is not None and filename != only_file:
            continue

        input_path = os.path.join(input_dir, filename)
        df = pd.read_csv(input_path)
        if 'url' not in df.columns:
            raise Exception(f"'url' column not found in {input_path}")

        file_urls = [str(u).strip() for u in df['url'].tolist() if pd.notna(u)]
        urls.extend(file_urls)

    # Deduplicate while preserving order
    seen = set()
    unique_urls = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            unique_urls.append(u)
    return unique_urls


if __name__ == "__main__":
    urls = get_urls()
    print(f"Loaded {len(urls)} URLs")
    for u in urls[:10]:
        print("  ", u)
