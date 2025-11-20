# 📘 Static CSP/Nonce Analysis Pipeline

### **CAP5150-FSP · Fall 2025 Web Security Measurement Project**

This document explains how to run the **static CSP nonce measurement pipeline** on the GitHub-1000 dataset (or any dataset placed in `./input/`).
The static pipeline performs:

* URL normalization
* HTTPS/HTTP fallback
* CSP header extraction
* Meta-CSP extraction
* Report-Only CSP extraction
* Security header collection
* Script-directive parsing (nonce, strict-dynamic, unsafe-inline, etc.)
* Output CSV generation
* Summary statistics

---

# 📦 1. Project Structure

Your repo should look like:

```
Project/
│
├── input/
│     github1000.csv
│     (any other dataset with a `url` column)
│
├── pipeline/
│     filter_debug.py          ← main crawler entrypoint
│     filter_csp_urls.py       ← core crawling logic
│     get_urls.py              ← loads input URLs
│
├── output/
│     urls_with_csp.csv        ← generated after crawling
│
├── out_nonce/
│     nonce_spotcheck.csv      ← optional nonce verification
│
└── analysis/
      match_vs_mismatch_headers.py
      analyze_csp_filter_data.py
      ...
```

---

# ⚙️ 2. Environment Setup

### **Python version**

Use **Python 3.10+** (recommended).

### **Install dependencies**

```
pip install -r requirements.txt
```

Or manually install the essentials:

```
pip install requests tqdm publicsuffix2 beautifulsoup4 lxml pandas certifi urllib3
```

(Optional but recommended for spot-checking)

```
pip install playwright
```

---

# 📥 3. Prepare Input Dataset

Place your dataset inside the `./input/` directory.

Your CSV **must contain a `url` column**:

```
input/
   github1000.csv
```

Example first rows:

```
url
https://google.com
https://facebook.com
...
```

---

# 🚀 4. Run the Static CSP Crawler

The static pipeline is executed through:

```
python ./pipeline/filter_debug.py
```

This file wraps:

* Loading the URL list
* Running the crawler
* Writing the result CSV
* Running summary statistics

### **What it prints**

You will see:

```
[main] Starting crawl + stats on github1000 visit 1
Probing: 100%|██████████████████████████████| 999/999
[filter] Finished. Saved → ./output/urls_with_csp.csv
```

---

# 📤 5. Output: Static CSP Dataset

After the crawl finishes, your output looks like:

```
output/
   urls_with_csp.csv
```

Each row contains approximately 30 fields, including:

* `dataset`, `visit_id`, `fetched_at`
* `input_url`, `final_url`, `status_code`, `etld1`
* `csp_header_value`, `meta_csp`, `csp_report_only_value`
* `has_nonce`
* `sf_nonce`, `sf_strict_dynamic`, `sf_unsafe_inline`, ...
* `strict_transport_security`, `referrer_policy`, …
* `error`

Example row:

```
dataset, visit_id, final_url, csp_header_value, meta_csp, has_nonce, ...
github1000, 1, https://google.com, script-src 'nonce-XYZ' ...
```

---

# 📊 6. Generate Statistics & Debug Outputs

`filter_debug.py` automatically runs the stats pipeline after crawling.

You can also run it manually:

```
python ./pipeline/filter_debug.py
```

or:

```
python ./pipeline/get_stats_only.py   # if you add a stats-only wrapper
```

The stats output includes:

* Error distribution
* Status code distribution
* SSL/HTTP fallback usage
* CSP presence by HTTP status
* Nonce coverage
* Top error hosts

Example excerpt:

```
CSP on HTTP 200s: 54.58%
Nonce present on HTTP 200s: 17.94%
Rows with error: 30 (3.00%)
```

---

# 🔎 7. Optional: Run a Nonce Spot-Check

To verify whether header nonces match actual `<script nonce="...">` tags:
```
python ./measurement/nonce_spotcheck.py --csv ./output/urls_with_csp_visit_<number>.csv --out out_nonce/
```

Output written to:

```
out_nonce/nonce_spotcheck.csv
```

Contains:

* Detected header nonce
* Number of nonce-bearing `<script>` tags
* Whether header nonce matched HTML nonce
* Example script nonce

---

# 📌 8. Notes & Best Practices

### **Respectful crawling**

This pipeline already includes:

* Per-host semaphores (HOST_LIMIT=4)
* Backoff retries
* Timeouts
* User-agent spoofing

Adjust `HOST_LIMIT` and `concurrency` to be polite.

### **Large datasets**

For Tranco-1M or similar:

* Always run on **samples first**
* Increase concurrency only for stable sites
* Store outputs per visit (`visit1`, `visit2`, etc.)

---

# 🎯 9. Summary

You now have a complete working pipeline for:

* Static CSP extraction
* Nonce pattern detection
* Security header extraction
* Debug/error classification
* Summary metrics
* Optional nonce matching

This dataset is the foundation for:

✔ static analysis (done)
✔ **temporal CSP/nonce analysis (next step)**
✔ JS-aware crawling (future work)
✔ cross-dataset comparison (GitHub-1000 → Tranco-1M)
