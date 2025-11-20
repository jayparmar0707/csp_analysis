# **📄 Static CSP / Nonce Analysis Pipeline — README**

This project performs **large-scale static analysis** of Content-Security-Policy (CSP) usage, nonce adoption, strictness flags, and header security posture across web domains (e.g., GitHub-1000, Tranco-1M subsets).

The pipeline includes:

* **CSP crawling** with header + meta extraction
* **Security-header analysis** (HSTS, XCTO, Referrer-Policy, Permissions-Policy)
* **Nonce candidate identification**
* **Spot-checking** nonces in HTML against header nonces
* **Cohort-based security comparison**
* **Makefile-driven reproducibility**

Everything is contained in one reproducible Makefile-driven workflow.

---

# **📁 Project Structure**

```
Project/
│   Makefile
│   README.md
│   static_readme.md
│   requirements.txt
│
├── analysis/
│     analyze_csp_filter_data.py
│     match_vs_mismatch_headers.py
│
├── analysis_out/
│     *.png, *.csv  ← generated plots & CSVs
│
├── input/
│     github1000.csv
│     tranco1m.csv
│
├── nonce/
│     nonce_candidates.py
│     nonce_spotcheck.py
│
├── output/
│     urls_with_csp.csv  ← crawl output
│
├── out_nonce/
│     nonce_spotcheck.csv
│
├── pipeline/
│     filter_csp_urls.py
│     get_urls.py
│
└── sandbox/
      app.py
      sandbox_validation.py
```

---

# **🔧 Installation**

You may install dependencies globally/user-wide:

```bash
make install
```

or create an isolated virtual environment:

```bash
make install-env
```

The `requirements.txt` includes only the packages needed for:

* CSP crawling
* HTML parsing
* Statistical analysis
* Plotting
* Nonce checking

---

# **🚀 Running the Full Static Pipeline**

To run *everything* end-to-end:

```bash
make
```

or explicitly:

```bash
make static-pipeline
```

This executes:

1. **Crawl** → `output/urls_with_csp.csv`
2. **Stats/debug**
3. **Security-header analysis** (plots in `analysis_out/`)
4. **Nonce candidates**
5. **Nonce spotcheck**
6. **Nonce-match cohort analysis**

Pipeline output appears in:

* `output/urls_with_csp.csv`
* `analysis_out/*.png`
* `analysis_out/csp_security_flags_rowwise.csv`
* `out_nonce/nonce_spotcheck.csv`

---

# **🕸️ CSP Crawling**

Use:

```bash
make crawl
```

This uses:

```python
pipeline/filter_csp_urls.py
```

internally performing:

* URL normalization
* HTTPS→HTTP fallback
* SSL fallback
* CSP header extraction
* `<meta http-equiv="Content-Security-Policy">` parsing
* Strictness feature detection (`unsafe-inline`, `blob:`, `strict-dynamic`, `nonce-`, etc.)

The crawl writes:

```
output/urls_with_csp.csv
```

and includes:

* CSP headers
* meta CSP
* report-only CSP
* HTTP security headers
* nonce detection
* error buckets
* redirect info

---

# **📊 Stats Only (Debug / QC)**

To re-evaluate stats without crawling:

```bash
make stats
```

Shows:

* error buckets
* CSP adoption rate
* 200/403/404 breakdown
* nonce adoption rates
* domain-level error aggregation

---

# **🔐 Security Header + Strictness Analysis**

Generate security posture plots:

```bash
make analysis-security
```

Outputs:

```
analysis_out/security_header_adoption.png
analysis_out/csp_vs_hsts_cohorts.png
analysis_out/strictness_correlations.png
analysis_out/csp_security_flags_rowwise.csv
```

This helps quantify:

* HSTS adoption vs nonce usage
* XCTO adoption
* Permission-Policy usage
* Correlation between strictness indicators and protected sites

---

# **🔎 Nonce Candidate Extraction**

```bash
make nonce-candidates
```

Identifies domains with:

* `nonce-...`
* `'strict-dynamic'`
* script-src structures likely to use nonces

Saves summaries to:

```
out_nonce/
```

---

# **🧪 Nonce Spotcheck (HTML vs Header Comparison)**

```bash
make nonce-spotcheck
```

This step:

* Re-fetches each candidate domain
* Extracts `<script nonce="...">` values
* Compares with header nonce
* Flags:

  * exact matches
  * mismatches
  * missing script-nonces on pages that declare header nonces

Produces:

```
out_nonce/nonce_spotcheck.csv
```

---

# **📈 Nonce-Match Cohort Analysis**

```bash
make nonce-match
```

Produces plots relating nonce correctness to security features:

```
analysis_out/nonce_match_by_hsts.png
analysis_out/nonce_match_by_xcto.png
analysis_out/nonce_match_forest.png
```

Also reports:

```
Match rate = X / Y  (95% CI)
```

---

# **🧪 Sandbox (Optional)**

The sandbox is a minimal Flask CSP testbed.

### Run the CSP sandbox:

```bash
make sandbox-run
```

Runs:

```
http://127.0.0.1:5000
```

### Validate it:

```bash
make sandbox-validation
```

Runs requests through `sandbox_validation.py`.

---

# **🧼 Cleanup**

Remove generated outputs:

```bash
make clean
```

This deletes:

* `output/`
* `analysis_out/`
* `out_nonce/`

---

# **🎉 Summary**

Using:

```bash
make
```

You get a fully automated static pipeline performing:

✔ CSP crawl
✔ Header / meta CSP extraction
✔ Strictness & security analysis
✔ Nonce detection
✔ Spotcheck validation
✔ Cohort-based match analysis
✔ Reproducible deliverables for the final report

This `README` now fully matches your **current Makefile + folder layout**, and is ready to push to GitHub or include in your report.

