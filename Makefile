# Makefile for CSP / nonce static analysis pipeline

PYTHON := python

# Core artifacts
VENV           := csp_security_venv
INPUT_CSV      := input/github1000.csv
CRAWL_CSV      := output/urls_with_csp.csv
ANALYSIS_DIR   := analysis_out
NONCE_OUT_DIR  := out_nonce
NONCE_SPOT_CSV := $(NONCE_OUT_DIR)/nonce_spotcheck.csv
VISIT_ID       := 1
CONCURRENCY    := 10
FILE_TYPE      := png
NONCE_SPOT_N   := None
NONCE_SPOT_WORKERS := 16
IN_ROWS := 5000
OUT_ROWS := 10000

.PHONY: all help install-env install \
		sandbox-run sandbox-validation \
        crawl stats \
        analysis-security \
        nonce-candidates nonce-spotcheck nonce-match \
        static-pipeline \
        clean

# ----------------------------------------------------------------------
# Top-level meta-targets
# ----------------------------------------------------------------------

# Run the full static pipeline:
# 1) Crawl GitHub-1000 (static snapshot)
# 2) Run stats/debug on crawl CSV
# 3) Run security-header analysis (plots + flags CSV)
# 4) Run nonce candidates + spotcheck + match analysis
all: static-pipeline

static-pipeline: install crawl stats analysis-security nonce-candidates nonce-spotcheck nonce-match
	@echo "[make] Static CSP/nonce pipeline complete."

help:
	@echo "Targets:"
	@echo "  make install-env       # Create virtual environment and install dependencies from requirements.txt"
	@echo "  make install           # Install dependencies from requirements.txt"
	@echo "  make all               # Run everything end-to-end"
	@echo "  make crawl             # Run static CSP crawl on $(INPUT_CSV) (filter_csp_urls.py)"
	@echo "  make stats             # Re-run stats on $(INPUT_CSV)"
	@echo "  make analysis-security # Security header + CSP strictness analysis on $(CRAWL_CSV)"
	@echo "  make nonce-candidates  # Print top nonce/strict-dynamic candidates"
	@echo "  make nonce-spotcheck   # Re-fetch candidate pages & compare header vs HTML nonces"
	@echo "  make nonce-match       # Analyze nonce-match vs security-header cohorts"
	@echo "  make static-pipeline   # Run everything end-to-end"
	@echo "  make help              # Show this help message"
	@echo "  make clean             # Remove generated outputs (CSV, plots)"


# ----------------------------------------------------------------------
# Installation
# ----------------------------------------------------------------------

install:
	@echo "[make] Installing dependencies from requirements.txt ..."
	pip install -r requirements.txt --user


install-env:
	@echo "[make] Creating virtual environment and installing dependencies from requirements.txt ..."
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/pip install -r requirements.txt
	@echo "[make] Done. Activate with:"
	@echo "source $(VENV)/bin/activate"



# ----------------------------------------------------------------------
# Crawl + stats
# ----------------------------------------------------------------------

# Crawl $(INPUT_CSV) and generate $(CRAWL_CSV).
# filter_csp_urls.py already:
#   - calls filter_csp_urls(...)
#   - writes $(CRAWL_CSV)
#   - runs get_stats()
crawl: $(CRAWL_CSV)
	@echo "[make] Crawl already done: $(CRAWL_CSV)"

$(CRAWL_CSV):
	@echo "[make] Starting crawl via pipeline/filter_csp_urls.py ..."
	$(PYTHON) ./pipeline/filter_csp_urls.py \
		--input $(INPUT_CSV) \
		--output $(CRAWL_CSV) \
		--visit-id $(VISIT_ID) \
		--concurrency $(CONCURRENCY) \
		--rows ${ROWS}

# Re-run stats-only (does NOT re-crawl; just reads the CSV).
# If you want a stats-only entry point later, you can wrap get_stats() separately.
stats: $(CRAWL_CSV)
	@echo "[make] Re-running stats on $(CRAWL_CSV) ..."
	$(PYTHON) ./pipeline/filter_csp_urls.py \
	--input $(INPUT_CSV) \
	--output $(CRAWL_CSV) \
	--visit-id $(VISIT_ID) \
	--concurrency $(CONCURRENCY) \
	--stats-only

# ----------------------------------------------------------------------
# Security-header analysis (analysis_out/*)
# ----------------------------------------------------------------------

# Security header / CSP strictness analysis:
#   - analysis_out/security_header_adoption.png
#   - analysis_out/csp_vs_hsts_cohorts.png
#   - analysis_out/strictness_correlations.png
#   - analysis_out/csp_security_flags_rowwise.csv
analysis-security: $(ANALYSIS_DIR)/csp_security_flags_rowwise.csv
	@echo "[make] Security-header analysis done."

$(ANALYSIS_DIR)/csp_security_flags_rowwise.csv: $(CRAWL_CSV)
	@echo "[make] Running analysis/analyze_csp_filter_data.py ..."
	$(PYTHON) ./analysis/analyze_csp_filter_data.py \
	--csv $(CRAWL_CSV) \
	--outdir $(ANALYSIS_DIR) \
	--file-type $(FILE_TYPE)

# ----------------------------------------------------------------------
# Nonce helpers: candidates + spotcheck + match vs cohorts
# ----------------------------------------------------------------------

# Print nonce/strict-dynamic candidates (for quick inspection).
nonce-candidates: $(CRAWL_CSV)
	@echo "[make] Running nonce_candidates on $(CRAWL_CSV) ..."
	$(PYTHON) ./nonce/nonce_candidates.py \
	--csv $(CRAWL_CSV) \
	--outdir $(NONCE_OUT_DIR) \
	--file-type $(FILE_TYPE)

# Re-fetch candidate pages and compare header nonce vs HTML script nonces.
# --n $(NONCE_SPOT_N) 
$(NONCE_SPOT_CSV): $(CRAWL_CSV)
	@echo "[make] Running nonce_spotcheck.py ..."
	$(PYTHON) ./nonce/nonce_spotcheck.py \
	--csv $(CRAWL_CSV) \
	--out $(NONCE_OUT_DIR) \
	--workers $(NONCE_SPOT_WORKERS) \

nonce-spotcheck: $(NONCE_SPOT_CSV)
	@echo "[make] Nonce spotcheck CSV ready at $(NONCE_SPOT_CSV)"

# Analyze nonce-match vs security-header cohorts (HSTS, XCTO, etc.).
nonce-match: $(NONCE_SPOT_CSV) $(CRAWL_CSV)
	@echo "[make] Running analysis/match_vs_mismatch_headers.py ..."
	$(PYTHON) ./analysis/match_vs_mismatch_headers.py \
	--spotcheck-csv $(NONCE_SPOT_CSV) \
	--crawl-csv $(CRAWL_CSV) \
	--cohort-output $(ANALYSIS_DIR)/csp_vs_hsts_cohorts.png \
	--hsts-plot $(ANALYSIS_DIR)/nonce_match_by_hsts.png \
	--xcto-plot $(ANALYSIS_DIR)/nonce_match_by_xcto.png \
	--forest-plot $(ANALYSIS_DIR)/nonce_match_forest.png \
	--file-type $(FILE_TYPE)


# ----------------------------------------------------------------------
# Sandbox
# ----------------------------------------------------------------------

sandbox-run:
	@echo "[make] Running sandbox/app.py ..."
	$(PYTHON) ./sandbox/app.py
	@echo "[make] Sandbox running at http://127.0.0.1:5000"

sandbox-validation:
	@echo "[make] Running sandbox/sandbox_validation.py ..."
	$(PYTHON) ./sandbox/sandbox_validation.py \
	--base-url http://127.0.0.1:5000 \
	--out $(NONCE_OUT_DIR)/sandbox_validation_results.csv

# ----------------------------------------------------------------------
# Cleanup
# ----------------------------------------------------------------------

clean:
	@echo "[make] Cleaning generated outputs ..."
	@if [ -f "$(CRAWL_CSV)" ]; then rm -f "$(CRAWL_CSV)"; fi
	@if [ -d "$(ANALYSIS_DIR)" ]; then rm -rf "$(ANALYSIS_DIR)"; fi
	@if [ -d "$(NONCE_OUT_DIR)" ]; then rm -rf "$(NONCE_OUT_DIR)"; fi
	
