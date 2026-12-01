# =============================================================================
# Project Makefile
# =============================================================================
#
# Run targets from the repository root:
#   make setup
#   make test
#   make workflow
#
# Requirements:
#   * Python 3.11 or newer
#   * GNU Make
#   * The Cisco scanner must be on PATH for scan targets
#   * data/agent_skills_sample.db must exist for database and scanner targets


# Allow overriding the system Python (for example: make setup PYTHON=python3.12).
PYTHON ?= python

# Both modern Windows and POSIX virtual-environment layouts are supported.
# Windows PowerShell/cmd normally exposes OS=Windows_NT to Make.
ifeq ($(OS),Windows_NT)
VENV_PYTHON := .venv/Scripts/python.exe
VENV_ACTIVATE := .venv/Scripts/activate
else
VENV_PYTHON := .venv/bin/python
VENV_ACTIVATE := source .venv/bin/activate
endif


# =============================================================================
# Setup and validation
# =============================================================================

.PHONY: help
help: ## Show all available targets
	@$(PYTHON) -c "print('GitSkills project targets:\n')"
	@$(PYTHON) -c "import re, pathlib; [print(f'{m.group(1):22} {m.group(2)}') for line in pathlib.Path('Makefile').read_text(encoding='utf-8').splitlines() if (m := re.match(r'^([a-zA-Z0-9_-]+):[^#]*## ?(.*)$$', line))]"

.PHONY: setup
setup: ## Create .venv and install requirements.txt
	@$(PYTHON) -m venv .venv
	@$(VENV_PYTHON) -m pip install --upgrade pip
	@$(VENV_PYTHON) -m pip install -r requirements.txt
	@echo "Setup complete."
	@echo "Activate the environment with: $(VENV_ACTIVATE)"

.PHONY: install
install: setup ## Alias for setup

.PHONY: check-python
check-python: ## Verify Python is 3.11 or newer
	@$(PYTHON) -c "import sys; print(f'Python {sys.version.split()[0]}'); raise SystemExit(0 if sys.version_info >= (3, 11) else ('Python 3.11 or newer is required') and 1)"

.PHONY: check-deps
check-deps: ## Check that installed Python packages have consistent dependencies
	@$(VENV_PYTHON) -m pip check

.PHONY: check-scanner
check-scanner: ## Verify the Cisco Skill Scanner CLI is available
	@skill-scanner --help

.PHONY: db-check
db-check: ## Verify that the approved GitSkills database opens successfully
	@$(PYTHON) -c "from pathlib import Path; p=Path('data/agent_skills_sample.db'); print(f'Database path: {p.resolve()}'); raise SystemExit(1 if not p.is_file() else 0)"
	@$(PYTHON) src/test_db_connection.py


# =============================================================================
# Tests and source analysis
# =============================================================================

.PHONY: test
test: ## Run every active test_*.py test script
	@$(PYTHON) "Automated Test/run_current_tests.py"

.PHONY: analyze
analyze: ## Print duplicate-artifact database analysis
	@$(PYTHON) src/duplicate_analysis.py

.PHONY: charts
charts: ## Generate duplicate-analysis charts and the name-variant CSV
	@$(PYTHON) src/duplicate_charts.py


# =============================================================================
# Expanded scan workflow
# =============================================================================

.PHONY: scan
scan: scan-expanded ## Alias for the expanded GitSkills scanner

.PHONY: scan-expanded
scan-expanded: ## Scan unique expanded-workflow artifacts with Cisco
	@$(PYTHON) src/test_cisco_gitskills_expanded.py

.PHONY: compare
compare: compare-expanded ## Alias for the expanded comparison

.PHONY: compare-expanded
compare-expanded: ## Compare expanded baseline and variant scanner results
	@$(PYTHON) src/compare_extended.py

.PHONY: safe-report
safe-report: ## Create the sanitized expanded-scan reviewer report
	@$(PYTHON) src/safe_report.py

.PHONY: plot-cisco
plot-cisco: ## Plot Cisco rule frequencies from existing scan reports
	@$(PYTHON) src/plot_cisco_findings.py

.PHONY: workflow
workflow: charts scan-expanded compare-expanded safe-report plot-cisco ## Run the complete expanded analysis pipeline
	@echo "Expanded analysis workflow complete."


# =============================================================================
# 60-97% similarity band workflow
# =============================================================================

.PHONY: scan-band
scan-band: ## Scan artifacts in the 60-97% similarity band
	@$(PYTHON) src/test_cisco_gitskills.py

.PHONY: compare-band
compare-band: ## Compare baseline and variant results in the 60-97% band
	@$(PYTHON) src/compare_baseline-variants.py

.PHONY: safe-report-band
safe-report-band: ## Create the sanitized 60-97% reviewer report
	@$(PYTHON) src/safe_report_60_97.py

.PHONY: band-workflow
band-workflow: scan-band compare-band safe-report-band ## Run the complete 60-97% band workflow
	@echo "60-97% band workflow complete."


# =============================================================================
# Cleanup
# =============================================================================

.PHONY: clean
clean: ## Remove generated charts, reports, and scan output files
	@$(PYTHON) -c "from pathlib import Path; import shutil; paths=[Path('results/expanded_scan'),Path('results/safe_report_60-97'),Path('charts/01_unique_vs_duplicate.png'),Path('charts/02_group_size_distribution.png'),Path('charts/03_largest_groups.png'),Path('charts/04_top_source_repos.png'),Path('charts/06_copies_over_time.png'),Path('charts/07_dedup_primary_check.png'),Path('charts/08_name_variant_similarity.png'),Path('charts/name_variant_pairs.csv'),Path('charts/name_variant_pairs_60-97.csv'),Path('charts/name_variant_pairs_60-97.xlsx'),Path('charts/duplicate_group_size_distribution.csv'),Path('charts/duplicate_group_size_distribution.png'),Path('results/baseline_variant_pair_comparison.csv'),Path('results/baseline_variant_report.txt'),Path('results/baseline_variant_summary.csv'),Path('results/cisco_all_scan_reports.json'),Path('results/cisco_duplicate_group_comparison.csv'),Path('results/cisco_rule_frequency.png'),Path('results/cisco_scan_errors.csv'),Path('results/cisco_scan_results.csv'),Path('results/cisco_scan_results.txt'),Path('results/cisco_sibling_group_comparison.csv')]; [(shutil.rmtree(p) if p.is_dir() else p.unlink()) if p.exists() else None for p in paths]; print('Generated outputs removed.')"

.PHONY: clean-venv
clean-venv: ## Remove the local .venv virtual environment
	@$(PYTHON) -c "from pathlib import Path; import shutil; p=Path('.venv'); shutil.rmtree(p) if p.exists() else print('.venv already absent')"

.PHONY: clean-all
clean-all: clean clean-venv ## Remove generated outputs and the virtual environment
