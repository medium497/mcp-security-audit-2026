# Security & OSINT MCP Server Audit (2026)

> **Full Investigation Writeup on Medium:** [I Audited 100 Security MCP Servers: 0 Backdoors, 4 Supply-Chain Failures](https://medium.com/@felt_boots/i-audited-100-security-mcp-servers-0-backdoors-4-supply-chain-failures-b3efd1bd7a8c)

Companion artifacts, passive pre-install scanner, YARA/Sigma detection rules, and reproducible cohort manifests for the passive static & OSINT audit of **100 public Security/OSINT MCP servers and Agent Skills (`SKILL.md`)** benchmarked against **10 official vendor MCP repositories** (`N = 110`, captured December 24, 2026 UTC).

## Headline Results (`N = 100` Community vs. `N = 10` Official Baseline)

| Metric | Community (`N = 100`, 95% Wilson CI) | Official (`N = 10`) | Fisher `p` |
| --- | --- | --- | --- |
| Confirmed active backdoors (`ACH H1`) | **0/100** (0.0%, 0.0%–3.7%) | **0/10** (0.0%) | `1.00000` |
| Severe unintended defects (`ACH H2`) | **15/100** (15.0%, 9.3%–23.3%) | **3/10** (30.0%) | `0.20918` |
| Provenance opacity / brand impersonation (`ACH H3`) | **32/100** (32.0%, 23.7%–41.7%) | **0/10** (0.0%) | **`0.03301 *`** |
| Signed commits or OIDC provenance | **54/100** (54.0%, 44.3%–63.4%) | **10/10** (100.0%) | **`0.00482 *`** |
| Dual-confirmed High/Crit dep CVEs (Grype + Trivy) | **16/100** (16.0%, 10.1%–24.4%) | **6/10** (60.0%) | **`0.00414 *`** |
| Active CISA KEV CVE in lockfile | **2/100** (2.0%, 0.6%–7.0%) | **3/10** (30.0%) | **`0.00503 *`** |
| Missing or HTTP-404 source repo (npm + PyPI, `N = 50`) | **5/50** (10.0%, 4.3%–21.4%) | **0/10** (0.0%) | `1.00000` |

*\* Statistically significant two-sided Fisher exact test (`p < 0.05`). Zero raw secrets or live exploit PoCs are included anywhere in this repository.*

## Quickstart: Run the 2-Minute Pre-Install Check

`scripts/quick_mcp_check.py` is a standalone, zero-dependency Python 3.10+ static scanner. Unpack any GitHub repo, npm tarball (`npm pack <pkg>` + `tar -xzf`), or PyPI sdist (`pip download --no-deps --no-binary :all:`) into a scratch directory without executing it, then run:

```bash
python3 scripts/quick_mcp_check.py /path/to/unpacked_mcp_server
```

It checks passively for:
- Packaged credential dotfiles (`.mcpregistry_github_token`, `.mcpregistry_registry_token`, `.npmrc`, `.pypirc`, `.env`)
- Bidirectional and tag Unicode obfuscation (`U+202E`, `U+2066`–`U+2069`, `U+E0000`–`U+E007F`) in `SKILL.md` / rule files
- Unsandboxed execution sinks (`shell=True`, `vm.runInContext`, `child_process.exec`, `eval`/`exec`) and `0.0.0.0` wildcard bindings
- Opaque compiled binaries (`.dll`, `.exe`, `.so`, `.jar`) and npm lifecycle hooks (`preinstall`/`install`/`postinstall`)

Print the verified 15-metric audit summary directly from the ledger:

```bash
python3 scripts/print_verified_summary.py
```

## Repository Contents

- **`scripts/quick_mcp_check.py`** — Standalone zero-dependency pre-install static scanner (`Python 3.10+`).
- **`scripts/print_verified_summary.py`** — CLI summary renderer reading `data/verified_claims_ledger.json`.
- **`rules/mcp_poisoning.yar`** — 5 YARA rules covering packaged `.mcpregistry_*` tokens, bidi/tag Unicode injection, `node:vm` sinks, and `shell=True` + `0.0.0.0` bridges.
- **`rules/sigma_mcp_suspicious_exec.yml`** — Sigma endpoint detection rule for anomalous child shells spawned by MCP hosts (`node`, `npx`, `uvx`, `python`).
- **`data/cohort.csv`** — Complete 110-target stratified manifest (GitHub MCP, npm MCP, PyPI MCP, Agent Skills, and 10 official vendor baselines).
- **`data/cohort_exclusions.csv`** — Transparent exclusion log of all 120 filtered candidates and rejection reasons.
- **`data/rejected_false_positives.csv`** — Manual ±30-line triage log explaining why 99.88% of 10,444 raw secret alerts were InfoSec corpus noise.
- **`data/verified_claims_ledger.csv` & `.json`** — 3-source corroborated claims ledger, Wilson 95% confidence intervals, and Fisher exact p-values.
- **`tables/medium_gist_tables.md`** — Full Markdown reference tables (stratum breakdown, top verified case studies, remediation roadmap `P0`–`P2`).

## Responsible Disclosure & Ethics

All 110 targets were collected passively without code execution, installation, or external file upload (`UPLOAD_PROHIBITED = True`). Actionable defects follow a private 90-day Coordinated Vulnerability Disclosure (CVD) process; no live tokens, raw secrets, or weaponized PoCs are published here.

## License

MIT — see [LICENSE](LICENSE).
