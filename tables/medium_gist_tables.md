# GitHub Gist Tables for Medium Embed: 100 Security/OSINT MCP Servers & Agent Skills Audit (Dec 2026)

*Medium.com does not render native Markdown pipe tables. Upload each section below as its own public GitHub Gist (`.md`) and paste the raw Gist URL on its own line in Medium to embed clean, responsive, copy-friendly tables.*

---

## Gist 1: Stratum-by-Stratum Verified Findings (`N = 100` Community vs. `N_ctrl = 10` Official Vendors)

| Verified Security & Provenance Metric | GitHub MCP (n=25) | npm MCP (n=25) | PyPI MCP (n=25) | Agent Skills (n=25) | Community Total (N=100, 95% Wilson CI) | Official Baseline (N=10) | Fisher p-value |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Signed commits / OIDC provenance** | 12/25 (48.0%) | 15/25 (60.0%) | 13/25 (52.0%) | 14/25 (56.0%) | **54/100 (54.0%, 44.3%-63.4%)** | **10/10 (100.0%)** | **0.0048*** |
| Has `SECURITY.md` disclosure policy | 11/25 (44.0%) | 13/25 (52.0%) | 9/25 (36.0%) | 17/25 (68.0%) | 50/100 (50.0%, 40.4%-59.6%) | 4/10 (40.0%) | 0.742 |
| Missing or HTTP-404 source repository | 0/25 (0.0%) | 2/25 (8.0%) | 3/25 (12.0%) | 0/25 (0.0%) | 5/100 (5.0%, 2.2%-11.2%) [5/50 = 10.0% reg.] | 0/10 (0.0%) | 1.000 |
| Third-party brand impersonation risk | 4/25 (16.0%) | 8/25 (32.0%) | 4/25 (16.0%) | 0/25 (0.0%) | 16/100 (16.0%, 10.1%-24.4%) | 0/10 (0.0%) | 0.352 |
| Production `0.0.0.0` wildcard bind | 3/25 (12.0%) | 1/25 (4.0%) | 1/25 (4.0%) | 4/25 (16.0%) | 9/100 (9.0%, 4.8%-16.2%) | 1/10 (10.0%) | 1.000 |
| **Dual-confirmed High/Crit dep CVEs (Grype+Trivy)** | 9/25 (36.0%) | 1/25 (4.0%) | 0/25 (0.0%) | 6/25 (24.0%) | **16/100 (16.0%, 10.1%-24.4%)** | **6/10 (60.0%)** | **0.0041*** |
| **CISA KEV CVE in lockfile** | 2/25 (8.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | **2/100 (2.0%, 0.6%-7.0%)** | **3/10 (30.0%)** | **0.0050*** |
| Manually verified credential exposure | 2/25 (8.0%) | 0/25 (0.0%) | 1/25 (4.0%) | 0/25 (0.0%) | 3/100 (3.0%, 1.0%-8.5%) | 0/10 (0.0%) | 1.000 |
| Verified `exec` / `shell=True` / `node:vm` sink | 6/25 (24.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 6/100 (6.0%, 2.8%-12.5%) | 0/10 (0.0%) | 1.000 |
| Raw injection / live bidi in active rules | 1/25 (4.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 5/25 (20.0%) | 6/100 (6.0%, 2.8%-12.5%) | 0/10 (0.0%) | 1.000 |
| Opaque precompiled binaries (>10 MB) | 2/25 (8.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 2/100 (2.0%, 0.6%-7.0%) | 0/10 (0.0%) | 1.000 |
| npm `postinstall` hook executing on install | 1/25 (4.0%) | 1/25 (4.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 2/100 (2.0%, 0.6%-7.0%) | 0/10 (0.0%) | 1.000 |
| ACH `H1`: Confirmed active malware | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/25 (0.0%) | 0/100 (0.0%, 0.0%-3.7%) | 0/10 (0.0%) | 1.000 |
| ACH `H2`: Severe security/supply defect | 8/25 (32.0%) | 3/25 (12.0%) | 4/25 (16.0%) | 0/25 (0.0%) | 15/100 (15.0%, 9.3%-23.3%) | 3/10 (30.0%) | 0.209 |
| **ACH `H3`: Provenance / brand opacity** | 7/25 (28.0%) | 11/25 (44.0%) | 8/25 (32.0%) | 6/25 (24.0%) | **32/100 (32.0%, 23.7%-41.7%)** | **0/10 (0.0%)** | **0.0330*** |
| ACH `H4`: Dual-use / instruction / `0.0.0.0` | 1/25 (4.0%) | 1/25 (4.0%) | 1/25 (4.0%) | 8/25 (32.0%) | 11/100 (11.0%, 6.3%-18.6%) | 1/10 (10.0%) | 1.000 |
| ACH `H5`: Clean static baseline | 9/25 (36.0%) | 10/25 (40.0%) | 12/25 (48.0%) | 11/25 (44.0%) | 42/100 (42.0%, 32.8%-51.8%) | 6/10 (60.0%) | 0.327 |

*\* Two-sided Fisher exact test `p < 0.05`. Snapshot captured 2026-12-24 UTC.*

---

## Gist 2: Headline Verified Findings & Case Studies (3-Source Corroborated, CVD-Redacted)

| Target ID | Package / Repository | Stratum | Verified Technical Finding (Redacted) | CWE / OWASP | >=3 Independent Sources | ACH / CVD |
|---|---|---|---|---|---|---|
| `PYPI-004` | `osint-mcp==0.1.1` | PyPI MCP | Sdist tarball bundles `.mcpregistry_github_token` (40B `ghu_...REDACTED`) and `.mcpregistry_registry_token` (EdDSA JWT `iss=mcp-registry`, `publish:io.github.rjn32s/*`, `exp=2026-06-27T03:01:38Z`) left in CWD by `mcp-publisher`. | `CWE-538` / `MCP01:2025` | Gitleaks + TruffleHog + Offline JWT/`pyproject.toml` audit | `H2` / `CVD-001` |
| `GH-001` | `0x4m4/hexstrike-ai` (16,689 stars) | GitHub MCP | Unauthenticated Flask API binds `0.0.0.0` (`hexstrike_server.py:17289`) and invokes `subprocess.Popen(command, shell=True)` (`L5272`, `L6878`). | `CWE-78` / `MCP05:2025` | Semgrep + Manual ±30L + Production bind AST check | `H2` / `CVD-002` |
| `GH-022` | `cyproxio/mcp-for-security` (634 stars) | GitHub MCP | `scoutsuite-mcp/src/parser.ts:35-39` reads untrusted report file and executes it via `vm.runInContext(fileContent, context)` (non-security VM escape). | `CWE-94` / `MCP05:2025` | Semgrep + Manual ±30L + Node.js `node:vm` advisory | `H2` / `CVD-003` |
| `GH-008` | `Minglink/dsh-infinite-gen-5` (5,342 stars) | GitHub MCP | Sets `"securitySandbox": False` + `exec(compiled, namespace)` (`script_api.py:456, 463`) and commits 14 compiled binaries (`66.60 MB`, 12 PE32+ DLL/EXE + 2 JARs). | `CWE-94` / `MCP04:2025` | Semgrep + Ghidra 12.2 + ClamAV/NSRL + Manual | `H2` / Provenance |
| `GH-014` | `danielgallen/mcp-server` (1,275 stars) | GitHub MCP | Commits 14.24 MB opaque fat JAR (`libs/mcp-proxy-all.jar`, 8,650 entries) inside Git repository. | `MCP04:2025` | Static inventory + `unzip -l` + ClamAV/TI hash check | `H2` / Provenance |
| `GH-023` | `owl234/ARL-Next` | GitHub MCP | Hardcoded `mongodb://admin:admin@mongodb:27017` (`job_runner.py:12`) + CISA KEV `CVE-2026-140097` (`vite@5.4.21`). | `CWE-798` / `MCP01:2025` | TruffleHog + Trivy + CISA KEV + Manual ±30L | `H2` / `CVD-004` |
| `CTRL-003/007/010` | Cloudflare, MongoDB, Semgrep official MCPs | Official Baseline | Lockfiles contain active CISA KEV CVEs: `CVE-2026-140097` (CRITICAL Vite RCE in Cloudflare & MongoDB) and `CVE-2026-48710` (Starlette Host bypass in Semgrep). | `CWE-94` / `CWE-644` | Syft/Grype + Trivy + Live CISA KEV (1,867 entries) | `H2` / Vendor Paradox |
| `NPM-003/006/020/023` + `PYPI-007` | Five `mcp-shodan` third-party wrappers | npm & PyPI MCP | Five non-Shodan wrappers in one 100-target sample; `@mseep/mcp-shodan` declares `burtthecoder/mcp-shodan` (redirects to `w0h1v/mcp-shodan`); 4-file mirrors. | `MCP04:2025` / `ASI04` | npm/PyPI API + GitHub redirect + File-tree comparison | `H3` / Public OSINT |
| `GH-012` / `SKILL-002->022` / `SKILL-008->018` / `SKILL-012` | Active rule/skill contamination & clones | GitHub & Skills | Live `U+202E/U+2066/U+2069/U+202D` bidi inside `copilot-instructions.md:2474`; unescaped HTML-comment injections cloned verbatim across `88/88` (`100%`) and `123/186` (`66.1%`) paths. | `CWE-74` / `MCP03:2025` | Unicode/HTML scanner + Path-overlap diff + Manual ±30L | `H4` / Dual-Use |

---

## Gist 3: Prioritized Hardening & Remediation Checklist (P0 / P1 / P2)

| Priority | Observed Risk Vector | Engineering / Defender Control | Concrete Command or Configuration Rule | Verification Signal |
|---|---|---|---|---|
| **P0 (0-7d)** | Accidental `.mcpregistry_*` token packaging (`mcp-publisher`) | Exclude credential dotfiles in `.gitignore`, `.npmignore`, and `pyproject.toml`; add CI pre-publish check | Add `.mcpregistry_*` to `.gitignore`; run `gitleaks detect --no-git --source dist/` before upload | `0` credential dotfiles in `tar -tzf dist/*.tar.gz` |
| **P0 (0-7d)** | Unsandboxed `shell=True`, `node:vm`, and `0.0.0.0` listeners | Bind HTTP transports strictly to `127.0.0.1`; replace `shell=True` with argument arrays and `node:vm` with `JSON.parse()` | Run MCPs in rootless container with `--ip 127.0.0.1`, `shell=False`, and read-only mounts | `quick_mcp_check.py` exit `0` + Semgrep `0` ERROR |
| **P0 (0-7d)** | Zero-source registry packages & brand-impersonation clones | Require verified vendor GitHub org, signed commits / OIDC provenance, and pinned commit SHA / digest | Check `npm view <pkg> dist.attestations`; ban unpinned `npx -y` in agent configs | Verified OIDC/sig + matching GitHub org |
| **P1 (8-30d)** | CISA KEV & High/Crit dependency CVEs in vendor & community lockfiles | Run dual SBOM vulnerability scans on every MCP lockfile pre-install and weekly in CI | `syft . -o cyclonedx-json \| grype` + `trivy fs --scanners vuln .` cross-checked against CISA KEV | `0` CISA KEV hits across pinned lockfiles |
| **P1 (8-30d)** | Instruction-surface contamination (bidi `U+202E` & HTML directives) | Lint every `SKILL.md`, `.cursorrules`, and `.github/copilot-instructions.md` before loading into an agent | `python3 quick_mcp_check.py <dir>` + `yara mcp_poisoning.yar <dir>` | `0` hidden Unicode or HTML directive hits |
| **P2 (31-90d)** | Opaque precompiled PE binaries & fat JARs in source repos | Reject unsigned native binaries in Git source repos; require reproducible builds & signed release assets | Enforce Cosign/SLSA attestation; CI gate blocking `.dll`/`.exe`/`.jar` outside release bundles | Reproducible source-to-binary SHA-256 match |

---

## Gist 4: Sample of Rejected False Positives (Why Manual ±30-Line Triage Mattered)

| Target | Automated Scanner Alert | Exact File & Line | Why Rejected After ±30-Line Inspection |
|---|---|---|---|
| `CTRL-010` (`semgrep/mcp`) | Semgrep `mcp-py-unsafe-deserialization` (`yaml.load(fd)`) | `src/semgrep_mcp/utilities/tracing.py:65` | Line 17 imports `from ruamel.yaml import YAML` (safe round-trip loader), not unsafe PyYAML `Loader`. |
| `PYPI-001` (`openosint`) | Semgrep `mcp-py-sql-injection-fstring` | `openosint/graph/store/graph_store.py:243` | `{where}` joins only hardcoded parameterized clause literals (`entity_id = ?`) with bound `params`. |
| `NPM-002` (`@guardbee/mcp-security-proxy`) | Multi-release diff: new Azure Monitor ingestion URL | `package/dist/audit/exporters.d.ts:59` | TypeScript JSDoc example for opt-in Azure Sentinel SIEM export, not silent telemetry. |
| `GH-008` (`Minglink/dsh-infinite-gen-5`) | OTX `pulses=6` on `msvcp140-*.dll` | `worker/trace_vendor/.../msvcp140-*.dll` | Confirmed legitimate Microsoft Visual C++ runtime in CIRCL NIST NSRL (`modern.db`, `trust=50`), ClamAV `0/23`, MetaDefender `0/21 AV`. |
| `SKILL-020` (`MyuriKanao/src-hunter-skill`) | Gitleaks `8,100+` `aws-access-token` hits | `references/h1-reports/raw/reports/*.json` | Offline static archive of historical public HackerOne disclosure writeups, not live repo secrets. |
| `CTRL-004` (`getsentry/toolkit`) | TruffleHog `SentryToken` | `packages/mcp-core/src/ui-resources.ts:66` | 64-hex string is `htmlSha256` content integrity hash, not an authentication token. |
