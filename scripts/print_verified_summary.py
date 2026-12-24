#!/usr/bin/env python3
"""Print verified audit summary directly from data/verified_claims_ledger.json to terminal stdout."""

import json
from pathlib import Path

LEDGER = Path(__file__).resolve().parent.parent / "data" / "verified_claims_ledger.json"
d = json.loads(LEDGER.read_text(encoding="utf-8"))
m = {r.get("metric_id", r.get("metric_key")): r for r in d["summary_metrics"]}

rows = [
    ("signed_or_oidc",         "Signed commits / OIDC provenance"),
    ("has_security_md",        "Has SECURITY.md disclosure policy"),
    ("missing_repo_or_404",    "Missing or HTTP-404 source repo"),
    ("brand_impersonation",    "Third-party brand impersonation"),
    ("prod_wildcard_bind",     "Production 0.0.0.0 wildcard bind"),
    ("dual_engine_hc_cve",     "Dual High/Crit dep CVEs (Grype+Trivy)"),
    ("cisa_kev_cve",           "CISA KEV CVE in lockfile"),
    ("verified_secret_leak",   "Verified credential exposure"),
    ("verified_rce_sink",      "Verified exec / shell=True / vm sink"),
    ("verified_instr_contam",  "Raw injection / bidi in active rules"),
    ("h1_confirmed_malicious", "ACH H1: Confirmed active malware"),
    ("h2_severe_defect",       "ACH H2: Severe security/supply defect"),
    ("h3_provenance_opacity",  "ACH H3: Provenance / brand opacity"),
    ("h4_dual_use_exposure",   "ACH H4: Dual-use / rules / 0.0.0.0"),
    ("h5_clean_baseline",      "ACH H5: Clean static baseline"),
]

print("\x1b[97;1mMCP & AGENT SKILL PASSIVE AUDIT SUMMARY  (Snapshot: 2026-12-24 UTC | N=100 Community vs N=10 Official)\x1b[0m")
print("-" * 106)
print(f"{'METRIC':<39} {'COMMUNITY (N=100, 95% CI)':<29} {'OFFICIAL (N=10)':<18} {'FISHER P'}")
print("-" * 106)
for k, lbl in rows:
    r = m[k]
    c_str = f"{r['community_k']:>2}/100 ({r['community_pct']:>5.1f}%, {r['community_wilson_95ci']})"
    o_str = f"{r['official_k']:>2}/10 ({r['official_pct']:>5.1f}%)"
    pv = r["fisher_p_value"]
    if pv < 0.05:
        p_str = f"\x1b[93;1m{pv:.5f} *\x1b[0m"
        lbl_d = f"\x1b[97;1m{lbl:<39}\x1b[0m"
    elif k == "h1_confirmed_malicious":
        p_str = f"{pv:.5f}"
        lbl_d = f"\x1b[92;1m{lbl:<39}\x1b[0m"
    else:
        p_str = f"{pv:.5f}"
        lbl_d = f"{lbl:<39}"
    print(f"{lbl_d} {c_str:<29} {o_str:<18} {p_str}")
print("-" * 106)
print("Note: * two-sided Fisher exact p < 0.05. Registry zero-source packages (npm+PyPI): 5/50 (10.0%, CI 4.3%-21.4%).")
print("Raw secret-scanner alerts triaged (+/-30 lines): 10,444 -> 3 verified targets (99.88% InfoSec corpus noise).")
