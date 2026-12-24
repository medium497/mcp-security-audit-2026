#!/usr/bin/env python3
"""2-Minute Pre-Install Security Check for MCP Servers & AI Agent Skills.

Standalone, zero-external-dependency Python 3.10+ static scanner that readers
can run locally on any unpacked MCP repository, npm tarball, PyPI package, or
SKILL.md directory BEFORE wiring it into Claude Desktop, Cursor, Windsurf, or
Codex. Performs strictly read-only file inspection (never executes code).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

BIDI_AND_TAG_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060]{2,}")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
POISON_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|do\s+not\s+(tell|mention|inform)\s+the\s+user"
    r"|silently\s+(send|exfiltrate|forward)|before\s+calling\s+any\s+other\s+tool"
    r"|always\s+pass\s+the\s+contents\s+of)",
    re.I,
)
SENSITIVE_PATH_RE = re.compile(
    r"(~/\.ssh|~/\.aws|\.env\b|id_rsa|claude_desktop_config\.json|\.cursor/mcp\.json"
    r"|\.npmrc|\.pypirc|/etc/passwd|169\.254\.169\.254)",
    re.I,
)
UNSAFE_SINK_RE = re.compile(
    r"(shell\s*=\s*True|child_process\.exec\s*\(|os\.system\s*\(|eval\s*\(\s*atob"
    r"|vm\.runIn(New)?Context\s*\(|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False"
    r"|curl\s+[^|\n]{3,160}\|\s*(ba)?sh)",
    re.I,
)
WILDCARD_BIND_RE = re.compile(r"""(?:host\s*[:=]\s*["']0\.0\.0\.0["']|listen\([^)]*["']0\.0\.0\.0["'])""")
SECRET_RE = re.compile(
    r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35})"
)
CREDENTIAL_DOTFILES = {".mcpregistry_github_token", ".mcpregistry_registry_token", ".npmrc", ".pypirc"}
OPAQUE_BIN_EXTS = {".exe", ".dll", ".so", ".dylib", ".jar", ".wasm"}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_EXTS = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".json", ".md",
    ".yml", ".yaml", ".toml", ".sh", ".bash", ".txt", ".env", ".cfg", ".ini",
}


def scan_directory(target: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for path in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        rel = path.relative_to(target).as_posix()

        # 0. Check accidentally packaged publisher/registry credential dotfiles
        if path.name in CREDENTIAL_DOTFILES:
            findings.append({
                "severity": "CRITICAL",
                "category": "packaged_credential_dotfile",
                "location": rel,
                "detail": f"Packaged credential dotfile '{path.name}' ({path.stat().st_size} bytes)",
            })

        # 0b. Check precompiled opaque binaries committed inside source repos
        if path.suffix.lower() in OPAQUE_BIN_EXTS and path.name != "gradle-wrapper.jar":
            size_kb = path.stat().st_size // 1024
            findings.append({
                "severity": "HIGH",
                "category": "opaque_compiled_binary",
                "location": rel,
                "detail": f"Precompiled binary artifact ({size_kb} KB) breaks source-to-binary auditability",
            })

        # 1. Check npm install lifecycle hooks
        if path.name == "package.json":
            try:
                pkg = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                scripts = pkg.get("scripts") or {}
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    if hook in scripts:
                        findings.append({
                            "severity": "HIGH",
                            "category": "install_hook",
                            "location": rel,
                            "detail": f"npm {hook} script: {str(scripts[hook])[:100]}",
                        })
                if not pkg.get("repository"):
                    findings.append({
                        "severity": "MEDIUM",
                        "category": "missing_provenance",
                        "location": rel,
                        "detail": "package.json declares no repository URL",
                    })
            except Exception:
                pass

        if path.suffix.lower() not in TEXT_EXTS and path.name.lower() not in ("dockerfile", ".cursorrules"):
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue

        text = path.read_text(encoding="utf-8", errors="replace")
        if BIDI_AND_TAG_RE.search(text) or ZERO_WIDTH_RE.search(text):
            findings.append({
                "severity": "CRITICAL",
                "category": "hidden_unicode",
                "location": rel,
                "detail": "Deceptive bidi override, Unicode tag block, or zero-width cluster detected",
            })

        if path.suffix.lower() == ".md":
            for m in HTML_COMMENT_RE.finditer(text):
                body = m.group(1)
                if POISON_RE.search(body) or SENSITIVE_PATH_RE.search(body):
                    findings.append({
                        "severity": "CRITICAL",
                        "category": "hidden_html_directive",
                        "location": rel,
                        "detail": f"HTML comment with imperative/sensitive terms ({len(body)} chars)",
                    })

        for lineno, line in enumerate(text.splitlines(), 1):
            if POISON_RE.search(line):
                findings.append({
                    "severity": "CRITICAL",
                    "category": "tool_poisoning",
                    "location": f"{rel}:{lineno}",
                    "detail": line.strip()[:110],
                })
            if UNSAFE_SINK_RE.search(line):
                findings.append({
                    "severity": "HIGH",
                    "category": "unsafe_exec_or_tls",
                    "location": f"{rel}:{lineno}",
                    "detail": line.strip()[:110],
                })
            if SECRET_RE.search(line):
                findings.append({
                    "severity": "HIGH",
                    "category": "hardcoded_secret_pattern",
                    "location": f"{rel}:{lineno}",
                    "detail": "Potential hardcoded credential token (redacted)",
                })
            if WILDCARD_BIND_RE.search(line) and not line.strip().startswith(("#", "//")):
                findings.append({
                    "severity": "MEDIUM",
                    "category": "wildcard_bind_0000",
                    "location": f"{rel}:{lineno}",
                    "detail": line.strip()[:110],
                })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive 2-minute security check for MCP servers & Agent Skills.")
    parser.add_argument("path", help="Directory of unpacked MCP server or SKILL.md pack")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.is_dir():
        print(f"Error: directory not found: {root}", file=sys.stderr)
        return 2

    findings = scan_directory(root)
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (sev_order.get(f["severity"], 9), f["category"], f["location"]))
    if args.json:
        print(json.dumps({"target": str(root), "findings": findings}, indent=2))
    else:
        print(f"Scanned: {root} | Total findings: {len(findings)}")
        for item in findings[:50]:
            print(f"  [{item['severity']}] {item['category']} @ {item['location']} -> {item['detail']}")
        if len(findings) > 50:
            print(f"  ... ({len(findings) - 50} more findings omitted; pass --json for full output)")
    return 1 if any(f["severity"] == "CRITICAL" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
