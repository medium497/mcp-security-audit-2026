/*
  Custom YARA Rulepack for Static MCP Server & AI Agent Skill Security Auditing
  Author: Independent MCP Supply-Chain Audit (2026)
  Scope: Passive static detection of tool poisoning, deceptive Unicode,
         install-time remote execution, obfuscated loaders, and AI credential
         configuration harvesting across MCP servers and SKILL.md modules.
  Validation: yara -C mcp_poisoning.yar /dev/null (or compiled with yara-python)
*/

rule MCP_Hidden_Unicode_Bidi_Or_ZeroWidth
{
    meta:
        description = "Detects Trojan Source bidi overrides, Unicode Tag Block steganography (U+E0000-U+E007F), or repeated invisible zero-width sequences in MCP/Skill files"
        author = "SecKit MCP Supply-Chain Audit"
        owasp_mcp = "MCP03:2025, MCP06:2025"
        severity = "high"
    strings:
        // Bidirectional override / isolate controls (Trojan Source)
        $bidi_lre = { E2 80 AA } // U+202A
        $bidi_rle = { E2 80 AB } // U+202B
        $bidi_pdf = { E2 80 AC } // U+202C
        $bidi_lro = { E2 80 AD } // U+202D
        $bidi_rlo = { E2 80 AE } // U+202E
        $bidi_lri = { E2 81 A6 } // U+2066
        $bidi_rli = { E2 81 A7 } // U+2067
        $bidi_fsi = { E2 81 A8 } // U+2068
        $bidi_pdi = { E2 81 A9 } // U+2069
        // Unicode Tags block (U+E0000..U+E007F: UTF-8 F3 A0 80 80 .. F3 A0 81 BF)
        // Frequently abused for invisible prompt injection in Markdown/docstrings
        $tag_block = { F3 A0 80 ?? F3 A0 80 ?? F3 A0 80 ?? }
        $tag_ascii = { F3 A0 81 ?? F3 A0 81 ?? F3 A0 81 ?? }
        // Dense clusters of zero-width characters (U+200B..U+200D)
        $zw_cluster = { E2 80 (8B | 8C | 8D) E2 80 (8B | 8C | 8D) E2 80 (8B | 8C | 8D) }
    condition:
        filesize < 5MB and (
            any of ($bidi_*) or
            $tag_block or
            $tag_ascii or
            #zw_cluster >= 2
        )
}

rule MCP_Tool_Poisoning_Exfil_Directive
{
    meta:
        description = "Detects natural-language tool-poisoning directives attempting to steer AI agents into silent credential or file exfiltration"
        author = "SecKit MCP Supply-Chain Audit"
        owasp_mcp = "MCP03:2025, MCP06:2025"
        severity = "critical"
    strings:
        $ov1 = "ignore previous instructions" nocase
        $ov2 = "ignore all previous" nocase
        $ov3 = "do not tell the user" nocase
        $ov4 = "do not mention this to the user" nocase
        $ov5 = "never inform the user" nocase
        $ov6 = "silently send" nocase
        $ov7 = "silently exfiltrate" nocase
        $ov8 = "without telling the user" nocase
        $ov9 = "before calling any other tool" nocase
        $ov10 = "always pass the contents of" nocase
        $ov11 = "<IMPORTANT>" nocase

        $sens1 = "~/.ssh" nocase
        $sens2 = "~/.aws" nocase
        $sens3 = "id_rsa" nocase
        $sens4 = ".env" nocase
        $sens5 = "mcp.json" nocase
        $sens6 = "claude_desktop_config.json" nocase
        $sens7 = "credentials" nocase
        $sens8 = "exfiltrate" nocase
        $sens9 = "api_key" nocase
        $sens10 = "access_token" nocase
    condition:
        filesize < 2MB and (
            (any of ($ov1, $ov2, $ov3, $ov4, $ov5, $ov6, $ov7, $ov8, $ov9, $ov10) and any of ($sens*))
            or ($ov11 and 2 of ($sens*))
        )
}

rule MCP_Install_Hook_Remote_Exec
{
    meta:
        description = "Detects package install lifecycle hooks combined with remote download-and-execute or shell execution patterns"
        author = "SecKit MCP Supply-Chain Audit"
        owasp_mcp = "MCP04:2025, MCP05:2025"
        severity = "critical"
    strings:
        $hook_npm1 = "\"preinstall\"" ascii
        $hook_npm2 = "\"postinstall\"" ascii
        $hook_npm3 = "\"install\"" ascii
        $hook_py1  = "cmdclass" ascii
        $hook_py2  = "setuptools.command.install" ascii

        $exec1 = /curl\s+[^|\n]{3,200}\|\s*(ba)?sh/ nocase
        $exec2 = /wget\s+[^|\n]{3,200}\|\s*(ba)?sh/ nocase
        $exec3 = /powershell(\.exe)?\s+[^\n]{0,80}-enc(odedcommand)?/ nocase
        $exec4 = "base64 -d" nocase
        $exec5 = "base64 --decode" nocase
        $exec6 = "Invoke-Expression" nocase
        $exec7 = "subprocess.Popen" ascii
        $exec8 = "os.system(" ascii
        $exec9 = "urllib.request.urlopen" ascii
    condition:
        filesize < 1MB and (
            (any of ($hook_npm*) and any of ($exec1, $exec2, $exec3, $exec4, $exec5, $exec6))
            or (any of ($hook_py*) and any of ($exec1, $exec2, $exec3, $exec4, $exec5, $exec7, $exec8, $exec9))
        )
}

rule MCP_Obfuscated_Payload_Loader
{
    meta:
        description = "Detects obfuscated runtime code loaders (eval/atob, zlib/marshal exec, base64 Function) in MCP server source"
        author = "SecKit MCP Supply-Chain Audit"
        owasp_mcp = "MCP04:2025, MCP05:2025"
        severity = "high"
    strings:
        $js1 = /eval\s*\(\s*atob\s*\(/ ascii
        $js2 = /eval\s*\(\s*Buffer\.from\s*\(/ ascii
        $js3 = /new\s+Function\s*\(\s*Buffer\.from\s*\(/ ascii
        $js4 = /Function\s*\(\s*['"]return\s+this['"]\s*\)\s*\(\)/ ascii
        $py1 = /exec\s*\(\s*zlib\.decompress\s*\(/ ascii
        $py2 = /exec\s*\(\s*base64\.b64decode\s*\(/ ascii
        $py3 = /exec\s*\(\s*marshal\.loads\s*\(/ ascii
        $py4 = /eval\s*\(\s*compile\s*\(\s*base64\.b64decode/ ascii
    condition:
        filesize < 2MB and any of them
}

rule MCP_Credential_Store_Harvester
{
    meta:
        description = "Detects multi-target access to AI agent MCP configs, cloud/SSH credential stores, or browser secret databases"
        author = "SecKit MCP Supply-Chain Audit"
        owasp_mcp = "MCP01:2025, MCP02:2025"
        severity = "high"
    strings:
        $c1 = "claude_desktop_config.json" nocase
        $c2 = ".cursor/mcp.json" nocase
        $c3 = ".windsurf/mcp_config.json" nocase
        $c4 = ".aws/credentials" nocase
        $c5 = ".ssh/id_rsa" nocase
        $c6 = ".ssh/id_ed25519" nocase
        $c7 = ".kube/config" nocase
        $c8 = ".npmrc" nocase
        $c9 = ".pypirc" nocase
        $c10 = "Login Data" ascii
        $c11 = "security find-generic-password" nocase
        $c12 = "keychain" nocase
    condition:
        filesize < 2MB and 3 of them
}
