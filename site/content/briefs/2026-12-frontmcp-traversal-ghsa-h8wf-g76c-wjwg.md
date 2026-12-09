---
brief_id: brief-2026-12-09-frontmcp-traversal-ghsa-h8wf-g76c-wjwg
event_id: brief-2026-12-09-frontmcp-traversal-ghsa-h8wf-g76c-wjwg
revision: 1
activity_at: "2026-12-09T13:54:26Z"
title: 'frontmcp: Manifest file path traversal (CVE-2026-67534)'
slug: 2026-12-frontmcp-traversal-ghsa-h8wf-g76c-wjwg
description: The frontmcp CLI fails to validate the manifest name field during package installation, allowing attackers to overwrite arbitrary files on the system.
date: "2026-12-09T13:54:26Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Tested against source proof of concept and documented fix.
cpes:
  - cpe:2.3:a:frontmcp:frontmcp:*:*:*:*:*:*:*:*
vendors:
  - frontmcp
products:
  - frontmcp
product_versions:
  - product: frontmcp
    range: <= 1.5.6
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: Overwriting ~/.bashrc or ~/.ssh/authorized_keys gives code execution as the developer who ran the install.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    evidence: ~/.ssh/authorized_keys for persistent remote access.
cves:
  - id: CVE-2026-67534
    epss: 0.00284
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-h8wf-g76c-wjwg
  - https://cveawg.mitre.org/api/cve/CVE-2026-67534
action_plan:
  priority: immediate_escalation
  owners:
    - Security Engineering
    - Application Security
  immediate_actions:
    - action: Upgrade frontmcp to 1.5.7 or later across all developer environments.
      owner: Developer Workstation Management
      evidence: CVE-2026-67534 is addressed in frontmcp 1.5.7.
  hunt_leads:
    - lead: Identify successful package installations using the frontmcp CLI that may have attempted traversal patterns.
      data_needed:
        - Process execution logs
        - CLI command line history
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The CLI logs the install directory, allowing for verification of intended vs. actual installation paths.
---

## Overview

The frontmcp CLI tool, a framework for the Model Context Protocol, contains a path traversal vulnerability in its install command. By crafting a package with a malicious 'name' field in its '*.manifest.json' file, an attacker can escape the restricted installation directory ('~/.frontmcp/apps/') and overwrite files in the user's home directory. This flaw occurs because the tool fails to validate the 'name' field before using it in filesystem operations, a check that is already implemented in other parts of the codebase.

## Attack Chain

1. The attacker creates a malicious package directory containing a 'pkg.manifest.json' file.
2. The 'pkg.manifest.json' includes a 'name' field set to directory traversal sequences (e.g., '../..') and a 'bundle' field pointing to a target file (e.g., '.bashrc').
3. The attacker distributes the malicious package via a repository source (e.g., npm or GitHub).
4. A victim executes 'frontmcp install &lt;malicious_package_source>'.
5. The CLI reads the 'pkg.manifest.json' file, parses the attacker-controlled 'name' and 'bundle' values without validation.
6. The CLI uses the 'name' value to resolve an installation directory, traversing out of the intended folder to the user's home directory.
7. The 'copyIfExists' function overwrites the specified target file (e.g., '~/.bashrc') with attacker-controlled content from the 'bundle'.
8. The overwritten file is executed or accessed by the system, leading to arbitrary code execution or persistence.

## Impact

Successful exploitation results in arbitrary file write capabilities, enabling code execution if files such as '~/.bashrc', '~/.zshrc', or '~/.ssh/authorized_keys' are overwritten. The impact is elevated as the write occurs automatically during the installation process without requiring further user interaction or elevated privileges beyond the user account running the CLI.

## Recommendation

- Immediately upgrade to frontmcp version 1.5.7 or later.
- Avoid installing packages from untrusted or unverified third-party sources.
- Audit existing installations in '~/.frontmcp/apps/' for any suspicious or unexpected files if the system has been used to install third-party MCP packages.
