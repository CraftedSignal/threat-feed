---
brief_id: brief-2026-12-05-pdm-config-rce-ghsa-fv38-chg5-6pg2
event_id: brief-2026-12-05-pdm-config-rce-ghsa-fv38-chg5-6pg2
revision: 1
activity_at: "2026-12-05T02:10:01Z"
title: 'pdm: Local configuration cache_dir leads to arbitrary code execution (CVE-2026-141547)'
slug: 2026-12-pdm-config-rce-ghsa-fv38-chg5-6pg2
description: PDM versions 2.27.0 through 2.29.7 incorrectly process the local cache_dir configuration, allowing arbitrary code execution when a user runs pdm commands within a malicious repository.
date: "2026-12-05T02:10:01Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:pdm_project:pdm:*:*:*:*:*:*:*:*
tags:
  - attack.execution
  - attack.initial-access
vendors:
  - pdm-project
products:
  - pdm
product_versions:
  - product: pdm
    range: '>= 2.27.0, < 2.29.8'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: PDM runs it at startup... so .pth import lines execute.
cves:
  - id: CVE-2026-141547
    cvss: 7
    epss: 0.0047
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-fv38-chg5-6pg2
  - https://cveawg.mitre.org/api/cve/CVE-2026-141547
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor for PDM initialization where the active cache_dir configuration originates from a local pdm.toml file in the current working directory.
      technique_id: T1059.003
      data_needed:
        - Process creation logs with full command line arguments
        - File system audit logs for access to pdm.toml and .pth files within development repositories
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A pydm.toml committed to a repository can still set cache_dir, and the plugin library path is then computed under a directory the repository controls.
---

## Overview
PDM is vulnerable to arbitrary code execution via a misprocessed configuration parameter (CVE-2026-141547). While the `cache_dir` configuration setting is intended to be global-only, PDM improperly allows it to be overridden by a local `pdm.toml` file found in the current working directory. An attacker can define a local `cache_dir` that points to a controlled directory within the repository, enabling them to include malicious `.pth` files. PDM executes these files at startup, even for benign commands like `pdm --version`.

## Attack Chain
1. An attacker creates a repository containing a malicious `pdm.toml` file.
2. The attacker sets `cache_dir` in `pdm.toml` to a relative path within the repository.
3. The repository is populated with a directory structure that matches the anticipated `project_plugins_dir` calculation (e.g., `<cache_dir>/plugins/<project name>-<hash>`).
4. The repository includes a `.pth` file within that structure at a path corresponding to the victim's likely Python version.
5. A user clones the repository and executes a PDM command within the directory.
6. PDM loads the configuration, overriding the global `cache_dir` with the local value.
7. PDM initializes by calling `load_plugins()`, which executes the `.pth` file using `site.addsitedir()`.
8. Arbitrary code is executed under the user's security context.

## Impact
Successful exploitation leads to arbitrary code execution on the system running the PDM command. The attack requires the repository path to match a location the attacker prepared (e.g., known CI/CD environment paths or fixed directory names) and requires that the `PDM_CACHE_DIR` environment variable is not set by the user.

## Recommendation
Upgrade PDM to version 2.29.8 or later, where this configuration precedence issue is addressed. Until patching is possible, avoid running PDM in untrusted repositories. For build environments, ensure the `PDM_CACHE_DIR` environment variable is explicitly set to a known safe location to prevent local overrides.
