---
brief_id: brief-2026-12-01-vite-plus-command-injection-ghsa-p79r-mf8q-r78h
event_id: brief-2026-12-01-vite-plus-command-injection-ghsa-p79r-mf8q-r78h
revision: 2
activity_at: "2026-12-01T17:48:07Z"
revision_history:
  - revision: 2
    at: "2026-12-01T17:48:07Z"
    checksum: sha256:bcdd9876fdd9dafd310633a20998037302b36acc869e344f31341f5908c735a2
    summary: poc_available
    changed_fields:
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=2E8A3E50-26F8-54C0-B63C-BE8F18C62B00&utm_source=rss&utm_medium=rss
title: Vite+ Shell command injection via unvalidated registry version string (CVE-2026-137190)
slug: 2026-12-vite-plus-command-injection-ghsa-p79r-mf8q-r78h
description: Vite+ (vp) allows arbitrary command execution through an unvalidated version string returned by an attacker-controlled registry during a 'vp env use' operation.
date: "2026-12-01T09:42:48Z"
lastmod: "2026-12-01T17:47:07Z"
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
  validation_status: test_defined
cpes:
  - cpe:2.3:a:voidzero:vite:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=2E8A3E50-26F8-54C0-B63C-BE8F18C62B00&utm_source=rss&utm_medium=rss
tags:
  - attack.execution
  - attack.t1059.004
  - attack.t1059.006
  - attack.t1059.007
vendors:
  - VoidZero
products:
  - Vite+
product_versions:
  - product: Vite+
    range: '>= 0.3.3, <= 1.5.0'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.004
    technique_name: Unix Shell
    evidence: A developer with the documented shell integration who runs vp env use with --no-install can therefore execute attacker-supplied commands with the developer account's permissions
    confidence_band: high
cve_verification:
  CVE-2026-137190:
    status: verified
    source: nvd
    checked_at: 2026-12-01T17:47:07.453633892Z
cves:
  - id: CVE-2026-137190
    cvss: 7
    epss: 0.00452
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-p79r-mf8q-r78h
  - https://cveawg.mitre.org/api/cve/CVE-2026-137190
  - https://sploitus.com/exploit?id=2E8A3E50-26F8-54C0-B63C-BE8F18C62B00&utm_source=rss&utm_medium=rss
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Hunt for shell process execution spawned by the 'vp' binary, particularly involving shell environment export commands following 'vp env use' activity.
      technique_id: T1059
      data_needed:
        - process_creation
        - parent_process
        - command_line
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The statement is built by direct interpolation, and the module documents that the wrapper evaluates it.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Vite+ to 1.5.1 or later
      evidence: This issue is fixed in version 1.5.1.
updates:
  - at: "2026-12-01T17:47:07Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=2E8A3E50-26F8-54C0-B63C-BE8F18C62B00&utm_source=rss&utm_medium=rss
---

## Overview
Vite+ is a toolchain for web development that includes a CLI tool, 'vp', which provides a 'vp env use' command to switch runtime environments. A vulnerability exists where the tool incorrectly handles the version string returned by a registry when resolving the 'latest' package version. If a developer uses the '--no-install' flag, the tool fetches this version string and interpolates it directly into shell export statements without sanitization or quoting. 

## Attack Chain
1. Attacker creates a malicious repository containing a custom '.npmrc' file that points the registry URL to an attacker-controlled server.
2. Attacker publishes a malicious dist-tag or payload version string on the controlled registry that includes shell syntax, such as command separators and commands.
3. A developer clones the malicious repository.
4. The developer runs 'vp env use &lt;package> --no-install' within the repository directory.
5. The Vite+ 'vp' CLI retrieves the version string from the attacker-controlled registry.
6. 'vp' generates shell environment export statements using the unvalidated version string.
7. The developer's shell evaluates the generated export statements, executing the injected malicious commands with the developer's privileges.

## Impact
An attacker can achieve arbitrary code execution with the permissions of the developer who executes the command. This enables the theft of sensitive credentials, modification of local files, and potential persistence if the attacker targets shell startup scripts.

## Recommendation
- Upgrade Vite+ to version 1.5.1 or later.
- Avoid using 'vp env use --no-install' in untrusted repositories.
- Audit existing project '.npmrc' files to ensure registry configurations point to trusted sources.
