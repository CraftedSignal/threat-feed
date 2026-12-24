---
brief_id: brief-2026-12-19-vim-security
event_id: brief-2026-12-19-vim-security
revision: 1
activity_at: "2026-12-19T01:39:16Z"
title: 'Vim: Multiple Vulnerabilities Addressed in Recent Patches'
slug: 2026-12-vim-security
description: Vim has patched two medium-severity vulnerabilities in versions 9.2.1540 and 9.2.1541 involving command execution and memory safety.
date: "2026-12-19T01:39:16Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  likelihood: likely
cpes:
  - cpe:2.3:a:vim:vim:*:*:*:*:*:*:*:*
vendors:
  - Vim
products:
  - Vim
affected_os:
  - MacOS
  - Linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: allows a local attacker to execute arbitrary Ex and shell commands via a tags file in a directory whose name contains a newline
cves:
  - id: CVE-2026-154491
    cvss: 4.8
    epss: 0.00154
    kev_status: "false"
  - id: CVE-2026-155334
    epss: 0.00329
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1245
  - https://github.com/vim/vim/security/advisories/GHSA-hrrc-wp6p-3mc7
  - https://github.com/vim/vim/security/advisories/GHSA-2x85-p3fc-4wmv
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify child processes spawned by vim that originated from directories containing newline characters, or identify suspicious tags file usage in conjunction with command execution triggers.
      technique_id: T1059
      data_needed:
        - Process creation logs (command line arguments)
        - File system access logs (directory names)
        - Vim process ancestry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: allows a local attacker to execute arbitrary Ex and shell commands via a tags file in a directory whose name contains a newline
  mitigation_plan:
    - priority: immediate
      action: Upgrade to Vim 9.2.1540 or later.
      addresses: CVE-2026-154491
    - priority: immediate
      action: Upgrade to Vim 9.2.1541 or later.
      addresses: CVE-2026-155334
---

## Overview
Vim has released security patches to address two vulnerabilities. CVE-2026-154491 allows for arbitrary command execution via specifically crafted tags files during C omni-completion. CVE-2026-155334 involves an out-of-bounds read in the bundled libvterm library when handling certain terminal OSC strings.

## Attack Chain
- CVE-2026-154491: A local attacker may execute arbitrary Ex and shell commands if a user invokes omni-completion within a directory containing a tags file with a newline in its name. This requires user interaction.
- CVE-2026-155334: When a job output ends with an ESC followed by a C0 control character inside an OSC or DCS string, the length of the final string fragment underflows in the bundled libvterm. Vim copies the fragment using a bogus length, which reads beyond the buffer and causes a crash.

## Impact
- CVE-2026-154491: Allows a local attacker with low privileges to execute arbitrary Ex and shell commands.
- CVE-2026-155334: Results in an application crash (Denial of Service).

## Recommendation
- Upgrade to Vim 9.2.1540 or later to address CVE-2026-154491.
- Upgrade to Vim 9.2.1541 or later to address CVE-2026-155334.
