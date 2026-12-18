---
brief_id: brief-2026-12-16-module-load
event_id: brief-2026-12-16-module-load
revision: 1
activity_at: "2026-12-16T14:22:41Z"
title: Module::Load code injection (CVE-2026-151128)
slug: 2026-12-module-load
description: Module::Load versions before 0.40 allow arbitrary Perl code execution due to unsanitized inputs in load_remote and autoload_remote functions.
date: "2026-12-16T14:22:41Z"
lastmod: "2026-12-18T01:21:13Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:module-load:module-load:*:*:*:*:*:perl:*:*
  - cpe:2.3:a:module-load_project:module-load:*:*:*:*:*:perl:*:*
products:
  - Module-Load
  - Module::Load
product_versions:
  - product: Module-Load
    range: < 0.40
  - product: Module::Load
    range: < 0.40
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: An attacker who can choose any of these values can run arbitrary Perl code in the process.
cves:
  - id: CVE-2026-151128
    cvss: 9.8
    epss: 0.00746
    kev_status: "false"
  - id: CVE-2026-151129
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-151128
  - https://cveawg.mitre.org/api/cve/CVE-2026-151129
  - https://seclists.org/oss-sec/2026/q4/1155
  - https://nvd.nist.gov/vuln/detail/CVE-2026-151128
action_plan:
  hunt_leads:
    - lead: Identify Perl process execution where the command line arguments or dynamic module loading parameters contain unexpected metacharacters such as semicolons, single quotes, or slashes used as delimiters for code injection via load_remote or autoload_remote functions.
      technique_id: T1059
      data_needed:
        - Process Command Line
        - Perl Script Execution Logs
        - Module Load Events
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker who can choose any of these values can run arbitrary Perl code in the process.
updates:
  - at: "2026-12-18T01:21:13Z"
    level: L3
    summary: severity → critical
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-151128
---

## Overview
Module::Load versions before 0.40 are vulnerable to code injection. The library, which loads modules and files at runtime, builds Perl statements from package, module, and import names passed to the load_remote and autoload_remote functions, executing them via string eval. The lack of input validation allows characters such as semicolons, single quotes, or slashes to terminate the intended statement, resulting in arbitrary code execution.

## Impact
An attacker capable of controlling the package, module, or import name input parameters can execute arbitrary Perl code within the context of the application process.

## Recommendation
Upgrade to Module-Load version 0.40 or later.
