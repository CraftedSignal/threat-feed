---
brief_id: brief-2026-12-18-template-toolkit-vulnerabilities
event_id: brief-2026-12-18-template-toolkit-vulnerabilities
revision: 3
activity_at: "2026-12-18T07:35:39Z"
revision_history:
  - revision: 2
    at: "2026-12-23T05:46:43Z"
    checksum: sha256:e613d4c1993a2463f58f259a64f8d59976b7347a62f0deec8abb43e00d248b58
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2026-12-29T13:49:47Z"
    checksum: sha256:c1b981cc42bf4fab63aaa941d29cb34c5dea005a0bdfe9634752f04acccdb797
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Template-Toolkit: Multiple Vulnerabilities in Perl Modules (CVE-2026-155034, CVE-2026-155035, CVE-2026-155036)'
slug: 2026-12-template-toolkit-vulnerabilities
description: Multiple vulnerabilities in Template-Toolkit for Perl, including use-after-free, path traversal, and input validation issues, allow for potential code execution and memory corruption.
date: "2026-12-18T07:35:39Z"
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
  validation_status: Content verified against CVE Program entries.
products:
  - Template::Plugin::String
  - Template::Provider
  - Template::Stash::XS
product_versions:
  - product: Template::Plugin::String
    range: < 3.107
  - product: Template::Provider
    range: < 3.107
  - product: Template::Stash::XS
    range: < 3.107
cves:
  - id: CVE-2026-155034
    epss: 0.01286
    kev_status: "false"
  - id: CVE-2026-155035
    epss: 0.01144
    kev_status: "false"
  - id: CVE-2026-155036
    epss: 0.01127
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1242
  - https://cveawg.mitre.org/api/cve/CVE-2026-155034
  - https://cveawg.mitre.org/api/cve/CVE-2026-155035
  - https://cveawg.mitre.org/api/cve/CVE-2026-155036
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade all Template-Toolkit deployments to version 3.107 or later.
      owner: IT Operations
      due: 48h
      evidence: Source documentation identifies 3.107 as the fix for all cited CVEs.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to Template-Toolkit 3.107 or later.
      owner: IT Operations
      addresses: CVE-2026-155034, CVE-2026-155035, CVE-2026-155036
      evidence: Solution provided by CVE Program records.
---

## Overview
Multiple security vulnerabilities have been identified in the Perl Template-Toolkit library affecting versions prior to 3.107. These issues allow for potential memory corruption and unauthorized code execution depending on the application configuration.

### Vulnerabilities
* CVE-2026-155034 (Use-after-free in Template::Stash::XS): Variable lookup operations can trigger code that frees memory while it is still being read, potentially crashing the rendering process.
* CVE-2026-155035 (Path Traversal in Template::Provider): Improper validation of template names allows an attacker to force the application to write or load compiled templates from outside the intended COMPILE_DIR. This affects Windows systems specifically where directory traversal characters like "..\\" or drive-relative paths bypass existing filters.
* CVE-2026-155036 (Input Validation in Template::Plugin::String): Improper handling of request data passed to String() allows attackers to specify output filters such as 'evaltt', 'perl', or 'redirect'. If enabled, this can lead to arbitrary Perl code execution or unauthorized file writes.

## Recommendation
* Upgrade all installations of Template-Toolkit to version 3.107 or later immediately.
* If an immediate upgrade is not feasible, review application usage of Template::Plugin::String to ensure untrusted user input is not passed as configuration hash references.
