---
brief_id: brief-2026-12-17-acronis-cpanel-vulnerabilities
event_id: brief-2026-12-17-acronis-cpanel-vulnerabilities
revision: 3
activity_at: "2026-12-19T01:26:03Z"
revision_history:
  - revision: 2
    at: "2026-12-19T01:26:03Z"
    checksum: sha256:a68c4fcfbf6cd808864836dfdb3d55b71efe2770372456c1dcedfdbbcd5a185f
    summary: exploited:true; KEV CVE-2026-152070; KEV CVE-2026-152079
    changed_fields:
      - cve_verification
      - cves
      - exploitation_evidence
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:0df55cbc31e536ea2f32974824c8633161b46ead1a956c7a4364d3e7900f2aff
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Acronis Backup plugin for cPanel and WHM: Local privilege escalation (CVE-2026-152070, CVE-2026-152079)'
slug: 2026-12-acronis-cpanel-vulnerabilities
description: Acronis has confirmed active exploitation of two local privilege escalation vulnerabilities, CVE-2026-152070 and CVE-2026-152079, affecting the Acronis Backup plugin for cPanel and WHM prior to version 1.9.3.1039.
date: "2026-12-17T22:46:05Z"
lastmod: "2026-12-19T01:25:17Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-18T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Verified against vendor advisory and CCCS source.
cpes:
  - cpe:2.3:a:acronis:backup_plugin_for_cpanel_whm:*:*:*:*:*:*:*:*
tags:
  - privilege-escalation
  - linux
  - cpanel
vendors:
  - Acronis
products:
  - Acronis Backup plugin for cPanel & WHM
product_versions:
  - product: Acronis Backup plugin for cPanel & WHM
    range: < 1.9.3.1039
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Acronis indicates that CVE-2026-152070 and CVE-2026-152079 are exploited in the wild.
    confidence_band: high
cve_verification:
  CVE-2026-152070:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:45:55.115219279Z
  CVE-2026-152079:
    status: verified
    source: nvd
    checked_at: 2026-12-17T22:46:01.834233331Z
cves:
  - id: CVE-2026-152070
    cvss: 8.8
    epss: 0.01124
    kev: true
    kev_status: "true"
  - id: CVE-2026-152079
    cvss: 8.8
    epss: 0.03502
    kev: true
    kev_status: "true"
references:
  - https://cyber.gc.ca/en/alerts-advisories/acronis-security-advisory-av26-1281
  - https://security-advisory.acronis.com/advisories/SEC-12765
  - https://security-advisory.acronis.com/advisories/SEC-12778
  - https://thehackernews.com/2026/12/hackers-exploit-two-more-acronis-backup.html
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Acronis Backup plugin for cPanel & WHM to 1.9.3.1039 or later on all affected Linux hosts.
      owner: IT Operations
      due: 24h
      evidence: Acronis indicates that CVE-2026-152070 and CVE-2026-152079 are exploited in the wild.
  hunt_leads:
    - lead: Identify execution of unexpected OS commands or system log access operations initiated by the Acronis Backup plugin for cPanel and WHM processes, specifically looking for user-context processes attempting to elevate privileges or execute commands as the system or root user.
      technique_id: T1068
      data_needed:
        - Process execution logs
        - System command-line arguments
        - User context of running processes
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Acronis indicates that CVE-2026-152070 (Local privilege escalation due to improper authorization in system log collection) and CVE-2026-152079 (Local privilege escalation due to OS command injection vulnerability) are exploited in the wild.
  mitigation_plan:
    - priority: immediate
      action: Patch Acronis Backup plugin for cPanel & WHM to 1.9.3.1039
      owner: IT Operations
      addresses: CVE-2026-152070, CVE-2026-152079
      evidence: Acronis indicates that CVE-2026-152070 and CVE-2026-152079 are exploited in the wild.
updates:
  - at: "2026-12-19T01:25:17Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-152070; KEV CVE-2026-152079
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

Acronis has released a security advisory concerning two vulnerabilities affecting the Acronis Backup plugin for cPanel and WHM, both of which are reported to be exploited in the wild. 

- CVE-2026-152070: Local privilege escalation vulnerability resulting from improper authorization in system log collection.
- CVE-2026-152079: Local privilege escalation vulnerability resulting from an OS command injection flaw.

Both vulnerabilities affect the Acronis Backup plugin for cPanel and WHM on Linux systems in all versions prior to 1.9.3.1039.

## Impact

Successful exploitation of these vulnerabilities allows an attacker with low-privileged local access to escalate their privileges on the host system, potentially gaining full control.

## Recommendation

- Immediately upgrade the Acronis Backup plugin for cPanel and WHM to version 1.9.3.1039 or later.
- Consult the official Acronis Advisory Database for detailed remediation steps for SEC-12765 and SEC-12778.
