---
brief_id: brief-2026-12-28-halo2shell-halopsa
event_id: brief-2026-12-28-halo2shell-halopsa
revision: 6
activity_at: "2026-12-31T19:40:04Z"
revision_history:
  - revision: 2
    at: "2026-12-28T23:09:05Z"
    checksum: sha256:92e0b1de340c03264b5ebbad133e3956128e41edd856ba68372227c3e61fcd01
    summary: added CVE-2026-160777
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-160777
  - revision: 3
    at: "2026-12-29T18:31:59Z"
    checksum: sha256:f680015ea1ba661d296c6c5f4f3d6fd5d811b1ba7d92267cf73eb48b2f3e1b9c
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-31T19:40:04Z"
    checksum: sha256:e0a5d035e990c7ee16b61019cbe99979dc2487f48348f3261eb802c110571aa0
    summary: exploited:true; KEV CVE-2026-160777
    changed_fields:
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 5
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:161508b80a5db748835352dd7a8f31b9e3d327fad3618e400efa6cc32b2659da
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2027-01-01T15:19:52Z"
    checksum: sha256:9149a557ff8ce3df7241b6e9b8b6106a27ba2e11b866a28446bd9997b590c22d
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'HaloPSA: Unauthenticated Remote Code Execution via Halo2Shell'
slug: 2026-12-halo2shell-halopsa
description: An unauthenticated remote code execution exploit chain dubbed Halo2Shell affects self-hosted HaloPSA servers, allowing attackers to gain SYSTEM-level access.
date: "2026-12-28T08:17:03Z"
lastmod: "2026-12-31T19:39:12Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-31T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  likelihood: very likely
cpes:
  - cpe:2.3:a:halopsa:halopsa:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - HaloPSA
products:
  - HaloPSA
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An independent researcher released a working, unauthenticated exploit chain for HaloPSA, dubbed Halo2Shell.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Staged PowerShell script run by the exploit.
cve_verification:
  CVE-2026-160777:
    status: verified
    source: nvd
    checked_at: 2026-12-28T23:06:54.290961577Z
cves:
  - id: CVE-2026-160777
    cvss: 9.8
    epss: 0.08548
    kev: true
    kev_status: "true"
references:
  - https://www.huntress.com/blog/halo2shell-halopsa
  - https://pwn.watch/i/halopsa-halo2shell-unauth-rce-zero-day-dec-2026
  - https://status.haloservicesolutions.com/
  - https://nvd.nist.gov/vuln/detail/CVE-2026-160777
  - https://www.usehalo.com/checking-for-a-halo2shell-exploit
rules:
  - title: Detect Halo2Shell Exploitation Attempt
    description: Detects potential Halo2Shell exploitation by identifying the process lineage where wkhtmltoimage.exe spawns cmd.exe or powershell.exe.
    platform: sigma
    severity: high
    data_sources:
      - process_creation
      - windows
rules_count: 1
updates:
  - at: "2026-12-28T23:06:54Z"
    level: L2
    summary: added CVE-2026-160777
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-160777
  - at: "2026-12-31T19:39:12Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-160777
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

### Overview
On December 27, 2026, an independent researcher publicly disclosed an exploit chain for HaloPSA, dubbed Halo2Shell. The exploit enables an unauthenticated attacker to achieve remote code execution as NT AUTHORITY\SYSTEM on self-hosted HaloPSA servers. HaloPSA stores credentials for integrated platforms, including Microsoft 365, RMM, and payment systems, posing significant risk to MSPs and their clients. On December 28, 2026, at 00:03 UTC, Halo announced it had patched the original vulnerability, though on-premises clients were instructed to remain offline while impact assessments continued.

### Attack Chain
- **Entry:** An unauthenticated POST request to /api/Tickets using specific flags bypasses access restrictions.
- **SQL Execution:** Attackers gain read and write access to the HaloPSA database via controlled SQL execution.
- **Code Execution:** Attackers inject a WebKit payload via /api/EmailTemplate/preview, which is rendered by wkhtmltoimage.exe, leading to the launch of cmd.exe and a staged PowerShell script.
- **Escalation:** The exploit abuses the IIS app pool's SeImpersonatePrivilege to elevate to SYSTEM and establish a reverse shell.

### Impact
Compromise of a self-hosted HaloPSA server allows attackers to steal credentials for integrated third-party tools, conduct phishing from a trusted domain, access sensitive business and client data, and potentially execute actions on managed devices via RMM integrations.

### Recommendation
- Take all self-hosted HaloPSA instances offline, including test and UAT servers.
- If the server cannot be taken offline, apply the WAF rules provided by Halo to block specific POST requests to /api/tickets and /api/kbarticle/vote.
- Before applying patches or cleaning the environment, preserve evidence by snapshotting the server and copying IIS logs.
- If compromise is detected, rotate all credentials, API keys, and secrets stored within the platform.
