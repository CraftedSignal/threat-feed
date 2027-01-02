---
brief_id: brief-2027-01-02-oracle-december-2026-cspu
event_id: brief-2027-01-02-oracle-december-2026-cspu
revision: 1
activity_at: "2027-01-02T03:58:46Z"
title: 'Oracle Database Server and Linux Kernel: Multiple Vulnerabilities Addressed in December 2026 CSPU (CVE-2026-127507, CVE-2026-98432)'
slug: 2027-01-oracle-december-2026-cspu
description: Oracle released its December 2026 Critical Security Patch Update addressing 797 unique vulnerabilities, including CVE-2026-127507 (Oracle24Shell) in Oracle Database and CVE-2026-98432 in the Linux kernel.
date: "2027-01-02T03:58:46Z"
type: threat
types:
  - threat
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against SecurityWeek reporting and MITRE CVE records.
cpes:
  - cpe:2.3:a:oracle:database_server:*:*:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc1:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc2:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc3:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc4:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc5:*:*:*:*:*:*
  - cpe:2.3:o:linux:linux_kernel:7.3:rc6:*:*:*:*:*:*
tags:
  - vulnerability
  - patch-update
  - database
  - kernel
  - remote-code-execution
vendors:
  - Linux
  - Oracle
products:
  - Linux kernel
  - Oracle Database Server
product_versions:
  - product: Oracle Database Server
    range: 9.2.0.1 through 23.26.3
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated remote user who sends a malformed Authorization header triggers an out-of-bounds write, and on 23.26.3 this can be used to run commands as the oracle operating-system account without any database account or password
    confidence_band: high
cves:
  - id: CVE-2026-127507
    cvss: 9.8
    epss: 0.50645
    kev_status: "false"
  - id: CVE-2026-98432
    cvss: 9.8
    epss: 0.84795
    kev_status: "false"
references:
  - https://www.securityweek.com/oracle-patches-797-vulnerabilities-with-december-2026-cspu/
  - https://cveawg.mitre.org/api/cve/CVE-2026-127507
  - https://cveawg.mitre.org/api/cve/CVE-2026-98432
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Apply the December 2026 CSPU patches to all affected Oracle Database Server and Fusion Middleware installations.
      owner: IT Operations
      due: 24h
      evidence: Oracle rolled out 305 new security patches, including one for Oracle24Shell, a critical Database flaw lingering for 24 years.
    - action: Upgrade Linux kernel packages to secure versions addressing CVE-2026-98432.
      owner: IT Operations
      due: 48h
      evidence: Oracle's advisory also lists 40 patches that fix 36 critical-severity vulnerabilities, including CVE-2026-98432, a use-after-free issue in the Linux kernel's IPv4 networking code.
  enrichment_needed:
    - item: CVE-2026-127507 exploit telemetry and IoCs
      owner: CTI
      reason: Determine if public proof-of-concept code has transitioned to active exploitation.
      evidence: Tenable says an unverified third-party exploit has been published on GitHub after Oracle released patches.
  hunt_leads:
    - lead: Hunt for malformed XML DB HTTP Authorization headers and unauthorized command execution by the oracle service account.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Database listener logs
        - Process execution telemetry for the oracle service account
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An unauthenticated remote user who sends a malformed Authorization header triggers an out-of-bounds write, and on 23.26.3 this can be used to run commands as the oracle operating-system account without any database account or password
  mitigation_plan:
    - priority: immediate
      action: Apply Oracle December 2026 CSPU patches to mitigate CVE-2026-127507.
      owner: IT Operations
      addresses: CVE-2026-127507
      evidence: Oracle rolled out 305 new security patches, including one for Oracle24Shell.
    - priority: immediate
      action: Update Linux kernel to fixed releases (e.g., 5.10.272, 5.15.223, 6.1.190, 6.6.159, 6.12.113, 6.18.56, 7.2.10 or later) to address CVE-2026-98432.
      owner: IT Operations
      addresses: CVE-2026-98432
      evidence: Linux kernel version entries showing unaffected minimum patch levels.
  gaps:
    - Complete remediation version mappings for all 797 CVEs mentioned in the aggregate advisory require checking individual product risk matrices.
---

## Overview

Oracle has released its December 2026 Critical Security Patch Update (CSPU), delivering 305 new security patches that address 797 unique CVEs across its product portfolio. Among the patched flaws are CVE-2026-127507, a critical integer underflow and out-of-bounds write in the XML DB (XDB) HTTP Authorization parser of Oracle Database Server (dubbed Oracle24Shell), and CVE-2026-98432, a use-after-free vulnerability in the Linux kernel's IPv4 networking code. Over 160 patches resolve vulnerabilities that can be exploited remotely without authentication, and 40 patches address 36 critical-severity issues.

## Impact

CVE-2026-127507 carries a CVSS score of 9.8 and allows unauthenticated remote code execution in the context of the oracle operating-system account via a malformed HTTP Authorization header. The flaw affects database versions dating back to 9.2.0.1 through Database Free version 23.26.3. Tenable notes that an unverified third-party exploit has been published on GitHub, though active in-the-wild exploitation has not been formally confirmed by Xint.

## Recommendation

- Apply the December 2026 CSPU patches immediately to Oracle Database Server and associated product families.
- Review Oracle's advisory risk matrices to inventory affected Oracle Communications, Fusion Middleware, E-Business Suite, Siebel CRM, Analytics, Virtualization, and PeopleSoft installations.
- Update Linux kernel deployments to versions containing the fix for CVE-2026-98432 (such as 5.10.272, 5.15.223, 6.1.190, 6.6.159, 6.12.113, 6.18.56, 7.2.10, or later branches as applicable).

## Source-listed unaffected kernel releases

- CVE-2026-98432: Linux 5.10.272 through 5.10.* is listed as unaffected.
- CVE-2026-98432: Linux 5.15.223 through 5.15.* is listed as unaffected.
- CVE-2026-98432: Linux 6.1.190 through 6.1.* is listed as unaffected.
- CVE-2026-98432: Linux 6.12.113 through 6.12.* is listed as unaffected.
- CVE-2026-98432: Linux 6.18.56 through 6.18.* is listed as unaffected.
- CVE-2026-98432: Linux 6.6.159 through 6.6.* is listed as unaffected.
- CVE-2026-98432: Linux 7.2.10 through 7.2.* is listed as unaffected.
