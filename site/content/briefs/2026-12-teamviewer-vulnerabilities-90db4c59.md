---
brief_id: brief-2026-12-17-teamviewer-vulnerabilities-90db4c59
event_id: brief-2026-12-17-teamviewer-vulnerabilities-90db4c59
revision: 2
activity_at: "2026-12-18T23:29:32Z"
revision_history:
  - revision: 2
    at: "2026-12-18T23:29:32Z"
    checksum: sha256:57143e3e6ed0fe47fec510771ea97b003ab2b00417077c72e0729308701901a9
    summary: added CVE-2026-146956; teamviewer version < 15.85; OS macos
    changed_fields:
      - affected_os
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-146956
title: 'TeamViewer: Multiple vulnerabilities'
slug: 2026-12-teamviewer-vulnerabilities-90db4c59
description: The German Federal Office for Information Security (BSI) has reported multiple vulnerabilities in TeamViewer that may allow an attacker to manipulate files or escalate privileges to system-level access.
date: "2026-12-17T15:39:59Z"
lastmod: "2026-12-18T23:16:24Z"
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
cpes:
  - cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:*:*:*
vendors:
  - TeamViewer
products:
  - TeamViewer
product_versions:
  - product: TeamViewer
    range: < 15.85
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein Angreifer kann mehrere Schwachstellen in TeamViewer ausnutzen, um Dateien zu manipulieren oder möglicherweise seine Privilegien auf Systemrechte zu erhöhen.
cve_verification:
  CVE-2026-146956:
    status: verified
    source: nvd
    checked_at: 2026-12-18T23:16:23.782991344Z
cves:
  - id: CVE-2026-146956
    cvss: 7.5
    epss: 0.00663
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5306
  - https://nvd.nist.gov/vuln/detail/CVE-2026-146956
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor for anomalous child processes spawned by TeamViewer (TeamViewer.exe) or unusual file system modifications within TeamViewer installation directories that may indicate an attempt to leverage vulnerabilities for privilege escalation.
      technique_id: T1068
      data_needed:
        - Process Creation Events
        - File System Auditing Logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein Angreifer kann mehrere Schwachstellen in TeamViewer ausnutzen, um Dateien zu manipulieren oder möglicherweise seine Privilegien auf Systemrechte zu erhöhen.
  mitigation_plan:
    - priority: immediate
      action: Inventory all deployed TeamViewer instances to facilitate rapid patching once an update is released.
      owner: IT Operations
    - priority: short_term
      action: Monitor the official TeamViewer security advisory portal for specific update releases.
      owner: Security Team
updates:
  - at: "2026-12-18T23:16:24Z"
    level: L2
    summary: added CVE-2026-146956; teamviewer version < 15.85; OS macos
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-146956
---

## Overview

The BSI has issued an advisory regarding multiple vulnerabilities in TeamViewer. These security flaws can be exploited by an attacker to facilitate unauthorized file manipulation or potential privilege escalation to system rights on the affected host. Specific CVE identifiers and technical details regarding the vulnerability classes remain undisclosed in the BSI notice at this time.

## Impact

Successful exploitation could result in unauthorized modification of files on the system or an elevation of privileges, potentially granting an attacker system-level access.

## Recommendation

- Monitor the official TeamViewer security bulletin page for software updates that address these issues.
- Inventory all instances of TeamViewer across the enterprise to prepare for potential patching activities.
- Apply security updates immediately once they are released by the vendor.
