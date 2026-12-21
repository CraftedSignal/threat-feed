---
brief_id: brief-2026-12-18-draytek-vigor-vulns
event_id: brief-2026-12-18-draytek-vigor-vulns
revision: 3
activity_at: "2026-12-20T23:30:18Z"
revision_history:
  - revision: 2
    at: "2026-12-20T23:30:18Z"
    checksum: sha256:a47322688ef467689b335f571d7664a8b49cea5d78d20db26d14216d9354c6e0
    summary: severity → critical; added CVE-2026-155967
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - severity
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-155967
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:9714b7c6b0c9369b2697e0dccf141f96161f90f6331067cab46c21f53c47689b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: DrayTek Vigor2960 OS command injection (CVE-2026-155967)
slug: 2026-12-draytek-vigor-vulns
description: A remote OS command injection vulnerability in the DrayTek Vigor2960 firmware version 1.5.1.6 allows attackers to execute arbitrary commands by manipulating the map_number or previous_number arguments.
date: "2026-12-18T14:42:54Z"
lastmod: "2026-12-20T23:23:02Z"
type: advisory
types:
  - advisory
severities:
  - critical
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
  - cpe:2.3:a:draytek:vigor2960:*:*:*:*:*:*:*:*
vendors:
  - DrayTek
products:
  - Vigor
  - Vigor2960
product_versions:
  - product: Vigor2960
    range: 1.5.1.6
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The manipulation of the argument map_number/previous_number results in os command injection.
    confidence_band: high
cves:
  - id: CVE-2026-155967
    cvss: 9.1
    epss: 0.03399
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5421
  - https://nvd.nist.gov/vuln/detail/CVE-2026-155967
  - https://cveawg.mitre.org/api/cve/CVE-2026-155967
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all DrayTek Vigor devices in the network environment.
      owner: Infrastructure Team
    - action: Restrict administrative access to management interfaces to trusted internal networks only.
      owner: Network Security Team
    - action: Upgrade DrayTek Vigor2960 firmware to version 1.5.1.7 or later
      due: Immediate
      evidence: Upgrading to version 1.5.1.7 mitigates this issue.
  hunt_leads:
    - lead: Monitor authentication and management logs for suspicious logins or administrative configuration changes on Vigor devices.
      data_needed:
        - DrayTek management logs
        - VPN logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An authenticated attacker is required to exploit the described vulnerabilities.
    - lead: Monitor web access logs for requests to /mainfunction.cgi containing anomalous map_number or previous_number parameter values
      data_needed:
        - Web server access logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The vulnerability resides in the function delete_map_profile of the file mainfunction.cgi of the component AP Map Deletion Handler.
  mitigation_plan:
    - priority: medium_term
      action: Apply firmware patches as soon as they are released by the vendor.
      owner: Network Security Team
      evidence: The advisory indicates vulnerabilities exist in current software releases.
updates:
  - at: "2026-12-20T23:23:02Z"
    level: L3
    summary: severity → critical; added CVE-2026-155967
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-155967
---

## Overview
A remote OS command injection vulnerability exists in the AP Map Deletion Handler component of the DrayTek Vigor2960 firmware version 1.5.1.6. The vulnerability resides in the delete_map_profile function of mainfunction.cgi. By manipulating the map_number or previous_number arguments, a remote attacker can trigger command injection on the device. Publicly available exploit code exists for this vulnerability.

## Impact
Successful exploitation allows for remote arbitrary command execution on the affected device, potentially leading to full system compromise.

## Recommendation
Upgrade affected DrayTek Vigor2960 units to firmware version 1.5.1.7 or later to mitigate this vulnerability.
