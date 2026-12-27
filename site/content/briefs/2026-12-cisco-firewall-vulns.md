---
brief_id: brief-2026-12-17-cisco-firewall-vulns
event_id: brief-2026-12-17-cisco-firewall-vulns
revision: 2
activity_at: "2026-12-17T14:43:18Z"
revision_history:
  - revision: 2
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:b5cc40d7aff3b182e0a6d33042d1ba4579604047e63ab83c03d9edd547c68386
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Cisco Secure Firewall ASA and FTD: Multiple Vulnerabilities'
slug: 2026-12-cisco-firewall-vulns
description: Multiple vulnerabilities in Cisco Secure Firewall ASA and FTD software allow remote attackers to cause a denial of service or bypass security policy.
date: "2026-12-17T14:43:18Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
vendors:
  - Cisco
products:
  - Secure Firewall ASA Software
  - Secure FTD Software
cves:
  - id: CVE-2026-131525
    cvss: 7.4
    epss: 0.02463
    kev_status: "false"
  - id: CVE-2026-131526
    cvss: 6.8
    epss: 0.00943
    kev_status: "false"
  - id: CVE-2026-131527
    cvss: 6.8
    epss: 0.00916
    kev_status: "false"
  - id: CVE-2026-131529
    cvss: 5.3
    epss: 0.01396
    kev_status: "false"
references:
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1742/
  - https://www.cve.org/CVERecord?id=CVE-2026-131525
  - https://www.cve.org/CVERecord?id=CVE-2026-131526
  - https://www.cve.org/CVERecord?id=CVE-2026-131527
  - https://www.cve.org/CVERecord?id=CVE-2026-131529
---

## Overview
Multiple vulnerabilities have been identified in Cisco Secure Firewall ASA and FTD software. These vulnerabilities allow remote attackers to perform security policy bypasses or cause denial-of-service conditions.

## Impact
Successful exploitation may allow for unauthorized bypass of security policies or the interruption of services for legitimate users.

## Recommendation
Refer to the official Cisco security advisory (cisco-sa-asaftd-authbypass-h79qD82x) for remediation and the specific fixed release versions. Based on the CERT-FR advisory, the following versions are affected:

- Secure Firewall ASA Software 9.22.x before 9.22.3.50
- Secure Firewall ASA Software versions after 9.18 and before 9.20.4.54
- Secure Firewall ASA Software versions after 9.23 and before 9.24.10.3
- Secure FTD Software 7.6 without the fix 7.6.10-ES-17.6.11 (expected Jan 2027)
- Secure FTD Software versions after 7.2 without the fix 7.4.12-HZ-37.4.13 (expected Jan 2027)
- Secure FTD Software versions after 7.7 without the fix 10.1.1-F-2 or 10.1.1-E-1
