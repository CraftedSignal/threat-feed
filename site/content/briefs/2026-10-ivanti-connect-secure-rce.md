---
brief_id: brief-2026-10-13-ivanti-connect-secure-rce
event_id: brief-2026-10-13-ivanti-connect-secure-rce
revision: 8
activity_at: "2026-11-19T16:15:02Z"
revision_history:
  - revision: 2
    at: "2026-10-23T19:51:54Z"
    checksum: sha256:1e5fc7842c84541c55330cb98a496ccdcda35d20aeaa1ec50e86c1477d120e3a
    summary: connect secure version <= 25.1.1.1, <= 25.1.2.2, <= 22.8R2.4
    changed_fields:
      - affected_products
      - cpes
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - revision: 3
    at: "2026-10-23T20:49:01Z"
    checksum: sha256:ca1f43e0437add999b0ae1693aa2b21f4a083fc8157f9e3cba29ee9060c139d5
    summary: new product
    changed_fields:
      - affected_products
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - revision: 4
    at: "2026-10-29T21:04:24Z"
    checksum: sha256:8dbd24b5cc20f7157384a4691aff79b880fa9eae201e03b63bc902cd2d79e854
    summary: added CVE-2026-111357
    changed_fields:
      - affected_products
      - claim_state
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - revision: 5
    at: "2026-10-30T14:42:36Z"
    checksum: sha256:26a12b11380e76ba9741c910fbc9ed26f9e3110f48214b22885929dc67e01de7
    summary: new product
    changed_fields:
      - affected_products
      - lastmod
      - updates
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - revision: 6
    at: "2026-11-06T08:19:55Z"
    checksum: sha256:30d1eb10ecdf02b833b95784f3f20968ae1c13693fdd649606187a94ee67c29f
    summary: added CVE-2026-118527
    changed_fields:
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - revision: 7
    at: "2026-11-19T16:15:02Z"
    checksum: sha256:6d270b512ee91d162ac137a94330012829b006a66a822be8f9eb9cfc3456a60b
    summary: exploited:true; KEV CVE-2026-104935; KEV CVE-2026-111357; KEV CVE-2026-118527
    changed_fields:
      - claim_state
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 8
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:cf2735050f79345138f5b5775c9d4e3a9903a40184bf1ff690136e47229e1bf2
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Remote Code Execution Vulnerability in Ivanti Connect Secure
slug: 2026-10-ivanti-connect-secure-rce
description: An unauthenticated remote code execution vulnerability (CVE-2026-104935) in Ivanti Connect Secure is being actively exploited in the wild, enabling attackers to gain control over affected systems.
date: "2026-10-13T16:47:01Z"
lastmod: "2026-11-19T16:14:17Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-10-13T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:ivanti:connect_secure:*:*:*:*:*:*:*:*
  - cpe:2.3:a:ivanti:connect_secure:22.8:*:*:*:*:*:*:*
tags:
  - vulnerability
  - rce
  - network-appliance
vendors:
  - Ivanti
products:
  - Connect Secure
  - Connect Secure (22.8R2.4 and older)
  - Connect Secure (25.1.1.1 and older)
  - Connect Secure (25.1.2.2 and older)
  - Ivanti Connect Secure
product_versions:
  - product: Connect Secure
    range: < 25.1.3.0
  - product: Connect Secure
    range: <= 22.8R2.4
  - product: Connect Secure
    range: <= 25.1.1.1
  - product: Connect Secure
    range: <= 25.1.1.1, <= 25.1.2.2, <= 22.8R2.4
  - product: Connect Secure
    range: <= 25.1.2.2
  - product: Ivanti Connect Secure
    range: <= 25.1.1.1, <= 25.1.2.2, <= 22.8R2.4
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A kwaadwillende kan zonder authenticatie opdrachten uitvoeren op een kwetsbaar Connect Secure-systeem zonder dat daar inloggegevens voor nodig zijn.
    confidence_band: high
cves:
  - id: CVE-2026-104935
    cvss: 8.6
    epss: 0.93096
    kev: true
    kev_status: "true"
  - id: CVE-2026-111357
    cvss: 7
    epss: 0.00533
    kev: true
    kev_status: "true"
  - id: CVE-2026-118527
    cvss: 4.3
    epss: 0.10031
    kev: true
    kev_status: "true"
references:
  - https://www.ncsc.nl/alerts/zero-day-kwetsbaarheid-in-ivanti-connect-secure-update-direct
  - https://www.cve.org/CVERecord?id=CVE-2026-104935
  - https://www.rapid7.com/blog/post/etr-ivanti-connect-secure-zero-day-exploited-in-the-wild-cve-2026-104935
  - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - https://www.volexity.com/blog/2026/10/13/a-series-of-unauthenticated-events-chained-exploitation-of-ivanti-connect-secure-zero-days/
  - https://www.ivanti.com/blog/october-2026-security-update
  - https://www.bleepingcomputer.com/news/security/ivanti-warns-of-connect-secure-zero-day-exploited-in-attacks/
  - https://www.rapid7.com/blog/post/etr-ivanti-connect-secure-zero-day-exploited-in-the-wild-cve-2026-104935/
  - https://www.cisa.gov/news-events/alerts/2026/10/29/cisa-adds-two-known-exploited-vulnerabilities-catalog
  - https://www.cisa.gov/news-events/alerts/2026/10/30/cisa-adds-two-known-exploited-vulnerabilities-catalog
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Inventory all internet-facing Ivanti Connect Secure appliances and verify versions.
      owner: IT Operations
      due: 24h
      evidence: Source advisory on affected version ranges
    - action: Apply firmware updates provided by Ivanti for CVE-2026-104935.
      owner: IT Operations
      due: 24h
      evidence: Source advisory recommends immediate update
  hunt_leads:
    - lead: Search for unexpected system command execution originating from the web server component of the Connect Secure appliance.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - Appliance internal audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Vulnerability allows unauthenticated command execution
  mitigation_plan:
    - priority: immediate
      action: Upgrade to patches defined by Ivanti (e.g., 22.8R2.5, 25.1.1.2, or 25.1.3.x).
      owner: IT Operations
      addresses: CVE-2026-104935
      evidence: Vendor provided version update path
updates:
  - at: "2026-10-23T20:48:28Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - at: "2026-10-29T21:01:46Z"
    level: L2
    summary: added CVE-2026-111357
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - at: "2026-10-30T14:42:03Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - at: "2026-11-06T08:19:07Z"
    level: L2
    summary: added CVE-2026-118527
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/ivanti-connect-secure-cve-2026-104935
  - at: "2026-11-19T16:14:17Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-104935; KEV CVE-2026-111357; KEV CVE-2026-118527
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

Ivanti has disclosed a critical zero-day vulnerability, CVE-2026-104935, affecting Ivanti Connect Secure, a solution used to provide remote access to organizational systems and applications. The vulnerability allows an unauthenticated, remote attacker to execute arbitrary commands on the appliance without the need for valid credentials. Ivanti has assigned a CVSS score of 8.6 to this vulnerability. The Netherlands National Cyber Security Centre (NCSC) and Ivanti have confirmed that this vulnerability is being actively exploited by malicious actors in the wild to gain unauthorized access to target organizations. Due to the nature of the appliance providing network-level access, successful exploitation significantly compromises the security of downstream internal systems. Organizations are advised to verify their current version and apply security patches immediately. Because the vulnerability allows for persistent unauthorized control, patching alone is insufficient if the system has already been compromised; incident response procedures must be followed if intrusion is suspected.

## Impact

The vulnerability allows for full system control by unauthorized actors, potentially leading to widespread data exfiltration, lateral movement within the network, and the deployment of additional malicious tools. The vulnerability is being exploited in the wild against a limited number of customers. The NCSC classifies both the risk of exploitation and the potential damage as high.

## Recommendation

- Identify the current version of Ivanti Connect Secure and verify it against the patches listed by Ivanti.
- Apply the relevant security update immediately. For the 22.8 series, update to 22.8R2.5 or migrate to the 25.1 branch (25.1.1.2 or newer). For the 25.1 series, update to 25.1.1.2, 25.1.2.2 (if supported by migration path), or 25.1.3.0/25.1.3.1.
- Initiate incident response procedures if unauthorized access is suspected, as patching does not remediate established backdoors or persistence.
- Monitor logs for unusual authentication activity or unexpected process execution occurring on the Connect Secure appliance.
