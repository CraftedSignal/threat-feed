---
brief_id: brief-2026-08-papercut-vulnerabilities
event_id: brief-2026-08-papercut-vulnerabilities
revision: 4
activity_at: "2026-11-19T18:13:06Z"
revision_history:
  - revision: 2
    at: "2026-11-19T18:13:06Z"
    checksum: sha256:56b9c23af8327f134b4b6e1b0a25936c3a8d4327758e7408760bd7c59f97528f
    summary: exploited:true; KEV CVE-2026-82078; KEV CVE-2026-81578
    changed_fields:
      - cves
      - exploitation_evidence
      - iocs
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:96d35cc6faa8edf9a6952cf35248531079243a0ba703eafe0a8b7815c600c6d4
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-02T13:52:03Z"
    checksum: sha256:ccdfad66715144f2067f4c9586eead0c8808245be5998235fd28cab803282616
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Active Exploitation of PaperCut MF and NG
slug: 2026-08-papercut-vulnerabilities
description: PaperCut MF and NG are impacted by two actively exploited vulnerabilities, CVE-2026-82078 and CVE-2026-81578, which allow unauthenticated remote attackers to achieve arbitrary code execution and full system control.
date: "2026-08-28T14:28:32Z"
lastmod: "2026-11-19T18:12:21Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-08-31T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:papercut:papercut_mf:*:*:*:*:*:*:*:*
  - cpe:2.3:a:papercut:papercut_ng:*:*:*:*:*:*:*:*
vendors:
  - PaperCut
products:
  - NG/MF
  - PaperCut Hive
  - PaperCut MF
  - PaperCut NG
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Kwaadwillenden kunnen zonder inloggegevens via het netwerk misbruik maken van de kwetsbaarheden om de PaperCut-omgeving over te nemen.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: en zelf code uit te voeren.
    confidence_band: high
cves:
  - id: CVE-2026-82078
    cvss: 9.1
    epss: 0.6317
    kev: true
    kev_status: "true"
  - id: CVE-2026-81578
    cvss: 9.8
    epss: 0.85411
    kev: true
    kev_status: "true"
references:
  - https://www.ncsc.nl/alerts/kwetsbaarheden-in-papercut-mf-en-ng-met-actief-misbruik-update-onmiddellijk
  - https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-1095/
  - https://cyber.gc.ca/en/alerts-advisories/papercut-security-advisory-av26-858
  - https://therecord.media/papercut-warns-of-hackers-using-printer-management-vulnerabilities
  - https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_papercut_suspicious_child_process.toml
  - https://www.reddit.com/r/blueteamsec/comments/1w1w0jb/urgent_security_advisory_papercut_ngmf_security/
  - https://www.cisa.gov/news-events/alerts/2026/08/31/cisa-adds-two-known-exploited-vulnerabilities-catalog
  - https://www.cve.org/CVERecord?id=CVE-2026-81578
  - https://www.securityweek.com/papercut-exploitation-escalates-to-active-intrusions/
  - https://socprime.com/blog/cve-2026-81578-analysis/
  - https://thehackernews.com/2026/09/attackers-exploit-papercut-flaws-to.html
  - https://thehackernews.com/2026/09/papercut-attacker-uses-hundreds-of-ai.html
iocs:
  - type: ip
    value: 45.142.193.132
  - type: ip
    value: 194.180.48.134
ioc_counts:
  ip: 2
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Patch PaperCut MF and NG instances to remediate CVE-2026-82078 and CVE-2026-81578
      owner: IT Operations
      due: 24h
      evidence: NCSC-NL alert advises immediate updates to address active exploitation.
  hunt_leads:
    - lead: Anomalous process creation or unexpected network traffic originating from the PaperCut server
      technique_id: T1203
      data_needed:
        - Process creation logs (Event ID 1)
        - Network connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: NCSC recommends checking environment for signs of attack as per PaperCut bulletin.
  mitigation_plan:
    - priority: immediate
      action: Apply vendor patches
      owner: IT Operations
      addresses: CVE-2026-82078, CVE-2026-81578
      evidence: NCSC-NL advisory recommends immediate installation of updates.
updates:
  - at: "2026-08-29T03:07:00Z"
    level: L2
    summary: poc_available; OS windows
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_papercut_suspicious_child_process.toml
  - at: "2026-08-31T17:52:18Z"
    level: L1
    summary: new product
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-81578
  - at: "2026-09-02T18:08:56Z"
    level: L1
    summary: new IOCs
    sources:
      - socprime
    source_urls:
      - https://socprime.com/blog/cve-2026-81578-analysis/
  - at: "2026-09-05T07:52:06Z"
    level: L2
    summary: added CVE-2026-81578 +1
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2026/09/attackers-exploit-papercut-flaws-to.html
  - at: "2026-11-19T18:12:21Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-82078; KEV CVE-2026-81578
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

The Netherlands National Cyber Security Centre (NCSC-NL) has issued an urgent alert regarding the active exploitation of two critical vulnerabilities within PaperCut MF and PaperCut NG print management software. Identified as CVE-2026-82078 and CVE-2026-81578, these flaws enable unauthenticated remote attackers to compromise the print management environment. By bypassing authentication mechanisms, adversaries can gain full control over the application, leading to arbitrary code execution. This level of access provides a significant foothold within an organization's network, increasing the risk of lateral movement, data theft, and operational disruption. Given that exploitation is currently observed in the wild, the NCSC strongly advises organizations to verify their version status against the vendor's security bulletin and apply the provided patches immediately.

## Impact

Successful exploitation of these vulnerabilities allows attackers to seize control of the PaperCut environment without valid credentials. This results in the potential for complete system compromise, enabling further unauthorized access to sensitive internal systems and data. The risk of lateral movement from the compromised print server to other network segments represents a high-impact threat to organizational security and business continuity.

## Recommendation

- Identify all instances of PaperCut MF and PaperCut NG within the network and verify if they are running vulnerable versions.
- Apply the vendor-provided security updates for CVE-2026-82078 and CVE-2026-81578 as a matter of urgency.
- Perform log analysis on the PaperCut server for anomalous activity, such as unexpected process spawning or unauthorized access attempts, as documented in the official PaperCut security bulletin.
- If the environment status is unknown, contact IT service providers immediately to facilitate an audit and patching effort.
