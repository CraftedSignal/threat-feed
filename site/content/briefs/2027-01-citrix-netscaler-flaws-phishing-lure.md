---
brief_id: brief-2027-01-02-citrix-netscaler-flaws-phishing-lure
event_id: brief-2027-01-02-citrix-netscaler-flaws-phishing-lure
revision: 1
activity_at: "2027-01-02T08:49:34Z"
title: 'Citrix NetScaler: Multiple vulnerabilities including CVE-2026-141110 and CVE-2026-141121'
slug: 2027-01-citrix-netscaler-flaws-phishing-lure
description: Citrix released security updates for NetScaler ADC, Gateway, and SVM addressing 12 vulnerabilities, including an improper authentication flaw, alongside reporting on a multi-stage phishing campaign using hidden HTML divs and Telegram credential exfiltration.
date: "2027-01-02T08:49:34Z"
type: advisory
types:
  - advisory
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
  validation_status: Checked against supplied SANS ISC transcript and CVE records.
tags:
  - phishing
  - credential-harvesting
  - vulnerability
  - authentication-bypass
  - netscaler
vendors:
  - Citrix
products:
  - NetScaler ADC
  - NetScaler Gateway
  - NetScaler SVM
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.001
    subtechnique_name: Spearphishing Attachment
    evidence: 'In his ISC diary, Xavier Mertens describes a phishing email with an attached HTML file that hid a clone of a legitimate Florida rental housing website inside a <div> set to display: none...'
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: The fake Microsoft "Email Security Login" asks for the password twice, geolocates victims via ip-api.com and sends the credentials to a Telegram bot.
    confidence_band: high
cves:
  - id: CVE-2026-141110
    cvss: 9.4
    epss: 0.08817
    kev_status: "false"
  - id: CVE-2026-141121
    cvss: 8.7
    epss: 0.00656
    kev_status: "false"
references:
  - https://isc.sans.edu/podcastdetail/10218
  - https://cveawg.mitre.org/api/cve/CVE-2026-141110
  - https://cveawg.mitre.org/api/cve/CVE-2026-141121
  - https://isc.sans.edu/forums/diary/Multiple%20Stages%20Phishing%20with%20Lure%20Stored%20in%20an%20HTML%20%3Cdiv%3E/33622/
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697390
  - https://support.apple.com/en-us/100100
  - https://learn.microsoft.com/en-us/windows/release-health/resolved-issues-windows-11-26h2#5123msgdesc
iocs:
  - type: domain
    value: ip-api.com
ioc_counts:
  domain: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - CTI
  immediate_actions:
    - action: Review NetScaler ADC, Gateway, and SVM instances against Citrix advisory CTX697390.
      owner: IT Operations
      due: 24h
      evidence: Citrix released security bulletin CTX697390 for NetScaler ADC, NetScaler Gateway and NetScaler SVM, covering 12 CVEs.
  enrichment_needed:
    - item: Exact patch releases for CVE-2026-141110 and CVE-2026-141121
      owner: CTI
      reason: Primary CNA evidence listed incomplete remediation version details.
      evidence: 'CVE-2026-141110 coverage: unknown: usable remediation is not present in retained CNA evidence'
  hunt_leads:
    - lead: Hunt for outbound HTTP or DNS requests to ip-api.com originating from standard user workstations.
      technique_id: T1071.001
      data_needed:
        - DNS query logs
        - Web proxy logs
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The fake Microsoft "Email Security Login" asks for the password twice, geolocates victims via ip-api.com and sends the credentials to a Telegram bot.
  mitigation_plan:
    - priority: immediate
      action: Apply vendor updates as specified in Citrix security bulletin CTX697390 for NetScaler ADC, Gateway, and SVM.
      owner: IT Operations
      addresses: CVE-2026-141110, CVE-2026-141121
      evidence: Citrix released security bulletin CTX697390 for NetScaler ADC, NetScaler Gateway and NetScaler SVM, covering 12 CVEs.
  gaps:
    - Exact patch version strings for NetScaler vulnerabilities require verification directly from vendor advisories.
---

## Overview

Citrix released security bulletin CTX697390 addressing 12 CVEs affecting NetScaler ADC, NetScaler Gateway, and NetScaler SVM, with CVSS v4.0 scores ranging in the 8 to 9 severity band. Among these, CVE-2026-141110 is an improper authentication vulnerability with a CVSS score of 9.4 that permits an unauthenticated attacker to bypass authentication controls on NetScaler SVM. Other identified issues across the NetScaler product suite include memory corruption flaws capable of causing denial of service and potential remote code execution. Separately, security reporting documents a multi-stage phishing campaign distributing attached HTML files that hide legitimate website clones inside display:none divs to evade automated scanners and web reputation crawlers. The fake Microsoft login page requests credentials twice, geolocates victims via ip-api.com, and transmits stolen credentials to a Telegram bot.

## Attack Chain

- An email containing an attached HTML file is delivered to the target.
- The attached HTML file renders a hidden clone of a legitimate Florida rental housing website inside a div set to display:none to bypass automated scanner keyword and heuristic scoring.
- The phishing page presents a fake Microsoft email security login prompt that requires victims to enter their password twice.
- The script geolocates the victim via ip-api.com.
- Credential data collected from the victim is exfiltrated to a Telegram bot.

## Impact

Attackers can bypass authentication controls or cause denial of service and potential remote code execution across vulnerable Citrix NetScaler deployments. Phishing actors successfully capture user credentials and victim geolocation data while evading automated security crawlers using hidden HTML elements.

## Recommendation

- Review NetScaler ADC, NetScaler Gateway, and NetScaler SVM instances against Citrix advisory CTX697390 and apply the vendor-recommended updates.
- Inventory email security filters to inspect attached HTML files for hidden structural elements such as display:none divs designed to evade heuristic detection.
- Block or monitor outbound connections to external geolocation and messaging APIs such as ip-api.com and Telegram endpoints when observed from workstations or unauthorized service accounts.
