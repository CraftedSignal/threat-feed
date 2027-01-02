---
brief_id: brief-2026-12-22-trellix-hx-vulnerabilities
event_id: brief-2026-12-22-trellix-hx-vulnerabilities
revision: 6
activity_at: "2027-01-02T07:27:17Z"
revision_history:
  - revision: 2
    at: "2026-12-23T07:02:32Z"
    checksum: sha256:7a40a980a47a6c1b3ddce1521e465305572716fd37d90168b1ed3b67ffddcd14
    summary: exploited:true; added CVE-2026-107101 +2
    changed_fields:
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - updates
    source_urls:
      - https://www.securityweek.com/critical-trellix-vulnerabilities-linked-to-zero-day-attacks/
  - revision: 3
    at: "2026-12-23T12:05:10Z"
    checksum: sha256:c5d0966fdd01b0a8913d361c6afb7346f02cb92833b12a6e20c9ab9f7e07c543
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-31T12:46:28Z"
    checksum: sha256:9d46756d0de5ca20cff07d51053dfb33a6ee57c99b8c5a706edfab2f087029c5
    summary: KEV CVE-2026-107101; KEV CVE-2026-107105; KEV CVE-2026-13403
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 5
    at: "2027-01-01T15:19:52Z"
    checksum: sha256:5bc7aa56b528032e424368db2bcc77bed95a29bb5f8f1ed4ddf78debad5dcc5c
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2027-01-02T07:27:17Z"
    checksum: sha256:b13a9f3dfc0a5db6f2d85916c3b35794b5fc299432274dbe1e814dd70d542a56
    summary: new product
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://pwn.watch/i/trellix-hx-zero-day-cves-2026-13403-107105-107101
title: 'Trellix HX Console: Multiple Critical Vulnerabilities'
slug: 2026-12-trellix-hx-vulnerabilities
description: Trellix HX Console versions 10.0.5 and all prior versions are affected by three critical, remotely exploitable vulnerabilities.
date: "2026-12-22T16:23:06Z"
lastmod: "2027-01-02T07:26:08Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-22T16:23:06Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Information sourced directly from CCSS and Trellix.
cpes:
  - cpe:2.3:a:trellix:hx_console:*:*:*:*:*:*:*:*
  - cpe:2.3:o:trellix:endpoint_security_hx_server:*:*:*:*:*:*:*:*
vendors:
  - Trellix
products:
  - HX-DMZ appliances
  - Trellix HX Console
  - Trellix HX Primary
  - Trellix HX-DMZ
product_versions:
  - product: Trellix HX Primary
    range: < 10.0.5
  - product: Trellix HX Primary
    range: < 5.3.3
  - product: Trellix HX-DMZ
    range: < 10.0.5
cve_verification:
  CVE-2026-13403:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:08.859187128Z
  CVE-2026-107101:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:07.999391701Z
  CVE-2026-107105:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:08.564031843Z
cves:
  - id: CVE-2026-107101
    cvss: 10
    epss: 0.01346
    kev: true
    kev_status: "true"
  - id: CVE-2026-107105
    cvss: 9.1
    epss: 0.01399
    kev: true
    kev_status: "true"
  - id: CVE-2026-13403
    cvss: 9.8
    epss: 0.03171
    kev: true
    kev_status: "true"
references:
  - https://cyber.gc.ca/en/alerts-advisories/trellix-security-advisory-av26-1293
  - https://www.trellix.com/trust/security-update-for-trellix-hx-appliances/
  - https://www.trellix.com/trust/
  - https://cveawg.mitre.org/api/cve/CVE-2026-107101
  - https://cveawg.mitre.org/api/cve/CVE-2026-107105
  - https://cveawg.mitre.org/api/cve/CVE-2026-13403
  - https://www.securityweek.com/critical-trellix-vulnerabilities-linked-to-zero-day-attacks/
  - https://pwn.watch/i/trellix-hx-zero-day-cves-2026-13403-107105-107101
  - https://support.trellix.com/s/article/000015975
  - https://advisories.ncsc.nl/2026/ncsc-2026-0568.html
  - https://euvd.enisa.europa.eu/enisa/EUVD-2026-155649
  - https://nvd.nist.gov/vuln/detail/CVE-2026-13403
  - https://nvd.nist.gov/vuln/detail/CVE-2026-107105
  - https://nvd.nist.gov/vuln/detail/CVE-2026-107101
  - https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all Trellix HX appliances within the environment.
      owner: IT Operations
      due: 24h
      evidence: Trellix indicates that a vulnerability impacting Trellix HX is exploited in the wild.
    - action: Update all Trellix HX Primary appliances to version 10.0.5 or 5.3.3, and Trellix HX-DMZ appliances to 10.0.5.
      owner: IT Operations
      due: 24h
      evidence: As of December 14, 2026, Trellix is affected by vulnerabilities in the following products.
  hunt_leads:
    - lead: Monitor appliance management logs and network activity for signs of unauthorized access to Trellix HX administrative interfaces.
      data_needed:
        - Administrative access logs
        - VPN logs
        - Firewall logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Trellix indicates that a vulnerability impacting Trellix HX is exploited in the wild.
updates:
  - at: "2026-12-23T07:01:59Z"
    level: L3
    summary: exploited:true; added CVE-2026-107101 +2
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/critical-trellix-vulnerabilities-linked-to-zero-day-attacks/
  - at: "2026-12-31T12:45:29Z"
    level: L3
    summary: KEV CVE-2026-107101; KEV CVE-2026-107105; KEV CVE-2026-13403
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - at: "2027-01-02T07:26:08Z"
    level: L1
    summary: new product
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/trellix-hx-zero-day-cves-2026-13403-107105-107101
---

## Overview
Trellix released updates for three critical vulnerabilities in the HX Console. According to the advisory, Trellix confirmed zero-day exploitation on December 5, 2026, targeting HX appliances accessible from the internet. All three flaws affect HX Console 10.0.5 and all prior versions.

## Vulnerability Details
- **CVE-2026-107101:** An authentication bypass via host header injection allows access to restricted information. CVSS 4.0: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:N/SI:H/SA:N (9.2 CRITICAL).
- **CVE-2026-107105:** An authentication bypass allows unauthenticated remote attackers to bypass authorization controls and upload arbitrary files to the security content update directory. CVSS 4.0: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:N/SI:H/SA:N (9.2 CRITICAL).
- **CVE-2026-13403:** A server-side request forgery (SSRF) vulnerability in the PDF generation endpoint allows unauthenticated remote command execution. CVSS 4.0: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H (10.0 CRITICAL).

## Impact
Successful exploitation allows unauthenticated remote attackers to bypass authorization, gain restricted information, upload arbitrary files, or execute arbitrary commands on the appliance.

## Recommendation
Remediation for these vulnerabilities is currently unknown; the supplied source does not provide fixed release version numbers.
