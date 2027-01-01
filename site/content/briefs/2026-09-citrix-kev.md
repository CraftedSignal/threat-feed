---
brief_id: brief-2026-09-27-citrix-kev
event_id: brief-2026-09-27-citrix-kev
revision: 6
activity_at: "2026-11-19T16:15:02Z"
revision_history:
  - revision: 2
    at: "2026-10-23T14:44:15Z"
    checksum: sha256:352cc569ecfaedb18b46ddbf039d49026f9e7e830c7c46c83d11c63382293ec1
    summary: new product
    changed_fields:
      - affected_products
      - cpes
      - cves
      - lastmod
      - priority_score
      - references
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/network/initial_access_netscaler_log_poisoning_command_injection.toml
  - revision: 3
    at: "2026-11-19T16:15:02Z"
    checksum: sha256:bc5b6e4db17c06c988ade4429c3ca7c0b5f9fd2d10ff624e17b1ec8a8f4bd081
    summary: exploited:true; KEV CVE-2026-88771; KEV CVE-2026-88772
    changed_fields:
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:3c60563973bc3fd04551afec084fe7fcadc78039d85d498418401c6dea59609a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:887fbc75cb2615ee874bcadb589a7bc1963eaf5a629805a20f91b7a7ba8fec16
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2027-01-01T15:19:52Z"
    checksum: sha256:2874db5a3d1cefee790f736f9ee05813fc3fdf81154bb24e5b4a09c3fc172857
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Active Exploitation of Citrix NetScaler Vulnerabilities CVE-2026-88771 and CVE-2026-88772
slug: 2026-09-citrix-kev
description: CISA has added two Citrix NetScaler vulnerabilities to its Known Exploited Vulnerabilities catalog due to documented evidence of active in-the-wild exploitation.
date: "2026-09-27T19:54:07Z"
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
  observed_at: "2026-09-27T00:00:00Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
cpes:
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:-:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:fips:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:ndcpp:*:*:*
  - cpe:2.3:a:citrix:netscaler_gateway:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=47F4D662-7265-5507-AF7B-22B94A1EC716&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - exploitation
  - network-appliance
vendors:
  - Citrix
products:
  - NetScaler ADC
  - NetScaler Application Delivery Controller
  - NetScaler Gateway
product_versions:
  - product: NetScaler ADC
    range: < 14.1-73.37
  - product: NetScaler Gateway
    range: < 14.1-73.37
cves:
  - id: CVE-2026-88771
    cvss: 9.8
    epss: 0.84134
    kev: true
    kev_status: "true"
  - id: CVE-2026-88772
    cvss: 8.1
    epss: 0.80799
    kev: true
    kev_status: "true"
references:
  - https://sploitus.com/exploit?id=47F4D662-7265-5507-AF7B-22B94A1EC716&utm_source=rss&utm_medium=rss
  - https://www.cve.org/CVERecord?id=CVE-2026-88772
  - https://www.securityweek.com/citrix-confirms-2-netscaler-zero-days-after-admins-pulled-the-plug/
  - https://thehackernews.com/2026/09/cisa-says-attackers-are-exploiting-two.html
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-3587
  - https://www.sophos.com/en-us/blog/citrix-netscaler-cve-2026-88771-cve-2026-88772-in-active-exploitation
  - https://github.com/elastic/detection-rules/blob/main/rules/network/initial_access_netscaler_log_poisoning_command_injection.toml
updates:
  - at: "2026-09-28T07:47:22Z"
    level: L1
    summary: new product
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/citrix-confirms-2-netscaler-zero-days-after-admins-pulled-the-plug/
  - at: "2026-09-28T10:13:55Z"
    level: L1
    summary: new product
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-3587
  - at: "2026-09-28T16:14:30Z"
    level: L1
    summary: new product
    sources:
      - sophos-xops
    source_urls:
      - https://www.sophos.com/en-us/blog/citrix-netscaler-cve-2026-88771-cve-2026-88772-in-active-exploitation
  - at: "2026-10-23T14:43:38Z"
    level: L1
    summary: new product
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/network/initial_access_netscaler_log_poisoning_command_injection.toml
  - at: "2026-11-19T16:14:17Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-88771; KEV CVE-2026-88772
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

CISA has officially added two vulnerabilities affecting Citrix NetScaler to its Known Exploited Vulnerabilities (KEV) Catalog, citing evidence of active exploitation in the wild. The identified vulnerabilities are CVE-2026-88771, which involves improper input validation, and CVE-2026-88772, which involves improper restriction of operations within the bounds of a memory buffer. These vulnerabilities are documented as frequent attack vectors that allow malicious actors to target organizations by exploiting weaknesses in input handling and memory management on network appliances. Given their inclusion in the KEV catalog, these flaws are considered high-risk, necessitating immediate remediation to prevent potential unauthorized access or system compromise. Defenders should prioritize patching all internet-facing NetScaler instances to mitigate the risk posed by these actively exploited CVEs.

## Impact

Successful exploitation of these vulnerabilities in Citrix NetScaler appliances can grant attackers unauthorized control over affected assets. Because NetScaler devices often sit at the network edge as gateways or load balancers, compromise poses a significant risk to the integrity and confidentiality of the entire internal enterprise environment. Organizations that fail to patch these vulnerabilities risk total asset takeover by threat actors.

## Recommendation

- Immediately identify all internet-facing Citrix NetScaler instances and apply the latest security patches provided by the vendor to address CVE-2026-88771 and CVE-2026-88772.
- Implement a risk-based vulnerability management program as recommended by CISA, prioritizing KEV catalog entries for immediate remediation.
- Audit network logs and administrative access logs for unusual activity originating from or targeting NetScaler management interfaces, as exploitation often involves unauthorized input or memory manipulation.
- Review CISA Binding Operational Directive 26-04 for guidance on required forensic checks for signs of compromise on assets where these vulnerabilities were present prior to patching.
