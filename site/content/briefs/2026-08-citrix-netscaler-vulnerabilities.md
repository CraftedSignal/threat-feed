---
brief_id: brief-2026-08-19-citrix-netscaler-vulnerabilities
event_id: brief-2026-08-19-citrix-netscaler-vulnerabilities
revision: 3
activity_at: "2027-01-02T07:59:25Z"
revision_history:
  - revision: 2
    at: "2026-11-19T18:13:06Z"
    checksum: sha256:2dc166a49780aebaa215ba3871ac5694dd601aa3d77048f5ce0a116b73378f02
    summary: exploited:true; KEV CVE-2026-19490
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
  - revision: 3
    at: "2027-01-02T07:59:25Z"
    checksum: sha256:98b0e489b0b474f9e9ab4e5d7e6ca57295a3c6df2fdd2daaa1d4f0157d102221
    summary: netscaler adc version < 14.1-73.32; netscaler gateway version < 14.1-73.32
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
      - https://pwn.watch/i/citrix-netscaler-cve-2026-19490
title: Critical Vulnerabilities in Citrix NetScaler ADC and Gateway
slug: 2026-08-citrix-netscaler-vulnerabilities
description: Citrix has released patches for critical vulnerabilities including CVE-2026-19490, an authentication bypass, and CVE-2026-19489, a memory overflow vulnerability affecting NetScaler ADC and Gateway appliances.
date: "2026-08-19T16:34:49Z"
lastmod: "2027-01-02T07:58:23Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-08-19T16:34:49Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Source documentation sufficient
cpes:
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:-:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:fips:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:ndcpp:*:*:*
  - cpe:2.3:a:citrix:netscaler_gateway:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=C7258768-3C7D-5799-A91E-232A4B91B9BD&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - network-infrastructure
  - authentication-bypass
vendors:
  - Citrix
products:
  - NetScaler ADC
  - NetScaler Gateway
product_versions:
  - product: NetScaler ADC
    range: 13.1, 14.1
  - product: NetScaler ADC
    range: < 14.1-73.32
  - product: NetScaler Gateway
    range: 13.1, 14.1
  - product: NetScaler Gateway
    range: < 14.1-73.32
cve_verification:
  CVE-2026-19489:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:16:06.92402056Z
  CVE-2026-19490:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:16:07.186902426Z
cves:
  - id: CVE-2026-19489
    cvss: 8.8
    epss: 0.0332
    kev_status: "false"
  - id: CVE-2026-19490
    cvss: 9.8
    epss: 0.74238
    kev: true
    kev_status: "true"
references:
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX696939
  - https://cert.europa.eu/publications/security-advisories/2026-010/
  - https://www.rapid7.com/blog/post/etr-cve-2026-19490-critical-vulnerability-affecting-citrix-netscaler-adc-and-netscaler-gateway
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-2927
  - https://thehackernews.com/2026/08/critical-netscaler-flaw-can-bypass.html
  - https://sploitus.com/exploit?id=C7258768-3C7D-5799-A91E-232A4B91B9BD&utm_source=rss&utm_medium=rss
  - https://www.cisa.gov/news-events/alerts/2026/09/09/cisa-adds-four-known-exploited-vulnerabilities-catalog
  - https://www.securityweek.com/critical-netscaler-vulnerability-exploited-in-attacks/
  - https://socradar.io/blog/cve-2026-19490-netscaler-mass-exploitation/
  - https://pwn.watch/i/citrix-netscaler-cve-2026-19490
  - https://nvd.nist.gov/vuln/detail/CVE-2026-19490
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - https://blog.ostorlab.co/citrix-netscaler-auth-bypass-cve-2026-19490.html
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Patch NetScaler ADC and Gateway instances to the secure versions listed
      owner: IT Operations
      due: 24h
      evidence: CERT-EU and Citrix advisory recommendations
  mitigation_plan:
    - priority: immediate
      action: Identify vulnerable configurations via CLI search for 'add lsn group' and 'add authentication samlAction'
      owner: Security Operations
      addresses: CVE-2026-19489, CVE-2026-19490
      evidence: Citrix advisory configuration audit steps
updates:
  - at: "2026-08-20T13:12:01Z"
    level: L1
    summary: new product
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-2927
  - at: "2026-09-02T16:44:19Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=C7258768-3C7D-5799-A91E-232A4B91B9BD&utm_source=rss&utm_medium=rss
  - at: "2026-11-19T18:12:21Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-19490
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - at: "2027-01-02T07:58:23Z"
    level: L2
    summary: netscaler adc version < 14.1-73.32; netscaler gateway version < 14.1-73.32
    sources:
      - pwn-watch
    source_urls:
      - https://pwn.watch/i/citrix-netscaler-cve-2026-19490
---

## Overview

On August 19, 2026, Citrix disclosed critical vulnerabilities affecting NetScaler ADC and NetScaler Gateway products. The vulnerabilities include CVE-2026-19490, an authentication bypass vulnerability with a CVSS score of 9.3, and CVE-2026-19489, a memory overflow vulnerability with a CVSS score of 8.8. The authentication bypass (CVE-2026-19490) is triggered through an alternate path within the Gateway or AAA virtual server configuration, potentially allowing unauthenticated access to the appliance. The memory overflow (CVE-2026-19489) occurs when SIP ALG is enabled within a Large Scale NAT (LSN) group, which may result in unpredictable system behavior or Denial of Service (DoS). Organizations running these versions should prioritize patching to the identified secure releases immediately.

## Impact

Successful exploitation of CVE-2026-19490 may allow remote unauthenticated attackers to bypass security controls and gain unauthorized access to the NetScaler appliance, potentially compromising internal resources. CVE-2026-19489 risks the availability of network services by causing service crashes or unpredictable behavior. These vulnerabilities affect various versions of NetScaler ADC and Gateway, including FIPS and NDcPP variants, creating significant risk for organizations relying on these appliances for secure remote access and load balancing.

## Recommendation

* Immediately audit current NetScaler configurations for the presence of LSN group SIP ALG settings or Gateway/AAA virtual server configurations using the diagnostic commands provided in the official advisory.
* Update all instances of NetScaler ADC and NetScaler Gateway to the following versions: 14.1-73.32, 13.1-63.21, 14.1-73.32 FIPS, or 13.1-37.277 (for FIPS/NDcPP).
* Monitor NetScaler appliance logs and system health metrics for unexpected service restarts or unauthorized access patterns following the patch deployment.
