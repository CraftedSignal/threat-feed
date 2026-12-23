---
brief_id: brief-2026-12-23-dnssec-cache-poisoning
event_id: brief-2026-12-23-dnssec-cache-poisoning
revision: 1
activity_at: "2026-12-23T00:17:15Z"
title: 'DNSSEC Implementation Vulnerabilities: Cross-Zone Wildcard Cache Poisoning'
slug: 2026-12-dnssec-cache-poisoning
description: Formal analysis identified that interactions between DNSSEC RFCs in resolver caches allow attackers controlling a child zone to poison parent zone records with forged, authenticated DNS answers.
date: "2026-12-23T00:17:15Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:isc:bind:*:*:*:*:-:*:*:*
  - cpe:2.3:a:isc:bind:*:*:*:*:supported_preview:*:*:*
  - cpe:2.3:a:isc:bind:9.11.0:*:*:*:*:*:*:*
  - cpe:2.3:a:nlnetlabs:unbound:*:*:*:*:*:*:*:*
  - cpe:2.3:a:nlnetlabs:unbound:1.7.0:*:*:*:*:*:*:*
  - cpe:2.3:a:powerdns:recursor:5.2.0:*:*:*:*:*:*:*
vendors:
  - CZ.NIC
  - ISC
  - NLnet Labs
  - PowerDNS
products:
  - BIND 9
  - Knot Resolver
  - Recursor
  - Unbound
product_versions:
  - product: BIND 9
    range: '>= 9.11.0, <= 9.18.50'
  - product: BIND 9
    range: '>= 9.11.3-S1, <= 9.18.50-S1'
  - product: BIND 9
    range: '>= 9.20.0, <= 9.20.24'
  - product: BIND 9
    range: '>= 9.20.9-S1, <= 9.20.24-S1'
  - product: BIND 9
    range: '>= 9.21.0, <= 9.21.23'
  - product: Recursor
    range: '>= 5.2.0, < 5.2.12'
  - product: Recursor
    range: '>= 5.3.0, < 5.3.9'
  - product: Recursor
    range: '>= 5.4.0, < 5.4.4'
  - product: Unbound
    range: '>= 1.7.0, < 1.25.2'
cves:
  - id: CVE-2026-11721
    cvss: 7.5
    epss: 0.00395
    kev_status: "false"
  - id: CVE-2026-44690
    cvss: 7.5
    epss: 0.00153
    kev_status: "false"
  - id: CVE-2026-52688
    cvss: 7.5
    epss: 0.00122
    kev_status: "false"
references:
  - https://unit42.paloaltonetworks.com/dnssec-insights-acm-ccs-2026/
  - https://cveawg.mitre.org/api/cve/CVE-2026-11721
  - https://cveawg.mitre.org/api/cve/CVE-2026-44690
  - https://cveawg.mitre.org/api/cve/CVE-2026-52688
---

## Overview
Researchers presented findings on DNSSEC implementation flaws where interactions between multiple RFCs in resolver caches allow for cross-zone wildcard cache poisoning. An attacker controlling a signed child zone can force a resolver to return forged answers for non-existent names in the parent zone with the authenticated data (AD) bit set. The issue arises when resolvers perform aggressive synthesis without adequately checking that the rebuilt wildcard name stays within the signer's zone.

## Attack Chain
The attack requires the resolver to have aggressive synthesis enabled (which is a default configuration for some resolvers). By controlling a signed child zone, an attacker can use a sequence of queries to poison the resolver's cache with a forged parent wildcard record. Subsequent queries for non-existent sibling names result in the resolver providing the forged response as legitimate.

## Impact
Successful exploitation allows the injection of forged DNS records into a resolver's cache. Because these records carry a valid AD bit, clients and applications relying on DNSSEC validation will treat the forged data as authentic. In addition to cache poisoning, secondary availability flaws were identified where improper reuse of cached denial-of-existence records (NSEC/NSEC3) can cause resolvers to return incorrect responses after the expiration or removal of Negative Trust Anchors (NTA).

## Recommendation
Upgrade to the identified fixed versions for the respective products. For resolvers utilizing Negative Trust Anchors, operators should flush cached denial records when an NTA expires or is removed.

### Remediation
- BIND 9 (CVE-2026-11721): Upgrade to 9.20.26, 9.21.24, or 9.20.26-S1.
- Unbound (CVE-2026-44690): Upgrade to 1.25.2 or later.
- PowerDNS Recursor (CVE-2026-52688): Upgrade to 5.2.12, 5.3.9, or 5.4.4.
