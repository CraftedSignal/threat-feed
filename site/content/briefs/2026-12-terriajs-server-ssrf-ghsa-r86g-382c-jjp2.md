---
brief_id: brief-2026-12-19-terriajs-server-ssrf-ghsa-r86g-382c-jjp2
event_id: brief-2026-12-19-terriajs-server-ssrf-ghsa-r86g-382c-jjp2
revision: 1
activity_at: "2026-12-19T06:24:18Z"
title: 'TerriaJS Server: Server-side request forgery in terriajs-server (CVE-2026-34583)'
slug: 2026-12-terriajs-server-ssrf-ghsa-r86g-382c-jjp2
description: TerriaJS Server is vulnerable to server-side request forgery (SSRF) due to an incomplete blacklist of reserved and special-purpose IP addresses, allowing access to non-global infrastructure.
date: "2026-12-19T06:24:18Z"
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
  validation_status: All facts derived from GHSA-r86g-382c-jjp2
vendors:
  - TerriaJS
products:
  - terriajs-server
product_versions:
  - product: terriajs-server
    range: < 5.0.0-alpha.2
cves:
  - id: CVE-2026-34583
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-r86g-382c-jjp2
action_plan:
  priority: elevated
  owners:
    - Security Engineering
    - Application Security
  immediate_actions:
    - action: Upgrade terriajs-server to 5.0.0-alpha.2 or later
      owner: Application Engineering
      evidence: Fixed in 5.0.0-alpha.2
  hunt_leads:
    - lead: Search proxy application logs for requests to non-global IP ranges or IPv4-mapped IPv6 addresses (e.g., [::ffff:127.0.0.1]) that were successful (HTTP 200/302).
      data_needed:
        - Webserver access logs
        - Proxy application logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The PoC demonstrates usage of /proxy?url=http://[::ffff:127.0.0.1]/ and /proxy?url=http://100.64.1.5/ to bypass restrictions.
---

## Overview
TerriaJS Server (terriajs-server) is affected by a server-side request forgery (SSRF) vulnerability due to reliance on an incomplete static CIDR blacklist. The current implementation fails to block several reserved and special-purpose IPv4 and IPv6 address ranges, including Carrier-Grade NAT, multicast, and link-local addresses. Attackers can leverage these omissions to interact with internal infrastructure, local services, or perform bypasses via IPv4-mapped IPv6 addresses.

## Impact
Successful exploitation allows attackers to bypass intended proxy restrictions, potentially enabling access to internal network resources, multicast endpoints, or local services like localhost when routable from the server.

## Recommendation
- Upgrade `terriajs-server` to version 5.0.0-alpha.2 or later.
- Transition from static CIDR blacklisting to semantic IP classification. The vendor recommends using the `ipaddr.js` library to validate that the resolved destination IP address belongs to the `unicast` range before allowing the proxy request.
