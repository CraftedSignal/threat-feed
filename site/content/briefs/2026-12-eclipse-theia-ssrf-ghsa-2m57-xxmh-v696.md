---
brief_id: brief-2026-12-03-eclipse-theia-ssrf-ghsa-2m57-xxmh-v696
event_id: brief-2026-12-03-eclipse-theia-ssrf-ghsa-2m57-xxmh-v696
revision: 1
activity_at: "2026-12-03T05:17:53Z"
title: 'Eclipse Theia: Request-service RPC server-side request forgery (CVE-2026-10055)'
slug: 2026-12-eclipse-theia-ssrf-ghsa-2m57-xxmh-v696
description: Eclipse Theia versions 1.26.0 through 1.72.x contain an SSRF vulnerability in the backend request-service RPC, allowing callers to perform unauthorized server-side HTTP requests.
date: "2026-12-03T05:17:53Z"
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
  - cpe:2.3:a:eclipse_foundation:eclipse_theia:*:*:*:*:*:*:*:*
tags:
  - cve-2026-10055
  - ssrf
vendors:
  - Eclipse Foundation
products:
  - Eclipse Theia
product_versions:
  - product: Eclipse Theia
    range: '>= 1.26.0, < 1.73.0'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: This vulnerability affects deployments where the Theia service connection is reachable by untrusted users (for example, multi-tenant or publicly-reachable Theia deployments).
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1595.002
    technique_name: Vulnerability Scanning
    evidence: Because the destination URL is neither validated nor allowlisted, a remote attacker with access to the Theia service connection can issue server-side HTTP requests to localhost or other backend-reachable hosts and read their responses.
cves:
  - id: CVE-2026-10055
    cvss: 8.5
    epss: 0.00297
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-2m57-xxmh-v696
  - https://cveawg.mitre.org/api/cve/CVE-2026-10055
action_plan:
  hunt_leads:
    - lead: Identify successful exploitation of the RPC endpoint by monitoring application logs or proxy logs for inbound connections to '/services/request-service' followed immediately by outbound backend traffic to unexpected or sensitive internal infrastructure (e.g., metadata services, loopback addresses).
      technique_id: T1190
      data_needed:
        - Web proxy logs
        - Application access logs
        - Network flow logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: This vulnerability affects deployments where the Theia service connection is reachable by untrusted users (for example, multi-tenant or publicly-reachable Theia deployments).
    - lead: Analyze network traffic originating from the Theia backend process for anomalous patterns of repeated HTTP requests to internal IP ranges or service ports, indicating the backend is acting as a proxy for a remote attacker.
      technique_id: T1595.002
      data_needed:
        - Network flow logs
        - Process-level network connection logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Because the destination URL is neither validated nor allowlisted, a remote attacker with access to the Theia service connection can issue server-side HTTP requests to localhost or other backend-reachable hosts and read their responses.
---

## Overview

Eclipse Theia contains a server-side request forgery (SSRF) vulnerability in its backend /services/request-service RPC. The backend lacks validation or allowlisting for attacker-supplied URLs, permitting any client connected to the standard /services messaging endpoint to initiate HTTP requests from the server. This vulnerability affects Eclipse Theia versions 1.26.0 through 1.72.x.

## Attack Chain

An attacker with access to the Theia service connection can invoke the /services/request-service RPC, causing the backend to perform an HTTP request on their behalf. The backend returns the full response body, base64-encoded, to the caller. No special configuration is required to expose the affected RPC; it is reachable through the standard frontend/backend connection.

## Impact

A remote attacker can issue server-side HTTP requests to localhost or other backend-reachable hosts, including internal administrative interfaces, cloud instance metadata services, and internal APIs. This allows for the reading of responses from internal resources otherwise isolated from the browser network boundary, as well as probing internal network topology.

## Recommendation

- Update to version 1.73.0 or later.
- If patching is not feasible, restrict network access to the Theia backend; place it behind authentication; block the /services/request-service RPC at the reverse proxy layer; or use host-level firewall rules to limit backend egress.
