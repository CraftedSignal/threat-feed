---
brief_id: brief-2026-04-23-traefik-grpc-bypass
event_id: brief-2026-04-23-traefik-grpc-bypass
revision: 2
activity_at: "2026-12-03T06:46:07Z"
revision_history:
  - revision: 2
    at: "2026-12-03T06:46:07Z"
    checksum: sha256:e24832f20efdadfceb72f7d42221c955f301c1fe68058a723536210ab5899882
    summary: poc_available; added CVE-2026-33186
    changed_fields:
      - affected_vendors
      - cpes
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JOHANNESLKS-CVE-2026-33186&utm_source=rss&utm_medium=rss
title: Traefik gRPC Deny Rule Bypass Vulnerability (CVE-2026-33186)
slug: 2026-04-traefik-grpc-bypass
description: A remote, unauthenticated attacker can bypass Traefik deny rules by sending malformed gRPC requests with a missing leading slash in the `:path` pseudo-header, exploiting a vulnerability in the gRPC-Go dependency, leading to unauthorized access if a fallback "allow" rule is configured.
date: "2026-03-29T15:37:47Z"
lastmod: "2026-12-03T06:45:29Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:grpc:grpc:*:*:*:*:*:go:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JOHANNESLKS-CVE-2026-33186&utm_source=rss&utm_medium=rss
tags:
  - traefik
  - grpc
  - authorization-bypass
  - cve-2026-33186
vendors:
  - Google
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1555
    technique_name: Credentials from Password Stores
cve_verification:
  CVE-2026-33186:
    status: verified
    source: nvd
    checked_at: 2026-12-03T06:45:29.478082331Z
cves:
  - id: CVE-2026-33186
    cvss: 9.1
    epss: 0.01982
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-46wh-3698-f2cx
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JOHANNESLKS-CVE-2026-33186&utm_source=rss&utm_medium=rss
rules:
  - title: Detect Traefik gRPC Path Bypass Attempt
    description: Detects attempts to bypass Traefik's authorization by sending gRPC requests with a malformed :path header (missing leading slash).
    platform: sigma
    severity: high
    tactics:
      - defense_evasion
    techniques:
      - T1555
    data_sources:
      - webserver
      - linux
  - title: Detect Traefik gRPC Path Bypass Attempt - HTTP Method Check
    description: Detects attempts to bypass Traefik's authorization by sending gRPC requests with a malformed :path header, also checking for POST method.
    platform: sigma
    severity: high
    tactics:
      - defense_evasion
    techniques:
      - T1555
    data_sources:
      - webserver
      - linux
rules_count: 2
updates:
  - at: "2026-12-03T06:45:29Z"
    level: L2
    summary: poc_available; added CVE-2026-33186
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-JOHANNESLKS-CVE-2026-33186&utm_source=rss&utm_medium=rss
---

## Overview

Traefik, a popular reverse proxy and load balancer, is susceptible to a denial rule bypass (CVE-2026-33186) due to a flaw in its gRPC-Go dependency. This vulnerability affects Traefik versions prior to 2.11.42, versions 3.0.0-beta3 through 3.6.11, and versions 3.7.0-ea.1 through 3.7.0-ea.3. An unauthenticated attacker can exploit this by sending gRPC requests with a malformed HTTP/2 `:path` pseudo-header that omits the leading slash (e.g., `Service/Method` instead of `/Service/Method`). While the server routes the requests correctly, the path-based authorization interceptors evaluate the non-canonical path and fail to match "deny" rules. If a fallback "allow" rule is in place, the malicious request will be permitted, bypassing the intended access control policy. This can lead to unauthorized access to services protected by Traefik.

## Attack Chain

1.  The attacker identifies a Traefik instance with vulnerable versions ( < 2.11.42, 3.0.0-beta3 to 3.6.11, or 3.7.0-ea.1 to 3.7.0-ea.3) and a gRPC service protected by path-based authorization.
2.  The attacker crafts a malicious gRPC request. This request includes a malformed HTTP/2 `:path` pseudo-header, specifically omitting the leading slash (e.g., `Service/Method` instead of `/Service/Method`).
3.  The attacker sends the malformed gRPC request to the Traefik instance.
4.  Traefik routes the request to the backend gRPC service due to correct routing logic despite the malformed `:path`.
5.  The path-based authorization interceptor evaluates the raw, non-canonical `:path` value (`Service/Method`).
6.  The authorization interceptor fails to match any "deny" rules because of the missing leading slash.
7.  A fallback "allow" rule, if configured, is triggered, permitting the request.
8.  The attacker successfully accesses the gRPC service, bypassing the intended access control policy. This can result in data exfiltration, service disruption, or other malicious activities depending on the exposed service.

## Impact

Successful exploitation of this vulnerability allows unauthenticated attackers to bypass intended access control policies within Traefik. This can lead to unauthorized access to sensitive services, potentially resulting in data breaches, service disruption, or other malicious activities. The severity depends on the nature of the protected services and the organization's overall security posture. Organizations using affected Traefik versions are at high risk.

## Recommendation

*   Upgrade Traefik to versions 2.11.42, 3.6.12, or 3.7.0-ea.3 to patch CVE-2026-33186.
*   Review Traefik's path-based authorization configurations to ensure "deny" rules are correctly applied and consider removing or tightening fallback "allow" rules to mitigate potential bypasses.
*   Deploy the Sigma rule "Detect Traefik gRPC Path Bypass Attempt" to your SIEM to detect exploitation attempts by monitoring for gRPC requests with malformed `:path` headers in web server logs.
