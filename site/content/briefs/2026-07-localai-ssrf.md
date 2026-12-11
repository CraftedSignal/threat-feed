---
brief_id: brief-2026-07-localai-ssrf
event_id: brief-2026-07-localai-ssrf
revision: 2
activity_at: "2026-12-07T18:35:07Z"
revision_history:
  - revision: 2
    at: "2026-12-07T18:35:07Z"
    checksum: sha256:fd0df908f2045a3b6790052c83424296dcbc42abdeef8d3f2a368992f2c75485
    summary: poc_available
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - has_poc
      - iocs
      - lastmod
      - poc_references
      - priority_signals
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=2961840F-153C-5443-9905-D0849371CDD6&utm_source=rss&utm_medium=rss
title: 'CVE-2026-59707: LocalAI Unauthenticated Server-Side Request Forgery (SSRF)'
slug: 2026-07-localai-ssrf
description: LocalAI contains an unauthenticated server-side request forgery (SSRF) vulnerability (CVE-2026-59707) in its POST /models/apply endpoint that allows attackers to fetch arbitrary internal URLs by sending requests with unsanitized gallery URL fields, enabling network service discovery and potential information leakage via error messages.
date: "2026-07-07T21:21:59Z"
lastmod: "2026-12-07T18:33:50Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:localai:v4_3_1:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=2961840F-153C-5443-9905-D0849371CDD6&utm_source=rss&utm_medium=rss
tags:
  - server-side-request-forgery
  - ssrf
  - vulnerability
  - localai
  - web-application
vendors:
  - LocalAI
products:
  - LocalAI <= v4.3.1
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: LocalAI contains an unauthenticated server-side request forgery vulnerability in the POST /models/apply endpoint that allows attackers to fetch arbitrary internal URLs.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: The endpoint passes unsanitized gallery URL fields directly to gallery.GetGalleryConfigFromURLWithContext without proper validation, enabling attackers to force the server to issue HTTP GET requests to private and loopback ranges with partial response content leaked through error messages.
    confidence_band: high
cve_verification:
  CVE-2026-59707:
    status: verified
    source: nvd
    checked_at: 2026-12-07T18:33:50.696817899Z
cves:
  - id: CVE-2026-59707
    cvss: 8.6
    epss: 0.0159
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-59707
  - https://github.com/mudler/LocalAI
  - https://github.com/mudler/LocalAI/commit/f9b968e19d7cbc556d59dceb2e0e450b828a3fda
  - https://github.com/mudler/LocalAI/issues/10665
  - https://www.vulncheck.com/advisories/localai-server-side-request-forgery-via-post-models-apply
  - https://sploitus.com/exploit?id=2961840F-153C-5443-9905-D0849371CDD6&utm_source=rss&utm_medium=rss
iocs:
  - type: url
    value: https://github.com/mudler/LocalAI
  - type: url
    value: https://github.com/mudler/LocalAI/commit/f9b968e19d7cbc556d59dceb2e0e450b828a3fda
  - type: url
    value: https://github.com/mudler/LocalAI/issues/10665
  - type: url
    value: https://www.vulncheck.com/advisories/localai-server-side-request-forgery-via-post-models-apply
ioc_counts:
  url: 4
rules:
  - title: Detects CVE-2026-59707 Exploitation — LocalAI SSRF via POST /models/apply
    description: 'Detects attempts to exploit CVE-2026-59707, an unauthenticated SSRF vulnerability in LocalAI, by observing HTTP POST requests to the `/models/apply` endpoint where the URI query contains patterns indicative of internal IP addresses or ''localhost'', suggesting an attempt to coerce the server into making internal requests. Note: The malicious URL might also be present in the POST body, which may not be logged by default webserver logs.'
    platform: sigma
    severity: high
    tactics:
      - discovery
      - initial_access
    techniques:
      - T1046
      - T1190
    data_sources:
      - webserver
rules_count: 1
updates:
  - at: "2026-12-07T18:33:50Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=2961840F-153C-5443-9905-D0849371CDD6&utm_source=rss&utm_medium=rss
---

## Overview

A critical unauthenticated server-side request forgery (SSRF) vulnerability, identified as CVE-2026-59707, exists in LocalAI versions up to and including v4.3.1. This flaw affects the `POST /models/apply` endpoint, where unsanitized gallery URL fields are directly passed to an internal function (`gallery.GetGalleryConfigFromURLWithContext`). This lack of validation allows malicious actors to coerce the LocalAI server into initiating HTTP GET requests to arbitrary internal and loopback IP addresses. Exploitation enables attackers to perform network service discovery, map internal infrastructure, and potentially leak sensitive information through partial response content in error messages, posing a significant risk for initial access and lateral movement within an affected organization's network. The vulnerability was published by NVD on July 7, 2026, with a CVSS v3.1 base score of 8.6 (High).

## Attack Chain

1.  **Initial Access**: An attacker identifies an internet-facing LocalAI server instance running a vulnerable version (<= v4.3.1).
2.  **Payload Crafting**: The attacker crafts a malicious HTTP POST request targeting the `/models/apply` endpoint, embedding an internal or loopback IP address (e.g., `http://192.168.1.100/admin`, `http://localhost/metrics`) within a `gallery URL` field.
3.  **Vulnerability Exploitation**: The LocalAI server receives the unauthenticated POST request and, due to improper input validation, passes the attacker-controlled internal URL directly to the `gallery.GetGalleryConfigFromURLWithContext` function.
4.  **Internal Request**: The vulnerable LocalAI server is coerced into initiating an HTTP GET request to the specified internal or loopback address, effectively acting as a proxy for the attacker.
5.  **Information Leakage**: The server attempts to connect to the internal resource. Any partial response content, HTTP status codes, or error messages generated by this internal request are returned in the response to the attacker's original POST request.
6.  **Network Discovery**: The attacker analyzes the leaked information to identify active internal services, open ports, network topology, and accessible administrative interfaces within the victim's network.
7.  **Further Exploitation**: Based on the discovered internal assets, the attacker can then pivot to exploit other vulnerabilities, gain unauthorized access to sensitive data, or establish a foothold for lateral movement, potentially leading to a full internal network compromise.

## Impact

Successful exploitation of CVE-2026-59707 allows unauthenticated attackers to perform extensive network reconnaissance of an organization's internal infrastructure. By forcing the LocalAI server to access private and loopback network ranges, attackers can discover sensitive services, internal applications, and potentially bypass network segmentation. The leakage of partial response content or error messages from these internal requests can provide critical intelligence, facilitating further targeted attacks. This can lead to unauthorized data access, privilege escalation, and lateral movement, potentially resulting in complete internal network compromise and significant data exfiltration, rated with a CVSS v3.1 base score of 8.6.

## Recommendation

*   Patch CVE-2026-59707 immediately by upgrading LocalAI to a version greater than v4.3.1 or applying the commit `f9b968e19d7cbc556d59dceb2e0e450b828a3fda`.
*   Deploy the Sigma rule "Detects CVE-2026-59707 Exploitation — LocalAI SSRF via POST /models/apply" to your SIEM to alert on suspicious requests targeting the vulnerable endpoint.
*   Enable comprehensive webserver logging, ensuring that `cs-uri-stem`, `cs-uri-query`, and `cs-method` are captured for all requests to LocalAI instances.
*   Monitor network egress logs from LocalAI servers for connections to RFC1918 (private IP address) ranges or loopback addresses (127.0.0.1) that are not part of known legitimate traffic.
