---
brief_id: brief-2026-04-22-spinnaker-rce
event_id: brief-2026-04-22-spinnaker-rce
revision: 3
activity_at: "2026-12-21T19:13:11Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:13:11Z"
    checksum: sha256:37708fbebdcc04fd359225fdc92e198f55a2def08e85db3e6db1a0a5f6e5f0fc
    summary: Updated content, lastmod, priority_score, priority_signals, references, rules, ttps
    changed_fields:
      - content
      - lastmod
      - priority_score
      - priority_signals
      - references
      - rules
      - ttps
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:96eba27d5736e4738e134157b55d3ec451d29f2ac43e1a351e97ebf9f2becc4b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Critical RCE Vulnerabilities in Spinnaker
slug: 2026-04-spinnaker-rce
description: Critical vulnerabilities CVE-2026-32613 and CVE-2026-32604 in Spinnaker allow authenticated attackers to execute arbitrary code due to insufficient input validation in expression parsing and gitrepo artifact handling, potentially leading to complete system compromise.
date: "2026-04-22T14:46:46Z"
lastmod: "2026-12-21T19:12:44Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
tags:
  - rce
  - vulnerability
  - spinnaker
vendors:
  - Spinnaker
products:
  - Spinnaker
cves:
  - id: CVE-2026-32613
    cvss: 9.9
    epss: 0.0061
    kev_status: "false"
  - id: CVE-2026-32604
    cvss: 9.9
    epss: 0.00809
    kev_status: "false"
references:
  - https://ccb.belgium.be/advisories/warning-critical-cve-2026-32613-cve-2026-32604-spinnaker-patch-immediately
  - https://github.com/spinnaker/spinnaker/security/advisories/GHSA-x3j7-7pgj-h87r
  - https://github.com/spinnaker/spinnaker/security/advisories/GHSA-69rw-45wj-g4v6
  - https://feedly.com/cve/CVE-2026-32613
  - https://feedly.com/cve/CVE-2026-32604
  - https://www.cve.org/CVERecord?id=CVE-2026-32613
  - https://www.cve.org/CVERecord?id=CVE-2026-32604
---

## Overview

Two critical remote code execution (RCE) vulnerabilities, CVE-2026-32613 and CVE-2026-32604, have been discovered in Spinnaker, an open-source multi-cloud continuous delivery platform. These vulnerabilities stem from insufficient input validation and sanitization. CVE-2026-32613 relates to expression parsing, allowing for the execution of malicious expressions via untrusted input in pipeline expressions. CVE-2026-32604 arises from improper handling of gitrepo artifact types, specifically regarding the sanitization of user-controlled input like branch names and file paths. An attacker with pipeline configuration access can exploit these flaws to achieve arbitrary code execution on the affected system. The Centre for Cybersecurity Belgium (CCB) strongly advises immediate patching and enhanced monitoring.

## Supported threat scope

The vendor advisories establish code-execution risks in expression handling and gitrepo artifact processing. They do not establish the earlier narrative of a separate authentication exploit followed by persistence, lateral movement or a completed intrusion. Those stages are not attributed here.

## Impact

Successful exploitation of CVE-2026-32613 or CVE-2026-32604 allows an attacker to execute arbitrary code on the Spinnaker server, potentially leading to complete system compromise. This could result in the theft of sensitive credentials, modification of deployment pipelines, deployment of malicious code to production environments, and disruption of critical services. Given Spinnaker's role in continuous delivery, a successful attack can have a wide-ranging impact on the organization's software development lifecycle.

## Recommendation

Apply the vendor fixes for both CVE-2026-32613 and CVE-2026-32604: use Spinnaker 2026.0.1 or later on the 2026.0 release line, 2025.4.2 or later on the 2025.4 line, or 2025.3.2 or later on the 2025.3 line. Verify the deployed Echo expression-processing and Clouddriver gitrepo-artifact components include their corresponding advisory fixes; review who can edit pipeline configuration while remediation is completed. Do not rely on a top-level version label without checking the deployed components.
