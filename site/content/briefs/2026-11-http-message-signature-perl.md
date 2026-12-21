---
brief_id: brief-2026-11-30-http-message-signature-perl
event_id: brief-2026-11-30-http-message-signature-perl
revision: 2
activity_at: "2026-11-30T01:03:05Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:a5f6ff4cc6e196c088767616e73671311436620b80e400f960d62002860a5ce0
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'HTTP::Message::Signature for Perl: Multiple resource exhaustion vulnerabilities'
slug: 2026-11-http-message-signature-perl
description: The Perl module HTTP::Message::Signature is susceptible to resource exhaustion attacks through uncontrolled key directory processing and unrestricted network response handling.
date: "2026-11-30T01:03:05Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
products:
  - HTTP::Message::Signature (0.1.0 to 0.1.0 for CVE-2026-138259)
  - HTTP::Message::Signature (before 0.0.4 for CVE-2026-138257)
  - HTTP::Message::Signature (before 0.1.1 for CVE-2026-138258)
cves:
  - id: CVE-2026-138257
    kev_status: "false"
  - id: CVE-2026-138258
    kev_status: "false"
  - id: CVE-2026-138259
    epss: 0.00785
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/921
  - https://cveawg.mitre.org/api/cve/CVE-2026-138257
  - https://cveawg.mitre.org/api/cve/CVE-2026-138258
  - https://cveawg.mitre.org/api/cve/CVE-2026-138259
---

## Overview

The Perl module HTTP::Message::Signature is affected by three vulnerabilities that allow remote clients to cause resource exhaustion. The module fetches public keys from a directory specified by the client-controlled 'Signature-Agent' header.

### CVE-2026-138257
Versions of HTTP::Message::Signature before 0.0.4 do not limit the number of public keys read from a signatures directory. An attacker can direct the verifier to a directory containing an excessive number of keys, causing CPU and memory exhaustion.

### CVE-2026-138258
Versions of HTTP::Message::Signature before 0.1.1 do not enforce a response size limit when downloading public keys from a client-specified host. This allows a remote client to trigger large responses, causing memory exhaustion.

### CVE-2026-138259
Versions of HTTP::Message::Signature from 0.1.0 before 0.1.1 do not limit the size of decompressed data when processing a signatures directory. An attacker can provide a small, compressed payload that expands to exhaust host memory.

## Recommendation

* For CVE-2026-138257, upgrade to version 0.0.4 or later.
* For CVE-2026-138258 and CVE-2026-138259, upgrade to version 0.1.1 or later.
