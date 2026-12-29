---
brief_id: brief-2026-12-29-mojolicious
event_id: brief-2026-12-29-mojolicious
revision: 2
activity_at: "2026-12-29T02:46:53Z"
revision_history:
  - revision: 2
    at: "2026-12-29T13:49:47Z"
    checksum: sha256:c3abd1fc3390ea7b4704c62f8432312ade1e8edffc4f762d752071bb1494b587
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Mojolicious for Perl: Multiple Vulnerabilities (CVE-2026-110271, CVE-2026-136273, CVE-2026-146559, et al.)'
slug: 2026-12-mojolicious
description: Twelve vulnerabilities identified in the Mojolicious web framework for Perl include cross-site scripting (XSS), denial of service (DoS) via algorithmic complexity, and HTTP response handling inconsistencies.
date: "2026-12-29T02:46:53Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
cpes:
  - cpe:2.3:a:mojolicious:mojolicious:*:*:*:*:*:*:*:*
vendors:
  - Mojolicious
products:
  - Mojolicious (9.51 to before 9.55)
  - Mojolicious (Mojo::DOM 4.90 before 9.50)
  - Mojolicious (Mojo::UserAgent before 9.54)
  - Mojolicious (versions before 9.51)
cves:
  - id: CVE-2026-110271
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-110274
    kev_status: "false"
  - id: CVE-2026-110276
    epss: 0.00374
    kev_status: "false"
  - id: CVE-2026-110277
    epss: 0.00374
    kev_status: "false"
  - id: CVE-2026-136273
    epss: 0.00378
    kev_status: "false"
  - id: CVE-2026-146559
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-146560
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-146562
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-146563
    epss: 0.00365
    kev_status: "false"
  - id: CVE-2026-146564
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-160284
    epss: 0.00342
    kev_status: "false"
  - id: CVE-2026-160285
    epss: 0.00374
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1378
  - https://metacpan.org/dist/Mojolicious
action_plan:
  priority: elevated
  owners:
    - IT Operations
  mitigation_plan:
    - priority: immediate
      action: Upgrade Mojolicious to 9.55 or later on all production web servers and applications.
      owner: IT Operations
      addresses: All identified vulnerabilities
      evidence: Source advisory specifies version 9.55 as the comprehensive fix.
---

## Overview

Twelve vulnerabilities have been disclosed in the Mojolicious real-time web framework for Perl, affecting several core components including `Mojo::DOM`, `Mojo::UserAgent`, `Mojo::Server::Daemon`, `Mojo::Content::MultiPart`, and `Mojolicious::Static`.

### Vulnerability Summary
- **Cross-Site Scripting (XSS):** CVE-2026-110276, CVE-2026-110277, and CVE-2026-160285 involve improper sanitization of HTML markup (e.g., in style, script, title, textarea, and CDATA elements), allowing attackers to bypass sanitizers and execute scripts in a user's browser.
- **Denial of Service (DoS):** CVE-2026-146559, CVE-2026-146560, CVE-2026-146563, CVE-2026-146564, and CVE-2026-160284 describe CPU exhaustion risks in `Mojo::DOM` triggered by deeply nested HTML or specific complex CSS selectors. CVE-2026-146562 describes memory exhaustion in `Mojo::Content::MultiPart` via multipart bodies with many small parts. CVE-2026-110271 involves resource leaks in `Mojo::Server::Daemon` during WebSocket handshakes.
- **HTTP Inconsistency:** CVE-2026-110274 in `Mojolicious::Static` may cause a reverse proxy to misinterpret responses, while CVE-2026-136273 in `Mojo::UserAgent` allows truncated responses to be processed as complete.

## Recommendation

Upgrade all instances of Mojolicious to version 9.55 or later to address the full set of identified vulnerabilities. Consult the individual CVE records for specific version requirements where applicable.
