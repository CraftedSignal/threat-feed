---
brief_id: brief-2026-10-30-gitlab-security-bypass
event_id: brief-2026-10-30-gitlab-security-bypass
revision: 3
activity_at: "2026-12-21T19:56:01Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:56:01Z"
    checksum: sha256:f009fcfa00d18235b6a70222208d95643d87fb5a89cdf9bcae5a7b9e5aed8053
    summary: Updated content, lastmod, references, summary, title
    changed_fields:
      - content
      - lastmod
      - references
      - summary
      - title
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:6ed103a1546b0f6eac6966018ded71703834b645bc59c7b650374f2359715894
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'GitLab: certificate trust-store security updates (CVE-2026-111943)'
slug: 2026-10-gitlab-security-bypass
description: GitLab security releases remove trust for compromised intermediate CA certificates. Self-hosted Runner and AI Gateway components require separate updates.
date: "2026-10-30T21:20:03Z"
lastmod: "2026-12-21T19:55:34Z"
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
vendors:
  - GitLab
products:
  - AI Gateway
  - GitLab Community Edition
  - GitLab Enterprise Edition
cves:
  - id: CVE-2026-111943
    cvss: 6.8
    epss: 0.00501
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1427/
  - https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-3-released/
  - https://www.cve.org/CVERecord?id=CVE-2026-111943
  - https://pkg.go.dev/vuln/GO-2026-6809
---

## Overview

CVE-2026-111943 concerns distrust of compromised intermediate CA certificates, not GitLab security-policy authorization bypass. The Go CNA describes updated certificate verification, and GitLab's 29 October security release removes trust for the affected intermediate certificates from its shipped stores.

## Recommendation

For self-managed GitLab CE/EE, install the applicable fixed branch: 18.11.14, 19.0.11, 19.1.10, 19.2.10, 19.3.7, 19.4.5 or 19.5.3 (or a newer fixed release). GitLab separately requires self-hosted Runner 19.5.1 and AI Gateway 18.11.8, 19.0.13, 19.1.9, 19.2.5, 19.3.3, 19.4.3 or 19.5.3, as applicable. Updating GitLab alone does not update those components. Rebuild job images that contain their own CA-certificates package and verify each deployed component and trust-store update against the vendor release guidance.
