---
brief_id: brief-2026-12-09-gitlab-vulns
event_id: brief-2026-12-09-gitlab-vulns
revision: 1
activity_at: "2026-12-09T12:35:49Z"
title: 'GitLab: Multiple vulnerabilities in Community and Enterprise Editions'
slug: 2026-12-gitlab-vulns
description: Multiple vulnerabilities in GitLab Community and Enterprise Editions allow for remote denial of service, data confidentiality compromise, and remote indirect code injection (XSS).
date: "2026-12-09T12:35:49Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
vendors:
  - GitLab
products:
  - GitLab Community Edition (CE)
  - GitLab Enterprise Edition (EE)
cves:
  - id: CVE-2026-100167
    kev_status: "false"
  - id: CVE-2026-1006
    kev_status: "false"
  - id: CVE-2026-102431
    kev_status: "false"
  - id: CVE-2026-102494
    kev_status: "false"
  - id: CVE-2026-103689
    kev_status: "false"
  - id: CVE-2026-104903
    kev_status: "false"
  - id: CVE-2026-107339
    kev_status: "false"
  - id: CVE-2026-108091
    kev_status: "false"
  - id: CVE-2026-108294
    kev_status: "false"
  - id: CVE-2026-109113
    kev_status: "false"
  - id: CVE-2026-110942
    kev_status: "false"
  - id: CVE-2026-13349
    kev_status: "false"
  - id: CVE-2026-135063
    kev_status: "false"
  - id: CVE-2026-137111
    kev_status: "false"
  - id: CVE-2026-137112
    kev_status: "false"
  - id: CVE-2026-137125
    kev_status: "false"
  - id: CVE-2026-137740
    kev_status: "false"
  - id: CVE-2026-137811
    kev_status: "false"
  - id: CVE-2026-139868
    kev_status: "false"
  - id: CVE-2026-140331
    kev_status: "false"
  - id: CVE-2026-141181
    kev_status: "false"
  - id: CVE-2026-141365
    kev_status: "false"
  - id: CVE-2026-144707
    kev_status: "false"
  - id: CVE-2026-144986
    kev_status: "false"
  - id: CVE-2026-144987
    kev_status: "false"
  - id: CVE-2026-145260
    kev_status: "false"
  - id: CVE-2026-146781
    kev_status: "false"
  - id: CVE-2026-18735
    kev_status: "false"
  - id: CVE-2026-19227
    kev_status: "false"
  - id: CVE-2026-92884
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1695/
  - https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-6-3-released/
---

## Overview
Multiple vulnerabilities have been discovered in GitLab Community Edition (CE) and Enterprise Edition (EE). These flaws can be exploited to cause a remote denial of service, compromise data confidentiality, or perform remote indirect code injection (XSS).

## Impact
Successful exploitation may lead to denial of service, unauthorized access to sensitive information, or the execution of unauthorized scripts in a user's session.

## Recommendation
Administrators should refer to the official GitLab security bulletin to obtain and apply the necessary patches. 

Fixed releases:
- GitLab CE/EE versions 19.4.x: upgrade to 19.4.12 or later.
- GitLab CE/EE versions 19.5.x: upgrade to 19.5.10 or later.
- GitLab CE/EE versions prior to 19.6.3: upgrade to 19.6.3 or later.
