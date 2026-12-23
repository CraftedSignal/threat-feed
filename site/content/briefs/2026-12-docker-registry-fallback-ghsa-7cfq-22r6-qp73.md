---
brief_id: brief-2026-12-22-docker-registry-fallback-ghsa-7cfq-22r6-qp73
event_id: brief-2026-12-22-docker-registry-fallback-ghsa-7cfq-22r6-qp73
revision: 1
activity_at: "2026-12-22T02:39:39Z"
title: Docker Engine and Moby Registry Configuration Bypass
slug: 2026-12-docker-registry-fallback-ghsa-7cfq-22r6-qp73
description: Docker Engine and Moby incorrectly validate registry hostnames using any-match DNS logic, which can be exploited to disable certificate verification and force HTTP fallback.
date: "2026-12-22T02:39:39Z"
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
vendors:
  - Docker
  - Moby
products:
  - Docker Engine
  - go/github.com/docker/docker
  - Moby
product_versions:
  - product: Docker Engine
    range: < 29.8.2
  - product: go/github.com/docker/docker
    range: <= 28.5.2
  - product: Moby
    range: < v2.0.0-beta.25
cves:
  - id: CVE-2026-92543
    epss: 0.00087
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-92543
  - https://github.com/advisories/GHSA-7cfq-22r6-qp73
---

## Overview
Docker Engine and Moby are vulnerable to a registry configuration bypass (CVE-2026-92543) caused by incorrect hostname validation in `loadInsecureRegistries()`. The function uses `isCIDRMatch` to check if any resolved IP address of a registry hostname matches the default insecure CIDR ranges `127.0.0.0/8` or `::1/128`. If a DNS response contains both a loopback address and a malicious non-loopback address, the Docker daemon incorrectly treats the registry as insecure, leading to disabled certificate verification and potential HTTP fallback.

## Impact
An attacker can trigger the disclosure of registry credentials sent via the `X-Registry-Auth` header or perform image substitution by providing an attacker-controlled manifest and layers, replacing legitimate images with malicious ones.

## Recommendation
- Upgrade Docker Engine to 29.8.2 or later.
- Upgrade Moby (github.com/moby/moby/v2) to v2.0.0-beta.25 or later.
- If immediate upgrades are not possible, ensure that registry hostnames resolve only to trusted, non-loopback IP addresses. Administrators can use a trusted DNS configuration or a local hosts-file entry to pin the registry hostname to its expected address.
- Restrict outbound network access from the Docker daemon to known, trusted registry endpoints.
- Reference images by digest rather than mutable tags to mitigate image substitution risks; note that this does not prevent the disclosure of registry credentials.
