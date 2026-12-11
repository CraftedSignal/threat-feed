---
brief_id: brief-2026-12-02-node-tar-dos-ghsa-7c32-79xj-j3jp
event_id: brief-2026-12-02-node-tar-dos-ghsa-7c32-79xj-j3jp
revision: 1
activity_at: "2026-12-02T05:28:22Z"
title: 'node-tar: Denial of service through path-reservation memory and CPU exhaustion (CVE-2026-140240)'
slug: 2026-12-node-tar-dos-ghsa-7c32-79xj-j3jp
description: The node-tar library is vulnerable to denial-of-service attacks due to insufficient constraints on path-reservation bookkeeping and memoization during archive extraction.
date: "2026-12-02T05:28:22Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:isaacs:node-tar:*:*:*:*:*:node.js:*:*
has_poc: true
tags:
  - denial-of-service
vendors:
  - isaacs
products:
  - node-tar
cves:
  - id: CVE-2026-140240
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-7c32-79xj-j3jp
  - https://cveawg.mitre.org/api/cve/CVE-2026-140240
---

## Overview
node-tar is a tar archive manipulation library for Node.js. Versions prior to 8.0.2 are vulnerable to denial-of-service through memory or CPU exhaustion. The issue stems from path bookkeeping practices where Asynchronous PathReservations perform excessive work for unbounded linkpath depth and long path components, retain completed reservation state, and store long names in the normalizeUnicode cache without byte-level bounding. Additionally, filesFilter memoizes path prefixes using unbounded memory growth. These vulnerabilities are triggered when using the default asynchronous API to extract untrusted archives.

## Attack Chain
An attacker provides a specially crafted archive containing deep linkpaths or long path components. When processed by the library's asynchronous extraction API, the internal path-reservation logic performs recursive or quadratic computations (VULN-002, VULN-023) or accumulates excessive data in memory-resident caches (VULN-009, VULN-012, VULN-024).

## Impact
Successful exploitation leads to resource exhaustion (memory or CPU), causing the Node.js process to crash. While small archives can trigger crashes via linkpath depth or long path components, other mechanisms raise memory usage during large extractions.

## Recommendation
Upgrade the node-tar package to version 8.0.2 or later.
