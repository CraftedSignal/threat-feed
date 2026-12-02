---
brief_id: brief-2026-12-02-node-tar-newline-injection-ghsa-mpg7-vg3p-wc3m
event_id: brief-2026-12-02-node-tar-newline-injection-ghsa-mpg7-vg3p-wc3m
revision: 1
activity_at: "2026-12-02T05:28:04Z"
title: 'node-tar: PAX extended-header newline injection (CVE-2026-140238)'
slug: 2026-12-node-tar-newline-injection-ghsa-mpg7-vg3p-wc3m
description: The node-tar library improperly parses PAX extended-header records by treating newlines as record boundaries, enabling arbitrary attribute forgery.
date: "2026-12-02T05:28:04Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:isaacs:node-tar:*:*:*:*:*:node.js:*:*
has_poc: true
tags:
  - attack.execution
  - attack.persistence
vendors:
  - isaacs
products:
  - node-tar
cves:
  - id: CVE-2026-140238
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-140238
  - https://github.com/advisories/GHSA-mpg7-vg3p-wc3m
---

## Overview
node-tar is a tar archive manipulation library for Node.js. The library fails to enforce PAX extended-header record framing by byte length, instead reinterpreting newlines embedded in PAX values as record boundaries. This allows for the forgery of arbitrary PAX attributes, including 'path' and 'linkpath'.

## Attack Chain
An attacker controls part of the archived material to embed a newline and a forged PAX record. During extraction, the library incorrectly parses the header, overriding original attributes. On Windows, if processed by npm with strip:1, this can lead to the overwrite of a package.json file, facilitating the execution of an injected postinstall script.

## Impact
Direct use of node-tar without strip can overwrite paths within the extraction target. On Windows, in combination with npm (strip:1), this can lead to arbitrary code execution during package installation. POSIX npm processing with strip:1 is not affected by this execution chain.

## Recommendation
Upgrade to node-tar 8.0.0 or later.
