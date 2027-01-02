---
brief_id: brief-2027-01-02-protobufjs-vulnerabilities
event_id: brief-2027-01-02-protobufjs-vulnerabilities
revision: 1
activity_at: "2027-01-02T03:17:29Z"
title: 'protobuf.js: Multiple Vulnerabilities (CVE-2026-44289, CVE-2026-44290, CVE-2026-44291, CVE-2026-44292, CVE-2026-44294, CVE-2026-44295)'
slug: 2027-01-protobufjs-vulnerabilities
description: Multiple vulnerabilities (CVE-2026-44289, CVE-2026-44290, CVE-2026-44291, CVE-2026-44292, CVE-2026-44294, and CVE-2026-44295) affect protobuf.js and protobufjs-cli, allowing recursion limits to be bypassed, prototype pollution, and unsafe code generation.
date: "2027-01-02T03:17:29Z"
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
qa_status:
  verdict: pass
  validation_status: Checked against CVE primary disclosures.
cpes:
  - cpe:2.3:a:protobufjs_project:protobufjs-cli:*:*:*:*:*:node.js:*:*
  - cpe:2.3:a:protobufjs_project:protobufjs:*:*:*:*:*:node.js:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-HORKIMHAB-CVE-2026-442_&utm_source=rss&utm_medium=rss
tags:
  - vulnerability
  - protobuf
  - javascript
  - prototype-pollution
  - denial-of-service
products:
  - protobuf.js
  - protobufjs-cli
product_versions:
  - product: protobuf.js
    range: < 7.5.6, >= 8.0.0, < 8.0.2
  - product: protobufjs-cli
    range: < 1.2.1, >= 2.0.0, < 2.0.2
cves:
  - id: CVE-2026-44289
    cvss: 7.5
    epss: 0.00669
    kev_status: "false"
  - id: CVE-2026-44290
    cvss: 7.5
    epss: 0.00396
    kev_status: "false"
  - id: CVE-2026-44291
    cvss: 8.1
    epss: 0.0059
    kev_status: "false"
  - id: CVE-2026-44292
    cvss: 5.3
    epss: 0.0028
    kev_status: "false"
  - id: CVE-2026-44294
    cvss: 5.3
    epss: 0.00458
    kev_status: "false"
  - id: CVE-2026-44295
    cvss: 8.7
    epss: 0.00411
    kev_status: "false"
references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-HORKIMHAB-CVE-2026-442_&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-44289
  - https://cveawg.mitre.org/api/cve/CVE-2026-44290
  - https://cveawg.mitre.org/api/cve/CVE-2026-44291
  - https://cveawg.mitre.org/api/cve/CVE-2026-44292
  - https://cveawg.mitre.org/api/cve/CVE-2026-44294
  - https://cveawg.mitre.org/api/cve/CVE-2026-44295
  - https://thehackernews.com/2026/06/six-proto6-vulnerabilities-in.html
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Development
  mitigation_plan:
    - priority: immediate
      action: Upgrade protobuf.js to version 7.5.6 or 8.0.2 or later.
      owner: IT Operations
      addresses: CVE-2026-44289, CVE-2026-44290, CVE-2026-44291, CVE-2026-44292, CVE-2026-44294
      evidence: Vulnerability fixed in 7.5.6 and 8.0.2.
    - priority: immediate
      action: Upgrade protobufjs-cli to version 1.2.1 or 2.0.2 or later.
      owner: IT Operations
      addresses: CVE-2026-44295
      evidence: Vulnerability fixed in 1.2.1 and 2.0.2.
---

## Overview

Six vulnerabilities (CVE-2026-44289, CVE-2026-44290, CVE-2026-44291, CVE-2026-44292, CVE-2026-44294, and CVE-2026-44295) have been identified affecting protobuf.js and protobufjs-cli. 

- **CVE-2026-44289**: Protobufjs could recurse without a depth limit while decoding nested protobuf data in versions prior to 7.5.6 and 8.0.2, allowing crafted payloads to exhaust the JavaScript call stack.
- **CVE-2026-44290**: Protobufjs allowed certain schema option paths to traverse through inherited object properties prior to 7.5.6 and 8.0.2, allowing crafted descriptors to write to properties on global JavaScript constructors.
- **CVE-2026-44291**: Protobufjs used plain objects with inherited prototypes for internal type lookup tables prior to 7.5.6 and 8.0.2, causing polluted prototypes to resolve attacker-controlled inherited properties as valid protobuf type information.
- **CVE-2026-44292**: Generated message constructors copied enumerable properties from provided properties objects without filtering the __proto__ key prior to 7.5.6 and 8.0.2.
- **CVE-2026-44294**: Certain control characters in field names were not escaped before being embedded into generated function bodies prior to 7.5.6 and 8.0.2, causing compilation or conversion failures.
- **CVE-2026-44295**: Protobufjs-cli static code generation could emit unsafe JavaScript identifiers derived from schema-controlled names in versions prior to 1.2.1 and 2.0.2.

## Recommendation

- Upgrade protobuf.js to version 7.5.6 or 8.0.2 or later to address CVE-2026-44289, CVE-2026-44290, CVE-2026-44291, CVE-2026-44292, and CVE-2026-44294.
- Upgrade protobufjs-cli to version 1.2.1 or 2.0.2 or later to address CVE-2026-44295.
