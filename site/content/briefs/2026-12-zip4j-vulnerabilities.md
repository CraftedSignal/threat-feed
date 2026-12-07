---
brief_id: brief-2026-12-07-zip4j-vulnerabilities
event_id: brief-2026-12-07-zip4j-vulnerabilities
revision: 1
activity_at: "2026-12-07T17:43:14Z"
title: 'zip4j: Multiple security vulnerabilities in archive parsing and extraction'
slug: 2026-12-zip4j-vulnerabilities
description: A security assessment of the zip4j library identified seven vulnerabilities in archive parsing and extraction, including path traversal (CWE-22) and memory exhaustion (CWE-770) risks.
date: "2026-12-07T17:43:14Z"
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
  verdict: pass_with_fixes
  validation_status: Awaiting vendor release of patched versions to refine remediation
vendors:
  - zip4j
products:
  - zip4j
references:
  - https://seclists.org/oss-sec/2026/q4/1023
action_plan:
  priority: elevated
  owners:
    - Security Operations
    - Software Development
  immediate_actions:
    - action: Inventory applications utilizing zip4j in your CI/CD and production environments
      owner: Security Operations
      due: 48h
      evidence: Source identifies library-specific vulnerabilities during security assessment
  enrichment_needed:
    - item: Affected/fixed version mapping
      owner: CTI
      reason: Source does not provide a list of version numbers affected by the seven vulnerabilities
      evidence: Source mentions patches are attached but does not link to version metadata
  hunt_leads:
    - lead: Monitor applications for unusual process crashes or memory growth when processing user-supplied ZIP files
      data_needed:
        - Application performance monitoring logs
        - System memory usage metrics
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source highlights CWE-770 (unbounded allocation) as a key finding
  mitigation_plan:
    - priority: short_term
      action: Update zip4j dependency to the patched version as soon as it is released
      owner: Software Development
      addresses: zip4j
---

## Overview
A security assessment of the zip4j library has identified seven distinct vulnerabilities within the library's archive-parsing and extraction logic. The researchers confirmed multiple issues including path traversal (CWE-22/CWE-59) via symbolic link manipulation, which allows for arbitrary file writes outside the intended extraction root, and memory exhaustion (CWE-770) scenarios triggered by malicious ZIP64 headers and symlink entries that cause unbounded memory allocation. The original disclosure includes patches for these issues.

## Impact
Exploitation of the identified vulnerabilities can lead to arbitrary file writes on the host system or denial-of-service conditions through memory exhaustion. The severity varies based on the library's implementation in downstream applications.

## Recommendation
- Inventory all applications in your environment that utilize the zip4j library.
- Review the security disclosure from the zip4j maintainers or the oss-security mailing list to access the provided patches.
- Prioritize updating applications using zip4j to versions that incorporate these patches once the specific fixed version is identified in the project's tracking system.
- Monitor for anomalous file system activity or high memory consumption originating from applications that handle untrusted ZIP archives.
