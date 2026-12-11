---
brief_id: brief-2026-12-08-phonenumbers-panic-ghsa-374v-j3m9-frpm
event_id: brief-2026-12-08-phonenumbers-panic-ghsa-374v-j3m9-frpm
revision: 1
activity_at: "2026-12-08T03:46:57Z"
title: 'phonenumbers: Denial of service via crafted RFC3966 input (CVE-2026-81193)'
slug: 2026-12-phonenumbers-panic-ghsa-374v-j3m9-frpm
description: The phonenumbers Go library is susceptible to a process-terminating panic when processing malicious RFC3966 strings containing specific parameter orderings.
date: "2026-12-08T03:46:57Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
vendors:
  - nyaruka
products:
  - phonenumbers
  - phonenumbers/v2
product_versions:
  - product: phonenumbers
    range: <= 1.8.0
  - product: phonenumbers/v2
    range: '>= 2.0.0, < 2.0.4'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A remote, unauthenticated attacker can send a single short string to crash the handling goroutine; if the call site is not wrapped in a recover() ... the entire process terminates.
cves:
  - id: CVE-2026-81193
    cvss: 7.5
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-374v-j3m9-frpm
  - https://cveawg.mitre.org/api/cve/CVE-2026-81193
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify services in the environment that utilize the nyaruka/phonenumbers library and process external user input.
      data_needed:
        - Source code repository dependency scans
        - Software Bill of Materials (SBOM) data
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Any application that calls phonenumbers.Parse() ... on attacker-controlled string input is affected.
  mitigation_plan:
    - priority: immediate
      action: Wrap all calls to phonenumbers.Parse() in a panic recovery block to ensure application availability.
      evidence: If the call site is not wrapped in a recover() (e.g. a bare goroutine, gRPC handler without recovery interceptor, or CLI), the entire process terminates.
---

## Overview

The phonenumbers Go library contains a denial-of-service vulnerability (CVE-2026-81193) in the `buildNationalNumberForParsing` function. The vulnerability arises from an out-of-bounds slice operation when processing specially crafted RFC3966-compliant input strings. Specifically, if an input string contains the literal `tel:` marker after the `;phone-context=` parameter, the library fails to validate the relative order of these markers. The function incorrectly attempts to slice the input string using an invalid range (start index greater than end index), triggering a runtime panic that terminates the processing goroutine.

## Impact

A remote, unauthenticated attacker can crash the handling goroutine or the entire process by sending a single, short (approximately 25-byte) crafted string. This vulnerability impacts any application using the library for input parsing (e.g., via `Parse`, `ParseAndKeepRawInput`, `ParseToNumber`, or `IsNumberMatchWithOneRawInput`) if the calling code lacks a `recover()` mechanism. No confidentiality or integrity impact occurs; the issue is strictly a denial of service.

## Recommendation

- Update `github.com/nyaruka/phonenumbers` to a version containing the fix for CVE-2026-81193 once available, as the current primary advisory does not state a fixed version.
- Audit all code paths that utilize `phonenumbers.Parse()` or its related API functions with untrusted input.
- Ensure that all high-level handlers or concurrent goroutines calling the library are wrapped with a `recover()` statement to prevent service-wide process termination during a panic.
