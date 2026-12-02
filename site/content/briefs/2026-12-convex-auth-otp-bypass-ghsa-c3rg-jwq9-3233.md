---
brief_id: brief-2026-12-02-convex-auth-otp-bypass-ghsa-c3rg-jwq9-3233
event_id: brief-2026-12-02-convex-auth-otp-bypass-ghsa-c3rg-jwq9-3233
revision: 1
activity_at: "2026-12-02T21:51:32Z"
title: 'Convex Auth: Verification code brute-force (CVE-2026-141544)'
slug: 2026-12-convex-auth-otp-bypass-ghsa-c3rg-jwq9-3233
description: A missing rate-limiting flaw in the @convex-dev/auth package allows unauthenticated attackers to brute-force OTP verification codes, potentially enabling unauthorized account access.
date: "2026-12-02T21:51:32Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - CVE-2026-141544
  - vulnerability
vendors:
  - Convex
products:
  - '@convex-dev/auth'
product_versions:
  - product: '@convex-dev/auth'
    range: < 0.0.95
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110.001
    technique_name: Password Guessing
    evidence: Apps using an Email or Phone OTP provider could allow an unauthenticated caller unlimited attempts at guessing a verification code.
    confidence_band: high
cves:
  - id: CVE-2026-141544
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-c3rg-jwq9-3233
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify anomalous volumes of verification requests or authentication attempts originating from a single source IP or user identifier targeting the Email/Phone OTP authentication endpoint.
      technique_id: T1110.001
      data_needed:
        - Web server access logs
        - Application authentication logs
        - Network traffic logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Apps using an Email or Phone OTP provider could allow an unauthenticated caller unlimited attempts at guessing a verification code.
  mitigation_plan:
    - priority: immediate
      action: Upgrade @convex-dev/auth to version 0.0.95 or later
      owner: Application Security / Development
      evidence: Upgrading to v0.0.95 closes the attack vector with no further changes required.
    - priority: short_term
      action: Configure OTP providers to use at least 8-digit codes as a compensating control
      owner: Development
      evidence: If unable to patch, ensuring generateVerificationToken returns a minimum 8 digit code greatly reduces risk.
  gaps:
    - No direct log-based detection rules can be provided without knowledge of how specific implementations log authentication attempts.
---

## Overview

The @convex-dev/auth package for npm is vulnerable to a sign-in rate-limiting bypass. The issue allows unauthenticated callers to perform unlimited attempts at guessing verification codes used in Email or Phone OTP providers. The risk is significantly higher for providers that generate short numeric codes (fewer than 8 digits), which may be successfully brute-forced within their active lifetime.

## Impact

Successful exploitation allows unauthenticated attackers to guess OTP verification codes, potentially leading to unauthorized account access. The degree of exposure is dependent on the configuration of the verification code length provided by the user's chosen OTP provider.

## Recommendation

- Update the @convex-dev/auth package to version 0.0.95 or later to apply the necessary rate-limiting controls.
- If patching is not immediately possible, modify the `generateVerificationToken` implementation to ensure that it returns a minimum 8-digit verification code to increase the complexity of brute-force attempts.
