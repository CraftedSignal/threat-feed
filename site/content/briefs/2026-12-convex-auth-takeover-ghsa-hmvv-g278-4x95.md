---
brief_id: brief-2026-12-12-convex-auth-takeover-ghsa-hmvv-g278-4x95
event_id: brief-2026-12-12-convex-auth-takeover-ghsa-hmvv-g278-4x95
revision: 2
activity_at: "2026-12-15T11:58:57Z"
revision_history:
  - revision: 2
    at: "2026-12-15T11:58:57Z"
    checksum: sha256:93fca245615abb638b72a94fdff55cdbdc15a94b94cae845b313eef79d5753f1
    summary: added coverage for @convex-dev/auth (< 0.0.99)
    changed_fields:
      - action_plan
      - affected_products
      - lastmod
      - references
      - ttps
      - updates
    source_urls:
      - https://github.com/advisories/GHSA-8294-qrgq-r2pw
title: 'Convex @convex-dev/auth: Authentication verification code brute force vulnerability'
slug: 2026-12-convex-auth-takeover-ghsa-hmvv-g278-4x95
description: The @convex-dev/auth library contains a critical vulnerability that allows unauthenticated attackers to perform account takeovers via brute-force attacks on email and phone verification codes.
date: "2026-12-12T01:07:11Z"
lastmod: "2026-12-15T11:58:29Z"
type: threat
types:
  - threat
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: All facts derived from source advisory.
has_poc: true
vendors:
  - Convex
products:
  - '@convex-dev/auth'
product_versions:
  - product: '@convex-dev/auth'
    range: < 0.0.99
  - product: '@convex-dev/auth'
    range: '>= 0.0.25, < 0.0.98'
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110.001
    technique_name: Password Guessing
    evidence: An unauthenticated attacker can sign in as another user of the application by performing a brute-force attack.
    confidence_band: high
references:
  - https://github.com/advisories/GHSA-hmvv-g278-4x95
  - https://pwn.watch/i/convex-auth-verification-code-account-takeover-ghsa-hmvv-g278-4x95
  - https://github.com/convex/convex-auth/security/advisories/GHSA-hmvv-g278-4x95
  - https://github.com/advisories/GHSA-8294-qrgq-r2pw
action_plan:
  priority: immediate_escalation
  owners:
    - Application Development Team
    - Security Operations
  immediate_actions:
    - action: Upgrade @convex-dev/auth to 0.0.98 or later in all active projects.
      owner: Application Development Team
      evidence: Upgrade to @convex-dev/auth@0.0.98 or later and redeploy.
    - action: Upgrade to @convex-dev/auth version 0.0.99 or later.
      due: immediate
  hunt_leads:
    - lead: Monitor application sign-in logs and Convex function call volume for unusual spikes in auth:signIn activity.
      technique_id: T1110.001
      data_needed:
        - Application Authentication Logs
        - Convex Function Call Logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Exploiting it requires a brute-force attack, which produces a large number of calls to the auth:signIn action and of failed sign-in attempts.
    - lead: Monitor application logs for unusual spikes in auth:signIn calls to detect potential brute-force attempts.
      technique_id: T1110.001
      data_needed:
        - Application telemetry
        - Function call logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Exploiting it requires a large number of calls to the auth:signIn action. If your deployment's function call volume shows no unusual spike of auth:signIn calls, it is unlikely that it was exploited.
updates:
  - at: "2026-12-15T11:58:29Z"
    level: L1
    summary: added coverage for @convex-dev/auth (< 0.0.99)
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-8294-qrgq-r2pw
---

## Overview

@convex-dev/auth versions 0.0.25 through 0.0.96 are vulnerable to an authentication weakness that allows attackers to perform account takeovers. By brute-forcing verification codes used in OTP sign-in, email verification, or password reset flows, an unauthenticated attacker can impersonate other users. The vulnerability affects applications using these verification methods with the specified versions of the library. There is no evidence of exploitation in the wild at this time.

## Impact

Successful exploitation results in full account takeover. Attackers gain the ability to read and modify any data the victim user can access within the application. The vulnerability is present regardless of whether the Convex deployment is cloud, self-hosted, or local, as the vulnerable code executes within the application's own Convex environment.

## Recommendation

Upgrade the `@convex-dev/auth` dependency to version 0.0.98 or later immediately. This version contains the necessary fix for the identified vulnerability. Note that version 0.0.97 was released without build output and cannot be installed; therefore, 0.0.98 is the required remediation. This update contains no breaking changes.
