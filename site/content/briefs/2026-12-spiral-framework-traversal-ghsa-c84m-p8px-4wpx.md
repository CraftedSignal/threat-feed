---
brief_id: brief-2026-12-11-spiral-framework-traversal-ghsa-c84m-p8px-4wpx
event_id: brief-2026-12-11-spiral-framework-traversal-ghsa-c84m-p8px-4wpx
revision: 1
activity_at: "2026-12-11T00:56:09Z"
title: 'Spiral Framework: Session ID path traversal and arbitrary file write (CVE-2026-77402)'
slug: 2026-12-spiral-framework-traversal-ghsa-c84m-p8px-4wpx
description: An improper validation flaw in the Spiral Framework session component allows unauthenticated attackers to perform arbitrary file writes, potentially leading to remote code execution.
date: "2026-12-11T00:56:09Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
cpes:
  - cpe:2.3:a:spiral:framework:*:*:*:*:*:*:*:*
  - cpe:2.3:a:spiral:session:*:*:*:*:*:*:*:*
vendors:
  - Spiral
products:
  - spiral/framework
  - spiral/session
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: In the default HTTP stack, sid is passed through verbatim and excluded from cookie encryption, so an unauthenticated request can write serialized $_SESSION data and create missing parent directories.
cves:
  - id: CVE-2026-77402
    cvss: 9.8
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-c84m-p8px-4wpx
  - https://cveawg.mitre.org/api/cve/CVE-2026-77402
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify HTTP requests containing 'sid' cookies with path traversal sequences ('../') directed at the web application to detect attempts to exploit the unvalidated session ID handler.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
        - http_request_cookies
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: In the default HTTP stack, sid is passed through verbatim and excluded from cookie encryption, so an unauthenticated request can write serialized $_SESSION data and create missing parent directories.
  mitigation_plan:
    - priority: immediate
      action: Upgrade composer/spiral/framework and composer/spiral/session to version 3.13.1 or 3.17.1.
      addresses: CVE-2026-77402
      evidence: This issue is fixed in 3.13.1 and 3.17.1.
    - priority: short_term
      action: Set session.use_strict_mode=1 in the PHP configuration.
      addresses: CVE-2026-77402
      evidence: If you cannot upgrade immediately, set session.use_strict_mode=1 in PHP so the runtime refuses to adopt an externally supplied session id.
---

## Overview

The Spiral Framework session component fails to correctly validate the session ID retrieved from the `sid` cookie. The `Spiral\Session\Session::validID()` method uses a flawed comparison with `preg_match()`, which treats non-matching IDs as valid. This allows an attacker to supply session IDs containing directory traversal characters. Subsequent processing by `Spiral\Session\Handler\FileHandler::getFilename()` concatenates the unvalidated ID into a file path without containment. This vulnerability allows an unauthenticated attacker to write serialized session data to arbitrary locations on the server, potentially creating missing directories.

## Attack Chain

1. Initial Access: An unauthenticated request is sent with a crafted `sid` cookie containing path separators and parent-directory segments.
2. Validation Failure: `Spiral\Session\Session::validID()` accepts the crafted session ID due to an incorrect comparison (`!== false` against `preg_match()` results).
3. Arbitrary File Write: `Spiral\Session\Handler\FileHandler::getFilename()` constructs a file path using the unvalidated ID without containment, writing serialized `$_SESSION` data to an arbitrary location.

## Impact

Unauthenticated attackers can achieve arbitrary file writes on the server. If a target application includes user-influenced input in session data, the vulnerability can be escalated to remote code execution by overwriting or creating PHP files in web-accessible or included directories. The vulnerability also enables session fixation by allowing an attacker to force a specific session ID.

## Recommendation

- Update `composer/spiral/framework` and `composer/spiral/session` to version 3.13.1 or 3.17.1.
- If patching is not immediately possible, set `session.use_strict_mode=1` in the PHP configuration.
