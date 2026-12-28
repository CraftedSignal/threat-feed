---
brief_id: brief-2026-12-28-librelp-tls-auth
event_id: brief-2026-12-28-librelp-tls-auth
revision: 1
activity_at: "2026-12-28T16:01:57Z"
title: 'librelp: TLS peer name authentication vulnerability'
slug: 2026-12-librelp-tls-auth
description: librelp contains a vulnerability where a TLS certificate for an unauthorized name can be incorrectly accepted as a valid peer when name authentication mode is active.
date: "2026-12-28T16:01:57Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Information sourced from official developer advisory.
vendors:
  - rsyslog
products:
  - librelp
references:
  - https://seclists.org/oss-sec/2026/q4/1358
  - https://github.com/rsyslog/librelp/security/advisories/GHSA-8g48-c54p-7hm7
  - https://github.com/rsyslog/librelp/commit/cee80cd6b0b0b6005e50a81db348067d6863c3e9
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Audit environments for librelp installations utilizing TLS name authentication mode.
      owner: IT Operations
      due: 48h
      evidence: GHSA-8g48-c54p-7hm7
    - action: Apply the fix provided in commit cee80cd6b0b0b6005e50a81db348067d6863c3e9.
      owner: IT Operations
      due: 72h
      evidence: https://github.com/rsyslog/librelp/commit/cee80cd6b0b0b6005e50a81db348067d6863c3e9
  hunt_leads:
    - lead: Investigate TLS certificate mismatches in logs for connections involving rsyslog or librelp-dependent services.
      data_needed:
        - Network traffic logs (TLS handshake information)
        - Application-level logs showing peer authentication status
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The vulnerability allows a certificate for another name to pass as a permitted peer.
  mitigation_plan:
    - priority: immediate
      action: Update librelp to the version containing the fix for GHSA-8g48-c54p-7hm7.
      owner: IT Operations
      addresses: GHSA-8g48-c54p-7hm7
      evidence: https://github.com/rsyslog/librelp/security/advisories/GHSA-8g48-c54p-7hm7
---

## Overview

librelp contains a vulnerability (GHSA-8g48-c54p-7hm7) in its TLS peer authentication process. When configured to use name authentication mode, the library may incorrectly validate a TLS certificate belonging to an unauthorized entity as a permitted peer. This flaw potentially allows an attacker to bypass authentication checks during TLS handshakes.

## Recommendation

- Identify systems using librelp where TLS name authentication is enabled.
- Apply the upstream fix provided by the librelp project. The patch is available via commit cee80cd6b0b0b6005e50a81db348067d6863c3e9 in the official GitHub repository.
- Monitor network traffic for anomalous TLS handshake patterns between peers expected to utilize librelp for secure communication.
