---
brief_id: brief-2026-12-11-sudo-dos
event_id: brief-2026-12-11-sudo-dos
revision: 1
activity_at: "2026-12-11T13:02:49Z"
title: 'Sudo: Denial of Service vulnerability'
slug: 2026-12-sudo-dos
description: A vulnerability in the sudo utility allows a remote, anonymous attacker to perform a Denial of Service attack.
date: "2026-12-11T13:02:49Z"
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
products:
  - sudo
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5221
action_plan:
  mitigation_plan:
    - action: Monitor vendor release notes for security updates.
      addresses: Sudo DoS vulnerability
      evidence: The source identifies the vulnerability as currently unpatched.
---

## Overview

The German Federal Office for Information Security (BSI) has reported a vulnerability in the sudo utility that allows a remote, anonymous attacker to conduct a Denial of Service (DoS) attack. The vulnerability is currently categorized as unpatched.

## Impact

Successful exploitation of this vulnerability results in a Denial of Service condition, potentially impacting system availability.

## Recommendation

Monitor security advisories for patches addressing this issue. No specific fixed release is currently provided by the source.
