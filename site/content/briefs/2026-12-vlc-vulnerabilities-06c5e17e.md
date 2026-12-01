---
brief_id: brief-2026-12-01-vlc-vulnerabilities-06c5e17e
event_id: brief-2026-12-01-vlc-vulnerabilities-06c5e17e
revision: 1
activity_at: "2026-12-01T13:08:50Z"
title: 'VideoLAN VLC: Multiple vulnerabilities'
slug: 2026-12-vlc-vulnerabilities-06c5e17e
description: VideoLAN VLC is affected by multiple vulnerabilities allowing a remote anonymous attacker to cause a denial-of-service, execute arbitrary code under the user's privileges, or disclose user information.
date: "2026-12-01T13:08:50Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Waiting for vendor security update to confirm affected version range.
vendors:
  - VideoLAN
products:
  - VLC
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4887
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  enrichment_needed:
    - item: Affected version range
      owner: CTI
      reason: The source advisory does not provide specific versions, preventing targeted patching.
      evidence: Source does not list affected versions.
  mitigation_plan:
    - priority: medium_term
      action: Monitor VideoLAN security advisories and upgrade VLC installations once a patch is released.
      owner: IT Operations
      addresses: VLC
      evidence: General advisory regarding multiple vulnerabilities.
---

## Overview

VideoLAN VLC contains multiple vulnerabilities that can be exploited by a remote, anonymous attacker. Successful exploitation may lead to a denial-of-service condition, the execution of arbitrary code with the privileges of the targeted user, or the unauthorized disclosure of user information.

## Recommendation

Monitor official security communications from VideoLAN for patch availability and version updates. As the vulnerabilities are triggered by remote interaction, ensure that users exercise caution when opening untrusted media files from external sources.
