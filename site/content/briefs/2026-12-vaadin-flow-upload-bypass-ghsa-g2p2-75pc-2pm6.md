---
brief_id: brief-2026-12-22-vaadin-flow-upload-bypass-ghsa-g2p2-75pc-2pm6
event_id: brief-2026-12-22-vaadin-flow-upload-bypass-ghsa-g2p2-75pc-2pm6
revision: 1
activity_at: "2026-12-22T02:38:53Z"
title: 'Vaadin Flow: Improper upload limit enforcement (CVE-2026-149638)'
slug: 2026-12-vaadin-flow-upload-bypass-ghsa-g2p2-75pc-2pm6
description: Vaadin Flow applications fail to enforce configured upload limits for raw request body uploads, allowing denial-of-service via resource exhaustion.
date: "2026-12-22T02:38:53Z"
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
vendors:
  - Vaadin
products:
  - flow-server
  - vaadin
  - vaadin-core
product_versions:
  - product: vaadin
    range: '>= 10.0.22, <= 10.0.26'
  - product: vaadin
    range: '>= 14.10.0, <= 14.10.12'
  - product: vaadin
    range: '>= 14.11.0, <= 14.11.14'
  - product: vaadin
    range: '>= 14.12.0, <= 14.12.8'
  - product: vaadin
    range: '>= 14.13.0, <= 14.13.2'
  - product: vaadin
    range: '>= 14.14.0, < 14.14.12'
  - product: vaadin
    range: '>= 14.9.7, <= 14.9.8'
  - product: vaadin
    range: '>= 22.1.0, <= 22.1.6'
  - product: vaadin
    range: '>= 22.2.0, <= 22.2.2'
  - product: vaadin
    range: '>= 23.3.8, <= 23.3.35'
  - product: vaadin
    range: '>= 23.4.0, <= 23.4.2'
  - product: vaadin
    range: '>= 23.5.0, <= 23.5.18'
  - product: vaadin
    range: '>= 23.6.0, < 23.6.22'
  - product: vaadin
    range: '>= 24.0.0, <= 24.0.15'
  - product: vaadin
    range: '>= 24.1.0, <= 24.1.18'
  - product: vaadin
    range: '>= 24.10.0, < 24.10.16'
  - product: vaadin
    range: '>= 24.2.0, <= 24.2.13'
  - product: vaadin
    range: '>= 24.3.0, <= 24.3.21'
  - product: vaadin
    range: '>= 24.4.0, < 24.4.31'
  - product: vaadin
    range: '>= 24.5.0, <= 24.5.15'
  - product: vaadin
    range: '>= 24.6.0, <= 24.6.13'
  - product: vaadin
    range: '>= 24.7.0, < 24.7.22'
  - product: vaadin
    range: '>= 24.8.0, <= 24.8.17'
  - product: vaadin
    range: '>= 24.9.0, < 24.9.28'
  - product: vaadin
    range: '>= 25.0.0, <= 25.0.13'
  - product: vaadin
    range: '>= 25.1.0, <= 25.1.13'
  - product: vaadin
    range: '>= 25.2.0, <= 25.2.14'
  - product: vaadin
    range: '>= 25.3.0, < 25.3.10'
  - product: vaadin
    range: '>= 25.4.0-alpha1, < 25.4.0-rc5'
  - product: vaadin-core
    range: '>= 10.0.22, <= 10.0.26'
  - product: vaadin-core
    range: '>= 14.10.0, <= 14.10.12'
  - product: vaadin-core
    range: '>= 14.11.0, <= 14.11.14'
  - product: vaadin-core
    range: '>= 14.12.0, <= 14.12.8'
  - product: vaadin-core
    range: '>= 14.13.0, <= 14.13.2'
  - product: vaadin-core
    range: '>= 14.14.0, < 14.14.12'
  - product: vaadin-core
    range: '>= 14.9.7, <= 14.9.8'
  - product: vaadin-core
    range: '>= 22.1.0, <= 22.1.6'
  - product: vaadin-core
    range: '>= 22.2.0, <= 22.2.2'
  - product: vaadin-core
    range: '>= 23.3.8, <= 23.3.35'
  - product: vaadin-core
    range: '>= 23.4.0, <= 23.4.2'
  - product: vaadin-core
    range: '>= 23.5.0, <= 23.5.18'
  - product: vaadin-core
    range: '>= 23.6.0, < 23.6.22'
  - product: vaadin-core
    range: '>= 24.0.0, <= 24.0.15'
  - product: vaadin-core
    range: '>= 24.1.0, <= 24.1.18'
  - product: vaadin-core
    range: '>= 24.10.0, < 24.10.16'
  - product: vaadin-core
    range: '>= 24.2.0, <= 24.2.13'
  - product: vaadin-core
    range: '>= 24.3.0, <= 24.3.21'
  - product: vaadin-core
    range: '>= 24.4.0, < 24.4.31'
  - product: vaadin-core
    range: '>= 24.5.0, <= 24.5.15'
  - product: vaadin-core
    range: '>= 24.6.0, <= 24.6.13'
  - product: vaadin-core
    range: '>= 24.7.0, < 24.7.22'
  - product: vaadin-core
    range: '>= 24.8.0, <= 24.8.17'
  - product: vaadin-core
    range: '>= 24.9.0, < 24.9.28'
  - product: vaadin-core
    range: '>= 25.0.0, <= 25.0.13'
  - product: vaadin-core
    range: '>= 25.1.0, <= 25.1.13'
  - product: vaadin-core
    range: '>= 25.2.0, <= 25.2.14'
  - product: vaadin-core
    range: '>= 25.3.0, < 25.3.10'
  - product: vaadin-core
    range: '>= 25.4.0-alpha1, < 25.4.0-rc5'
cves:
  - id: CVE-2026-149638
    epss: 0.01203
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-g2p2-75pc-2pm6
  - https://cveawg.mitre.org/api/cve/CVE-2026-149638
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor for unusually high volumes of raw POST requests to paths associated with upload handlers, as raw body uploads bypass standard multipart limits.
      data_needed:
        - webserver_access_logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A user who can reach a view containing an upload can send a body of any size, which exhausts memory or disk, and several concurrent requests are enough to make the server unavailable.
---

## Overview

Vaadin Flow applications fail to enforce configured file size, request size, and file count limits when processing uploads as raw request bodies. These security limits are only applied to `multipart/form-data` requests. Since Vaadin 25.0, the Upload component sends raw request bodies by default, making the application inherently more susceptible to this flaw compared to earlier versions where a crafted request was required.

## Impact

Unauthenticated attackers can send multiple large, concurrent raw upload requests to any view containing an Upload component. This behavior leads to exhaustion of server memory or disk space, causing a denial-of-service (DoS) condition. Only applications that have configured upload limits are affected; those without such configurations are not vulnerable.

## Recommendation

- Update to the relevant patched version listed in the advisory. Users of unsupported versions should upgrade to the latest release of the same major version if available, or transition to a supported version in a newer release line.
- Implement request body size limits at the reverse proxy level, for example using `client_max_body_size` in nginx.
- Use a servlet filter to reject or cap large request bodies, as standard container or framework multipart settings typically do not apply to raw request bodies.

## References

- https://github.com/advisories/GHSA-g2p2-75pc-2pm6
- https://cveawg.mitre.org/api/cve/CVE-2026-149638
