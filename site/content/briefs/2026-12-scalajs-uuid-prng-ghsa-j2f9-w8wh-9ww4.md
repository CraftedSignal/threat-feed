---
brief_id: brief-2026-12-31-scalajs-uuid-prng-ghsa-j2f9-w8wh-9ww4
event_id: brief-2026-12-31-scalajs-uuid-prng-ghsa-j2f9-w8wh-9ww4
revision: 2
activity_at: "2026-12-31T18:38:14Z"
revision_history:
  - revision: 2
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:ad8a46279a3c140d40f5aeea8cb567efc1de36994d66bfa05c0808684e0f1352
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Scala.js: Insecure PRNG in java.util.UUID.randomUUID() (CVE-2022-28355)'
slug: 2026-12-scalajs-uuid-prng-ghsa-j2f9-w8wh-9ww4
description: Scala.js versions prior to 1.10.0 use an insecure pseudo-random number generator for java.util.UUID.randomUUID(), allowing for prediction of generated UUIDs and potential collisions.
date: "2026-12-31T18:38:14Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  likelihood: likely
cpes:
  - cpe:2.3:a:scala-js:scalajs-library:*:*:*:*:*:*:*:*
vendors:
  - Scala.js
products:
  - scalajs-library_2.11
  - scalajs-library_2.12
  - scalajs-library_2.13
cves:
  - id: CVE-2022-28355
    epss: 0.01431
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-j2f9-w8wh-9ww4
  - https://cveawg.mitre.org/api/cve/CVE-2022-28355
  - https://github.com/scala-js/scala-js/issues/4657
---

## Overview
Scala.js versions prior to 1.10.0 implement java.util.UUID.randomUUID() using a pseudo-random number generator with only 48 bits of internal state. This vulnerability (CVE-2022-28355) allows for the prediction of future UUIDs based on the observation of previously generated ones. The 48-bit state limit also creates a risk of collisions between generated UUIDs.

## Impact
Attackers can predict future UUIDs after observing previous outputs, with observation of a single generated UUID potentially being sufficient. Impact varies based on how an application uses the generated UUIDs. If an application utilizes these identifiers for security-sensitive operations where prediction poses a risk, the application is affected.

## Recommendation
Upgrade to Scala.js v1.10.0 or later. Note that the v1.10.0 fix requires applications to add a dependency on `scalajs-java-securerandom` to use java.security.SecureRandom for randomUUID(); failure to add this dependency will result in linking errors. If upgrading is not possible, developers should generate UUIDs using a different method, such as `crypto.getRandomValues()` in browsers or `require("crypto").randomFillSync` in Node.js.
