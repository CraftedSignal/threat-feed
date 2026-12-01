---
brief_id: brief-2026-12-01-symfony-scopinghttpclient-leak-ghsa-gq53-v8w2-gjhj
event_id: brief-2026-12-01-symfony-scopinghttpclient-leak-ghsa-gq53-v8w2-gjhj
revision: 1
activity_at: "2026-12-01T23:30:05Z"
title: Symfony ScopingHttpClient credential disclosure (CVE-2026-121971)
slug: 2026-12-symfony-scopinghttpclient-leak-ghsa-gq53-v8w2-gjhj
description: The ScopingHttpClient component improperly merges authentication credentials when resolving relative network-path references, allowing potential credential leakage to attacker-controlled origins.
date: "2026-12-01T23:30:05Z"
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
vendors:
  - Symfony
products:
  - symfony/http-client (< 5.4.56, >= 6.0.0 < 6.4.50, >= 7.0.0 < 7.4.23, >= 8.0.0 < 8.1.11)
  - symfony/symfony (< 5.4.56, >= 6.0.0 < 6.4.50, >= 7.0.0 < 7.4.23, >= 8.0.0 < 8.1.11)
cves:
  - id: CVE-2026-121971
    epss: 0.00312
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-gq53-v8w2-gjhj
  - https://cveawg.mitre.org/api/cve/CVE-2026-121971
  - https://github.com/symfony/symfony/commit/64c34e85bd03b3f8a735d8e1af393659dda91d7c
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade affected symfony/http-client and symfony/symfony packages to the specified patch versions for each release branch.
      evidence: Patches are available for the 5.4, 6.4, 7.4, 8.1, and 8.2 branches.
  gaps:
    - Telemetry specifically tracking outgoing HTTP requests containing unexpected credentials in headers is not available at the library level.
---

## Overview
The Symfony ScopingHttpClient component is vulnerable to a credential disclosure issue (CVE-2026-121971). When configured with a base_uri and authentication credentials (such as auth_bearer or auth_basic), the component incorrectly merges these credentials into a request before fully resolving the target URL's authority. This allows a network-path reference (e.g., //evil.example/steal) provided via user input or untrusted API responses to be directed to an external host while retaining the default scope's credentials. This behavior does not occur when an absolute URL (e.g., https://evil.example/steal) is provided, as the client correctly identifies the origin mismatch.

## Impact
Successful exploitation allows an attacker to intercept sensitive credentials configured for an internal service or API when the application logic allows user-controlled input to define part of an HTTP request URL. This can lead to unauthorized access to downstream services or further compromise of authenticated sessions.

## Recommendation
Upgrade the affected symfony/http-client and symfony/symfony packages to the fixed versions identified below:
- Upgrade to 5.4.56 or later for the 5.4 branch.
- Upgrade to 6.4.50 or later for the 6.4 branch.
- Upgrade to 7.4.23 or later for the 7.4 branch.
- Upgrade to 8.1.11 or later for the 8.1 branch.

Teams should identify all instances where ScopingHttpClient::forBaseUri or framework.http_client.scoped_clients are utilized, specifically where external user input is permitted to influence the destination URL.
