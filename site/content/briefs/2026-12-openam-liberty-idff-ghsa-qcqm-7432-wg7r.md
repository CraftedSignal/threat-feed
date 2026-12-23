---
brief_id: brief-2026-12-23-openam-liberty-idff-ghsa-qcqm-7432-wg7r
event_id: brief-2026-12-23-openam-liberty-idff-ghsa-qcqm-7432-wg7r
revision: 1
activity_at: "2026-12-23T00:18:21Z"
title: 'OpenAM: Unauthenticated federation-management operations in Liberty ID-FF (CVE-2026-104878)'
slug: 2026-12-openam-liberty-idff-ghsa-qcqm-7432-wg7r
description: OpenAM's legacy Liberty ID-FF endpoints fail to authenticate federation-management requests, allowing unauthenticated attackers to manipulate user federation state and session linkages.
date: "2026-12-23T00:18:21Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:openidentityplatform:openam:*:*:*:*:*:*:*:*
vendors:
  - OpenIdentityPlatform
products:
  - OpenAM
product_versions:
  - product: OpenAM
    range: <= 16.1.2
cves:
  - id: CVE-2026-104878
    cvss: 7
    epss: 0.00257
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-qcqm-7432-wg7r
  - https://cveawg.mitre.org/api/cve/CVE-2026-104878
rules:
  - title: 'CVE-2026-104878: Detect potential unauthorized access to OpenAM Liberty ID-FF endpoints'
    description: Detects incoming HTTP requests to legacy Liberty ID-FF endpoints which may indicate exploitation attempts against unpatched OpenAM servers.
    platform: sigma
    severity: high
    tactics:
      - initial_access
    techniques:
      - T1190
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify requests to Liberty ID-FF endpoints from unexpected source IP addresses or partners.
      data_needed:
        - webserver access logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Alert on ID-FF termination, logout, registration and name-identifier-mapping requests arriving from unexpected sources, including requests that were answered with an error.
  mitigation_plan:
    - priority: immediate
      action: Disable or restrict access to /SOAPReceiver/, /ProcessTermination/, /ProcessLogout/, and /ProcessRegistration/ at the network perimeter if Liberty ID-FF is not used.
      evidence: 'Until 16.1.3 is deployed: 1. If Liberty ID-FF is not used, block external access to the ID-FF endpoints at the reverse proxy or firewall.'
    - priority: immediate
      action: Upgrade OpenAM to 16.1.3 or later.
      evidence: Fixed in OpenAM 16.1.3.
---

## Overview
OpenAM's legacy Liberty ID-FF (Liberty Alliance 1.x) federation endpoints, specifically the SOAP receiver and HTTP-Redirect binding servlets, process federation-management requests without authenticating the sender or requiring cryptographic signatures by default. This permits unauthenticated remote attackers or malicious circle-of-trust partners to influence federation data without authorization. The vulnerability is present in OpenAM versions up to and including 16.1.2 and is addressed in 16.1.3.

## Impact
An unauthenticated attacker who can reach the Liberty ID-FF endpoints and possesses a targeted user's federation handle can perform the following unauthorized actions:
- Terminate user federation linkages persistently.
- Rewrite cross-provider name-identifier mappings.
- Force the termination of user sessions across the site.
- Retrieve user pseudonyms from other providers, resulting in privacy and linkability breaches.

## Recommendation
- Upgrade to OpenAM 16.1.3 or later immediately. Note that this release disables the ID-FF SOAP endpoint by default and mandates signed requests for both SOAP and HTTP-Redirect bindings. Review the upgrade guide for certificate configuration requirements.
- If Liberty ID-FF is not in use, block external network access to the following endpoints at your edge firewall or reverse proxy: `/SOAPReceiver/*`, `/ProcessTermination/*`, `/ProcessLogout/*`, and `/ProcessRegistration/*`.
- If Liberty ID-FF remains in use prior to patching, set 'XML signing on' to 'true' (not 'optional') within the Liberty ID-FF service configuration, ensure all participating providers are configured with signing certificates, publish matching certificates in partner metadata, and restart all OpenAM servers.
- Restrict access to the listed ID-FF endpoints to trusted network addresses belonging only to established circle-of-trust partners.
