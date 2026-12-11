---
brief_id: brief-2026-12-10-geoserver-jwt-privilege-escalation-ghsa-vv34-hm2r-7h59
event_id: brief-2026-12-10-geoserver-jwt-privilege-escalation-ghsa-vv34-hm2r-7h59
revision: 1
activity_at: "2026-12-10T00:40:40Z"
title: GeoServer JWT Headers Module Privilege Escalation (CVE-2026-120703)
slug: 2026-12-geoserver-jwt-privilege-escalation-ghsa-vv34-hm2r-7h59
description: The GeoServer JWT Headers community module fails to validate roles read from a separate HTTP header, allowing authenticated users to forge roles and escalate to administrator privileges.
date: "2026-12-10T00:40:40Z"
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
cpes:
  - cpe:2.3:a:geoserver:maven_org_geoserver_community_jwt_headers_gs_jwt_headers:*:*:*:*:*:*:*:*
vendors:
  - GeoServer
products:
  - maven/org.geoserver.community.jwt-headers:gs-jwt-headers
product_versions:
  - product: maven/org.geoserver.community.jwt-headers:gs-jwt-headers
    range: <= 2.27.6
  - product: maven/org.geoserver.community.jwt-headers:gs-jwt-headers
    range: '>= 2.28.0, <= 2.28.5'
  - product: maven/org.geoserver.community.jwt-headers:gs-jwt-headers
    range: '>= 3.0.0, <= 3.0.1'
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: A user with a valid low privilege identity JWT could send a forged roles header, including a role mapped to ROLE_ADMINISTRATOR, and obtain GeoServer administrator privileges.
cves:
  - id: CVE-2026-120703
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-120703
  - https://github.com/advisories/GHSA-vv34-hm2r-7h59
action_plan:
  hunt_leads:
    - lead: Identify HTTP requests containing both a JWT identity header and a distinct roles header where the roles header contains 'ROLE_ADMINISTRATOR' but the user identity associated with the JWT does not typically possess these rights.
      technique_id: T1068
      data_needed:
        - web_access_logs
        - http_request_headers
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A user with a valid low privilege identity JWT could send a forged roles header, including a role mapped to ROLE_ADMINISTRATOR, and obtain GeoServer administrator privileges.
---

## Overview
The GeoServer JWT Headers community module identifies users and roles from JWT or JSON information in request headers. An input validation flaw exists where, when configured to use separate headers for user identity and roles, the module validates the identity JWT but trusts the roles header without similar validation.

## Attack Chain
This vulnerability is exploitable under specific conditions:
- The JWT Headers community module is installed and enabled.
- The module is configured to validate the identity JWT while reading roles from a different header.
- The front-end proxy does not remove or overwrite the roles header, or the GeoServer instance is directly reachable.

Under these conditions, a user with a valid low-privilege identity JWT can supply a forged roles header (e.g., containing 'ROLE_ADMINISTRATOR') to gain administrative privileges.

## Impact
Successful exploitation allows a low-privileged user to obtain GeoServer administrator privileges, potentially compromising the instance.

## Recommendation
- Upgrade to GeoServer version 2.27.7, 2.28.6, or 3.0.2 or later to address this vulnerability.
- Configure the JWT Headers filter to read roles from the same header as the validated identity JWT, or from a role service or user group service.
- Configure any front-end proxy in front of GeoServer to remove or overwrite the roles header and restrict direct access to GeoServer.
