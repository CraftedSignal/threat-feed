---
brief_id: brief-2026-12-10-geoserver-ogc-styles-vuln-ghsa-65mr-5frw-93xf
event_id: brief-2026-12-10-geoserver-ogc-styles-vuln-ghsa-65mr-5frw-93xf
revision: 1
activity_at: "2026-12-10T00:39:31Z"
title: 'GeoServer: Unauthenticated style management in OGC API Styles (CVE-2026-129294)'
slug: 2026-12-geoserver-ogc-styles-vuln-ghsa-65mr-5frw-93xf
description: The GeoServer OGC API Styles module lacks authorization checks for administrative operations, allowing unauthenticated attackers to create, modify, or delete styles and potentially chain this with a stored XSS vulnerability to target administrators.
date: "2026-12-10T00:39:31Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:geoserver:gs_ogcapi_styles:*:*:*:*:*:*:*:*
tags:
  - attack.initial_access
  - attack.persistence
vendors:
  - GeoServer
products:
  - gs-ogcapi-styles
product_versions:
  - product: gs-ogcapi-styles
    range: <= 2.27.6
  - product: gs-ogcapi-styles
    range: '>= 2.28.0, <= 2.28.5'
  - product: gs-ogcapi-styles
    range: '>= 3.0.0, <= 3.0.1'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker could create a style, overwrite or delete any global style, and change or break the rendering of published layers.
    confidence_band: high
cves:
  - id: CVE-2026-129294
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-65mr-5frw-93xf
  - https://cveawg.mitre.org/api/cve/CVE-2026-129294
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify unauthenticated requests to the OGC API Styles endpoint (/ogc/styles/v1) performing administrative write operations such as addStyle, updateStyle, or deleteStyle.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - HTTP request URI
        - HTTP request method
        - User authentication status/session data
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The OGC API Styles community module provided create, update and delete operations for styles available without any authorization, allowing an unauthenticated user to add, overwrite, or remove styles.
  mitigation_plan:
    - priority: immediate
      action: Patch GeoServer to 2.27.7, 2.28.6, or 3.0.2.
      evidence: This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.
    - priority: immediate
      action: Apply service security rules to restrict OGC API Styles write operations to administrators.
      evidence: Restrict OGC API Styles write operations to administrators by adding service security rules.
  gaps:
    - No direct telemetry or Sigma rules available; focus on patching and access control.
---

## Overview

The OGC API Styles community module in GeoServer incorrectly exposes style management operations (addStyle, updateStyle, deleteStyle, updateStyleMetadata, and patchStyleMetadata) to anonymous users. Because these operations lack authorization checks, an unauthenticated attacker can manipulate global styles, which may disrupt the rendering of published layers. Furthermore, an attacker can use a crafted style name to facilitate stored cross-site scripting (XSS) against administrative sessions via a separate vulnerability, GHSA-3xvw-cfcr-v3h7.

## Impact

Successful exploitation allows unauthenticated attackers to delete or overwrite global styles, rendering published map layers non-functional. Additionally, attackers can leverage the style creation capability to perform stored XSS against administrative users who view the style editor, potentially leading to unauthorized administrative actions.

## Recommendation

- Update GeoServer to version 2.27.7, 2.28.6, or 3.0.2 to receive the patch where OGC API Styles management is disabled by default.
- If an immediate update is not possible, restrict access to the affected operations by adding security rules to the 'Security > Services' interface or the 'security/services.properties' file in the data directory, requiring ROLE_ADMINISTRATOR for all style-related API methods (addStyle, updateStyle, deleteStyle, updateStyleMetadata, patchStyleMetadata).
- Alternatively, remove the OGC API Styles community module if it is not required for production operations.
