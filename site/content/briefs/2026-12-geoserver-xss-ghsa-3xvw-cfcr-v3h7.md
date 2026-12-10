---
brief_id: brief-2026-12-10-geoserver-xss-ghsa-3xvw-cfcr-v3h7
event_id: brief-2026-12-10-geoserver-xss-ghsa-3xvw-cfcr-v3h7
revision: 1
activity_at: "2026-12-10T00:39:40Z"
title: GeoServer Stored XSS in Style Editor
slug: 2026-12-geoserver-xss-ghsa-3xvw-cfcr-v3h7
description: GeoServer is vulnerable to stored cross-site scripting when the web administration style editor's Layer Preview tab processes style names.
date: "2026-12-10T00:39:40Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:geoserver:geoserver:*:*:*:*:*:*:*:*
vendors:
  - GeoServer
products:
  - GeoServer
  - gs-web-wms
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: A user who could create or edit styles, such as a workspace administrator, could plant a style name that executes in the browser of an administrator who opens that style and selects Layer Preview, enabling session hijacking or administrative actions.
cves:
  - id: CVE-2026-129293
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-129293
  - https://github.com/advisories/GHSA-3xvw-cfcr-v3h7
action_plan:
  hunt_leads:
    - lead: Search GeoServer access and audit logs for styles with names containing JavaScript-specific characters or patterns (e.g., <script>, alert, eval, window.location) created or modified by low-privileged administrative accounts.
      technique_id: T1059
      data_needed:
        - GeoServer application access logs
        - GeoServer configuration/workspace audit logs
        - HTTP request body logs for style creation/modification
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A user able to create or edit styles, such as a workspace administrator, can plant a style name that runs JavaScript in an administrator session when an administrator opens that style in the style editor and selects 'Layer Preview', allowing session hijack or any administrative action.
---

## Overview
GeoServer is affected by a stored cross-site scripting (XSS) vulnerability in the web administration style editor. The Layer Preview tab builds OpenLayers JavaScript from a FreeMarker template with auto-escaping disabled and inserts the style name into a JavaScript string without escaping, allowing for potential execution of malicious scripts.

## Attack Chain
A user with privileges to create or edit styles, such as a workspace administrator, can plant a style name containing JavaScript. When an administrator views this style in the Layer Preview tab, the script executes in their browser session. In environments where OGC API Styles management allows unauthenticated style creation, this requirement may be bypassed.

## Impact
Successful exploitation allows for session hijacking or the execution of administrative actions within the context of an administrator's session.

## Recommendation
Upgrade to GeoServer versions 2.27.7, 2.28.6, 3.0.2 or later to apply the necessary script escaping.
