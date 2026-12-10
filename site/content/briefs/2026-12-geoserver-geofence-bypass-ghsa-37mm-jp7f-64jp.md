---
brief_id: brief-2026-12-10-geoserver-geofence-bypass-ghsa-37mm-jp7f-64jp
event_id: brief-2026-12-10-geoserver-geofence-bypass-ghsa-37mm-jp7f-64jp
revision: 1
activity_at: "2026-12-10T00:40:14Z"
title: GeoServer GeoFence Access Control Bypass via Spoofed Source IP
slug: 2026-12-geoserver-geofence-bypass-ghsa-37mm-jp7f-64jp
description: The GeoFence extension in GeoServer allows unauthenticated attackers to bypass source-IP-based access controls by manipulating the X-Forwarded-For header.
date: "2026-12-10T00:40:14Z"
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
  - cpe:2.3:a:geoserver:gs_geofence:*:*:*:*:*:*:*:*
vendors:
  - GeoServer
products:
  - gs-geofence
product_versions:
  - product: gs-geofence
    range: <= 2.27.6
  - product: gs-geofence
    range: '>= 2.28.0, <= 2.28.5'
  - product: gs-geofence
    range: '>= 3.0.0, <= 3.0.1'
cves:
  - id: CVE-2026-120707
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-120707
  - https://github.com/advisories/GHSA-37mm-jp7f-64jp
---

## Overview
GeoServer is affected by an access control bypass vulnerability (CVE-2026-120707) within the GeoFence extension. When GeoFence is configured with addressRange or source-IP rules, it improperly relies on the first IP address found in the user-supplied X-Forwarded-For header instead of the servlet connection's remote address. This allows an unauthenticated attacker to spoof their source IP address to match authorized rules.

## Attack Chain
This issue affects installations where the GeoFence extension is enabled and configured to protect layers or services using source-IP rules. A directly connected unauthenticated client or a client traversing a proxy that does not sanitize the X-Forwarded-For header can choose the IP address used for rule matching.

## Impact
An unauthenticated attacker can bypass access control to read protected map layer data. The vulnerability does not permit data writes, workspace management, or other administrative operations.

## Recommendation
- Upgrade to fixed versions: 2.27.7, 2.28.6, or 3.0.2.
- Configure front-end proxies to overwrite the X-Forwarded-For header with the client address.
- Prevent direct access to the GeoServer instance.
- If using a customized web.xml, implement the new Remote IP Resolution filter as described in the vendor upgrade notes.
- List proxy hosts in the GEOSERVER_TRUSTED_PROXIES application property.
