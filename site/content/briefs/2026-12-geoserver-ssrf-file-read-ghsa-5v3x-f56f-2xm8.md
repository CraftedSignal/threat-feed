---
brief_id: brief-2026-12-10-geoserver-ssrf-file-read-ghsa-5v3x-f56f-2xm8
event_id: brief-2026-12-10-geoserver-ssrf-file-read-ghsa-5v3x-f56f-2xm8
revision: 2
activity_at: "2026-12-10T00:40:26Z"
revision_history:
  - revision: 2
    at: "2026-12-23T14:46:43Z"
    checksum: sha256:f72ccfc9706b946b7527ea7c12c085c66fcf4f6923af0f4cf923a2e0032e1da1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'GeoServer: Unauthenticated SSRF and Arbitrary File Read via WPS Inline VRT to Native GDAL'
slug: 2026-12-geoserver-ssrf-file-read-ghsa-5v3x-f56f-2xm8
description: The GeoServer WPS GeoTIFF input decoder processes inline raster data through native GDAL without adequate URL validation, enabling unauthenticated SSRF and arbitrary local file reads on installations where the GDAL extension and native GDAL are configured.
date: "2026-12-10T00:40:26Z"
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
  likelihood: likely
vendors:
  - geoserver
products:
  - geoserver < 2.27.7
  - geoserver >= 2.28.0, < 2.28.6
  - geoserver >= 3.0.0, < 3.0.2
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An unauthenticated attacker could send a WPS Execute request that causes GeoServer to make HTTP requests to other servers (SSRF), and read local files accessible to the GeoServer process.
cves:
  - id: CVE-2026-120706
    epss: 0.01373
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-5v3x-f56f-2xm8
  - https://cveawg.mitre.org/api/cve/CVE-2026-120706
  - https://github.com/geoserver/geoserver/pull/10004
  - https://gdal.org/en/stable/user/security.html#gdal-vrt-driver
action_plan:
  hunt_leads:
    - lead: Identify WPS Execute requests containing GDAL VRT structures within inline input parameters that bypass standard GeoServer URL validation.
      technique_id: T1190
      data_needed:
        - Web server access logs
        - WPS Execute request payloads
        - Process-level network connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An unauthenticated attacker could send a WPS Execute request that causes GeoServer to make HTTP requests to other servers (SSRF), and read local files accessible to the GeoServer process.
---

## Overview
GeoServer is vulnerable to unauthenticated SSRF and arbitrary file read due to improper handling of WPS GeoTIFF inline input. When the GDAL extension and native GDAL are installed, the WPS input decoder writes inline raster input to a temporary file and presents it to registered raster formats, including GDAL, for detection. If an attacker supplies a GDAL virtual raster (VRT) document declared as image/tiff, native GDAL attempts to process the VRT's source references. As inline input lacks a URL, GeoServer's standard URL validation is bypassed, allowing the native library to process /vsicurl/ or local file paths.

## Impact
An unauthenticated attacker can perform SSRF or read local files accessible to the GeoServer process. This vulnerability affects installations where the WPS extension is enabled (defaulting to anonymous access) and both the GDAL extension and native GDAL are installed. Installations lacking native GDAL are not affected.

## Recommendation
- Upgrade to GeoServer 2.27.7, 2.28.6, or 3.0.2 to resolve the issue.
- Remove the GDAL extension or the native GDAL library if an upgrade is not immediate.
- Restrict WPS access to trusted roles using service security.
- Disable the GDAL VRT driver by setting the environment variable `GDAL_SKIP=VRT`.
