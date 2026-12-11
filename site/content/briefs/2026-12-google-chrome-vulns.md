---
brief_id: brief-2026-12-09-google-chrome-vulns
event_id: brief-2026-12-09-google-chrome-vulns
revision: 1
activity_at: "2026-12-09T12:35:12Z"
title: Multiple Vulnerabilities in Google Chrome
slug: 2026-12-google-chrome-vulns
description: Google Chrome updates address multiple vulnerabilities, including high-severity issues in FileSystem and low-severity UI misrepresentation.
date: "2026-12-09T12:35:12Z"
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
  - cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*
vendors:
  - Google
products:
  - Chrome
product_versions:
  - product: Chrome
    range: '>= 159.0.8154.58, < 159.0.8154.58'
affected_os:
  - Linux
  - Windows
  - macOS
cves:
  - id: CVE-2026-147852
    kev_status: "false"
  - id: CVE-2026-147974
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1696/
  - https://cveawg.mitre.org/api/cve/CVE-2026-147852
  - https://cveawg.mitre.org/api/cve/CVE-2026-147974
---

## Overview
Google Chrome has addressed multiple vulnerabilities. Affected versions include those prior to 159.0.8154.58 on Linux and Windows, and versions prior to 159.0.8154.59 on macOS.

## Attack Chain
- **CVE-2026-147852**: Improper input validation in FileSystem allows a remote attacker to execute arbitrary code outside the sandbox via a crafted HTML page, leveraging social engineering.
- **CVE-2026-147974**: UI misrepresentation in the Browser component allows a remote attacker to spoof UI elements via a crafted Chrome extension, leveraging social engineering.

## Impact
Successful exploitation of these vulnerabilities may allow for arbitrary code execution or UI spoofing.

## Recommendation
- Upgrade to 159.0.8154.58 or later for Linux and Windows platforms.
- Upgrade to 159.0.8154.59 or later for macOS.
