---
brief_id: brief-2026-12-03-whodb-forged-profile-ghsa-2mwr-p8j5-rm33
event_id: brief-2026-12-03-whodb-forged-profile-ghsa-2mwr-p8j5-rm33
revision: 1
activity_at: "2026-12-03T20:01:57Z"
title: 'WhoDB: Unauthenticated host file read through forged profile trust'
slug: 2026-12-whodb-forged-profile-ghsa-2mwr-p8j5-rm33
description: WhoDB contains vulnerabilities that allow unauthenticated attackers to read arbitrary files from the host machine by injecting malicious database connection parameters.
date: "2026-12-03T20:01:57Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:clidey:whodb:*:*:*:*:*:*:*:*
vendors:
  - clidey
products:
  - whodb
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The attack does not require a WhoDB account, an existing session, a CSRF token, or user interaction.
cves:
  - id: CVE-2025-24787
    cvss: 8.6
    epss: 0.00552
    kev_status: "false"
  - id: CVE-2026-142651
    cvss: 8.6
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2025-24787
  - https://cveawg.mitre.org/api/cve/CVE-2026-142651
  - https://github.com/advisories/GHSA-2mwr-p8j5-rm33
action_plan:
  hunt_leads:
    - lead: Identify unauthenticated requests to WhoDB containing 'IsProfile' or 'allowAllFiles' parameters in Bearer tokens or Cookie headers, which indicate an attempt to bypass trust boundaries and trigger arbitrary file reads.
      technique_id: T1190
      data_needed:
        - HTTP request headers
        - Application access logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'The attack does not require a WhoDB account, an existing session, a CSRF token, or user interaction. An unauthenticated Bearer credential containing ''IsProfile: true'' and ''allowAllFiles: true'' allowed an attacker to read host files.'
---

## Overview
WhoDB, an open source database management tool, is affected by two vulnerabilities (CVE-2025-24787 and CVE-2026-142651) that allow an unauthenticated attacker to read files on the host machine. By injecting parameters such as `allowAllFiles=true` into database connection URIs, an attacker can manipulate the `github.com/go-sql-driver/mysql` library to execute `LOAD DATA LOCAL INFILE` queries. CVE-2026-142651 specifically involves a bypass of trust boundaries where legacy credential middleware improperly processes attacker-controlled `IsProfile` flags.

## Attack Chain
The attack does not require a WhoDB account, an existing session, a CSRF token, or user interaction. An attacker who can reach the WhoDB instance and provide an attacker-controlled MySQL server can force the WhoDB host to read files accessible by the WhoDB process and send them to the attacker-controlled server.

## Impact
Successful exploitation permits unauthenticated disclosure of files readable by the WhoDB process. This may include sensitive information such as configuration files, database credentials, API keys, or other host secrets.

## Recommendation
For CVE-2025-24787, upgrade to version 0.45.0 or later. For CVE-2026-142651, upgrade to version 0.134.0 or later. No known workarounds are available.
