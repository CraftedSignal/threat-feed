---
brief_id: brief-2026-12-07-geonetwork-rce
event_id: brief-2026-12-07-geonetwork-rce
revision: 1
activity_at: "2026-12-07T19:33:49Z"
title: 'GeoNetwork: Remote code execution via Saxon XSLT processor (CVE-2026-58400)'
slug: 2026-12-geonetwork-rce
description: GeoNetwork core-geonetwork versions prior to 4.4.12 and 4.2.17 contain a remote code execution vulnerability due to an insecurely configured Saxon XSLT processor.
date: "2026-12-07T19:33:49Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:geonetwork:core-geonetwork:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=E78A0704-412D-50FD-85FE-19C55ADA1929&utm_source=rss&utm_medium=rss
vendors:
  - geonetwork
products:
  - core-geonetwork
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Any stylesheet loaded by GeoNetwork can therefore invoke java.lang.Runtime.exec() or java.lang.ProcessBuilder directly, achieving arbitrary command execution as the GeoNetwork process user.
cves:
  - id: CVE-2026-58400
    kev_status: "false"
  - id: CVE-2026-63219
    kev_status: unknown
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-58400
  - https://sploitus.com/exploit?id=E78A0704-412D-50FD-85FE-19C55ADA1929&utm_source=rss&utm_medium=rss
  - https://github.com/geonetwork/core-geonetwork/security/advisories/GHSA-x898-729x-cc3r
  - https://github.com/geonetwork/core-geonetwork/security/advisories/GHSA-mh22-prqr-vf42
action_plan:
  hunt_leads:
    - lead: Identify child processes spawned by the Java application process (GeoNetwork) that are not typical for web server operations (e.g., /bin/sh or cmd.exe executing system commands). Specifically look for the invocation of shells initiated by the application's process tree following HTTP requests to /geonetwork/srv/api/formatters/.
      technique_id: T1059
      data_needed:
        - process_creation_events
        - web_server_access_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The exploit uses java.lang.ProcessBuilder to execute 'sh -c $cmd' via XSLT extension functions, achieving arbitrary command execution.
---

## Overview
GeoNetwork, a catalog application for managing spatially referenced resources, is vulnerable to remote code execution (CVE-2026-58400). The Saxon XSLT processor used to render formatters is configured without secure processing (`FEATURE_SECURE_PROCESSING`) and without disabling Java extension functions (`ALLOW_EXTERNAL_FUNCTIONS`). This enables an attacker with sufficient privileges to upload a formatter to deliver a `.xsl` file containing Java extension calls that execute arbitrary OS commands with the privileges of the GeoNetwork process.

## Attack Chain
An attacker with privileges to upload a formatter can upload a malicious `.xsl` file. By loading this stylesheet, the application triggers the execution of `java.lang.Runtime.exec()` or `java.lang.ProcessBuilder`, resulting in arbitrary command execution on the host system.

## Impact
Successful exploitation allows arbitrary command execution with the privileges of the GeoNetwork process user. The vulnerability is assigned a CVSS v3.1 base score of 9.1 (Critical).

## Recommendation
Update GeoNetwork to version 4.4.12 or 4.2.17 or later to address this vulnerability.
