---
brief_id: brief-2026-12-22-agentic-framework-probes
event_id: brief-2026-12-22-agentic-framework-probes
revision: 1
activity_at: "2026-12-22T17:12:22Z"
title: Agentic Offensive Framework Probe Markers in Web Requests
slug: 2026-12-agentic-framework-probes
description: Multiple agentic offensive frameworks include hard-coded probe markers in web requests that can be used to identify reconnaissance and exploitation activity.
date: "2026-12-22T17:12:22Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Detection logic confirmed against provided source.
products:
  - Apache HTTP Server
  - Apache Tomcat
  - IIS
  - Nginx
  - Traefik
mitre_ttps:
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1595
    technique_name: Active Scanning
    subtechnique_id: T1595.002
    subtechnique_name: Vulnerability Scanning
    evidence: Each string is hard-coded in the framework's published source code or named in public reporting.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: For OSPROBE_, treat a 2xx response as a working webshell.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/reconnaissance_agentic_framework_probe_marker_in_web_request.toml
  - https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
  - https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/
rules:
  - title: Agentic Offensive Framework Probe Marker in Web Request
    description: Detects web requests whose URL carries a marker string that an agentic offensive framework (HexStrike, RedAmon, BugTraceAI, CyberStrikeAI, ARTEX) sends by default.
    platform: sigma
    severity: medium
    tactics:
      - initial_access
      - reconnaissance
    techniques:
      - T1190
      - T1595.002
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule to identify agentic framework probe markers in web access logs
      owner: Detection Engineering
      due: 48h
  hunt_leads:
    - lead: Hunt for non-marker-based reconnaissance traffic from source IPs identified by the detection rule in the hour surrounding the alert
      technique_id: T1595
      data_needed:
        - webserver access logs
        - source.ip
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: These frameworks send most of their traffic without a marker.
---

## Overview

Security teams can detect automated reconnaissance and exploitation attempts from agentic offensive frameworks by monitoring for specific, hard-coded marker strings in web request URLs. These markers are used by frameworks to verify cross-site scripting vulnerabilities, probe for operating systems via webshells, or test storage access permissions.

Identified frameworks and their associated markers include:
- **HexStrike**: `<hexstrikeXSSTest123>`
- **RedAmon**: `rEdAm0n1337XsS`
- **BugTraceAI**: `BUGTRACE-XSS-CONFIRMED`
- **CyberStrikeAI**: `OSPROBE_`
- **ARTEX**: `zzz-nonexistent-xyz123`, `zzz_nonexistent_abc`, and `Notexist-xyz`

## Impact

Presence of these markers indicates that an agentic offensive framework is actively probing the target application. A 2xx response to an `OSPROBE_` request may indicate a successful webshell interaction, while a 2xx response to an XSS marker may indicate that the application reflected the malicious payload.

## Recommendation

- Deploy the provided detection logic across web server and WAF telemetry to flag incoming requests containing these markers.
- Investigate requests with 2xx status codes immediately, as these suggest successful interaction or exploit verification.
- If a successful exploitation is confirmed, isolate the affected host and remediate the underlying vulnerability or remove the discovered webshell.
- Exclude known-authorized penetration testing, red-team exercises, and internal security scanning source IPs from alerts to reduce false positives.
