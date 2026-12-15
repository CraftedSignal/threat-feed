---
brief_id: brief-2026-12-15-repeated-char-request
event_id: brief-2026-12-15-repeated-char-request
revision: 1
activity_at: "2026-12-15T16:19:42Z"
title: Detection of repeated single-character strings in HTTP requests
slug: 2026-12-repeated-char-request
description: This detection identifies HTTP requests containing filler strings of 16 or more repeated characters, a technique observed in agentic offensive frameworks, fuzzing, and manual testing activities.
date: "2026-12-15T16:19:42Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic needs validation against local environment logs to establish baselines and tune false positives.
tags:
  - network
  - webserver
  - reconnaissance
  - initial-access
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1595.002
    technique_name: Vulnerability Scanning
    evidence: Agentic offensive frameworks such as ARTEX, fuzzers, and manual testers use these filler values as placeholder tokens, session identifiers, and length probes.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Agentic offensive frameworks such as ARTEX, fuzzers, and manual testers use these filler values as placeholder tokens, session identifiers, and length probes.
    confidence_band: med
references:
  - https://github.com/splunk/security_content/blob/main/detections/web/http_request_with_repeated_single_character_string.yml
  - https://attack.mitre.org/techniques/T1595/002/
  - https://attack.mitre.org/techniques/T1190/
  - https://github.com/BaaRai/ARTEX
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Implement the regex-based search for 16+ repeated characters in web logs.
      owner: Detection Engineering
      due: 48h
      evidence: Detection logic provided in the Splunk ESCU source.
  hunt_leads:
    - lead: Hunt for HTTP requests containing >= 16 repeated characters in URL, cookie, or query parameters.
      technique_id: T1595.002
      data_needed:
        - Web access logs (Apache/Nginx/Zeek)
        - 'Field coverage: url, uri_query, cookie, http_user_agent, http_referrer'
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: This detection identifies HTTP requests whose URL, query string, cookie, user agent, or referrer contains a standalone token made of a single letter or digit repeated 16 or more times.
  mitigation_plan:
    - priority: medium_term
      action: Update filter macros in SIEM to exclude known legitimate application identifiers that match the pattern.
      owner: Detection Engineering
      addresses: False positive reduction
      evidence: Known false positives section in source.
---

## Overview
This detection identifies HTTP requests containing standalone tokens consisting of a single character repeated 16 or more times (e.g., "AAAAAAAAAAAAAAAA" or "0000000000000000"). These strings are often used as filler, placeholder tokens, session identifiers, or length probes by attackers using agentic offensive frameworks such as ARTEX, fuzzers, and manual testing tools. The detection evaluates the URL, query string, cookie, User-Agent, and Referrer fields from ingested web server, WAF, load balancer, or proxy logs.

## Impact
The usage of these tokens is often a precursor to or part of active reconnaissance and exploitation attempts against web-facing infrastructure.

## Recommendation
- Ingest web server, WAF, load balancer, or proxy logs into a SIEM using the Common Information Model (CIM) Web data model.
- Ensure the logs populate the following fields: url, uri_query, cookie, http_user_agent, and http_referrer.
- Deploy the provided detection logic and tune the filter macros to exclude legitimate applications that may use all-zero or default identifiers, as well as known scanning/QA activity, to reduce false positives.
