---
brief_id: brief-2026-12-15-web-user-agent-anomaly
event_id: brief-2026-12-15-web-user-agent-anomaly
revision: 1
activity_at: "2026-12-15T16:19:32Z"
title: HTTP Multiple User Agents From Single Source
slug: 2026-12-web-user-agent-anomaly
description: This detection monitors for a single source sending HTTP requests to a destination using more than three distinct user agents within a 5-minute window, a pattern associated with the use of agentic offensive frameworks.
date: "2026-12-15T16:19:32Z"
lastmod: "2026-12-16T00:51:34Z"
type: threat
types:
  - threat
severities:
  - medium
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-15T16:19:37Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*
  - cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*
  - cpe:2.3:a:apple:xcode:*:*:*:*:*:*:*:*
  - cpe:2.3:a:bentley:synchro:*:*:*:*:pro:*:*:*
  - cpe:2.3:a:bentley:synchro_4d:*:*:*:*:pro:*:*:*
  - cpe:2.3:a:cisco:advanced_malware_protection_virtual_private_cloud_appliance:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:automated_subsea_tuning:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:automated_subsea_tuning:02.01.00:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:broadworks:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:broadworks:-:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:business_process_automation:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloud_connect:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_cost_optimizer:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite:4.10.0.15:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite:5.3.0:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite:5.4.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite:5.5.0:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite:5.5.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:cloudcenter_suite_admin:*:*:*:*:*:*:*:*
products:
  - Splunk Cloud
  - Splunk Enterprise
  - Splunk Enterprise Security
mitre_ttps:
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1595.002
    technique_name: Vulnerability Scanning
    evidence: https://attack.mitre.org/techniques/T1595/002/
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1595.003
    technique_name: Wordlist Scanning
    evidence: https://attack.mitre.org/techniques/T1595/003/
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Attackers and scanners embed these hostnames in server-side request forgery, blind command injection, XML external entity, and JNDI injection payloads, so that a vulnerable target reveals itself by calling back to the service.
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1595
    technique_name: Active Scanning
    subtechnique_id: T1595.002
    subtechnique_name: Vulnerability Scanning
    evidence: Attackers and scanners embed these hostnames in server-side request forgery, blind command injection, XML external entity, and JNDI injection payloads, so that a vulnerable target reveals itself by calling back to the service.
cves:
  - id: CVE-2021-44228
    cvss: 10
    epss: 0.99999
    kev: true
    kev_status: "true"
references:
  - https://github.com/splunk/security_content/blob/main/detections/web/http_multiple_user_agents_from_single_source.yml
  - https://attack.mitre.org/techniques/T1595/002/
  - https://attack.mitre.org/techniques/T1595/003/
  - https://github.com/BaaRai/ARTEX
  - https://github.com/ThreatDefence/agentic-attack-detections
  - https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks
  - https://github.com/splunk/security_content/blob/main/detections/web/http_request_with_out_of_band_testing_domain.yml
  - https://attack.mitre.org/techniques/T1190/
  - https://github.com/projectdiscovery/interactsh
  - https://portswigger.net/burp/documentation/collaborator
  - https://portswigger.net/web-security/ssrf/blind
rules:
  - title: HTTP Request With Out-of-Band Testing Domain
    description: Detects inbound HTTP requests that carry the hostname of a public out-of-band application security testing (OAST) service in the URL, query string, cookie, or user agent.
    platform: sigma
    severity: medium
    data_sources:
      - webserver
rules_count: 1
updates:
  - at: "2026-12-16T00:51:34Z"
    level: L3
    summary: exploited:true; KEV CVE-2021-44228; added CVE-2021-44228
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/web/http_request_with_out_of_band_testing_domain.yml
---

## Overview

The detection identifies a single source IP that sends HTTP requests to the same destination with more than three distinct `http_user_agent` values within a 5-minute window. This behavior is linked to agentic offensive frameworks, such as ARTEX, which execute multiple independent tool calls against a target using various clients like `curl`, `python-requests`, scanners, or scripts.

## Impact

This pattern indicates automated, multi-tool activity originating from a single source.

## Recommendation

* Ensure that web server, WAF, load balancer, or proxy logs are mapped to the Web data model and that the data is accelerated.
* Ensure the `src` field correctly identifies the original client address when the traffic passes through a proxy or load balancer.
* Update the filter macro to exclude known benign traffic, such as NAT gateways, corporate egress proxies, load balancers, CDN edge nodes, vulnerability scanners, or CI pipelines, or adjust the detection thresholds where necessary.
