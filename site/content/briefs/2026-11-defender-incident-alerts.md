---
brief_id: brief-2026-11-29-defender-incident-alerts
event_id: brief-2026-11-29-defender-incident-alerts
revision: 1
activity_at: "2026-11-29T02:48:01Z"
title: Microsoft Defender XDR Incident Alert Integration for Splunk
slug: 2026-11-defender-incident-alerts
description: This Splunk analytic aggregates and enriches Microsoft Defender XDR incident alerts to facilitate Risk-Based Alerting by parsing alert metadata and mapping severity to risk scores.
date: "2026-11-29T02:48:01Z"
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
  validation_status: Content verified as a Splunk detection integration utility.
tags:
  - product-news
  - cloud
vendors:
  - Microsoft
products:
  - Microsoft Defender XDR
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/microsoft_defender_incident_alerts.yml
  - https://learn.microsoft.com/en-us/defender-xdr/api-list-incidents?view=o365-worldwide
  - https://splunkbase.splunk.com/app/6207
action_plan:
  priority: enrich_before_decision
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the provided Splunk analytic to correlate Microsoft Defender alerts into RBA workflows.
      owner: Detection Engineering
      due: 48h
      evidence: Source documentation regarding the purpose of the Microsoft Defender Incident Alerts analytic.
  hunt_leads:
    - lead: Review alerts aggregated by this analytic for signs of credential dumping, lateral movement, or persistence mechanisms identified in Defender metadata.
      data_needed:
        - Microsoft Defender XDR alert data
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The analytic extracts file paths and process command lines, which should be reviewed for malicious indicators.
---

## Overview
This analytic, part of the Splunk Enterprise Security Content Update (ESCU), serves as a framework to ingest and process Microsoft Defender XDR incident alerts. It is designed to bridge the gap between Microsoft-generated security alerts and internal security orchestration. 

The rule performs the following functions:
- Filters out alerts with a 'Clean' verdict.
- Parses and extracts key entities, including file paths, process command lines, IP addresses, registry keys, and URLs.
- Dynamically maps MITRE ATT&CK techniques provided in the alert metadata.
- Assigns a weighted risk score based on the alert severity (e.g., 'high' maps to 50, 'medium' to 25).

This is a detection-wrapper for vendor-provided telemetry and does not detect malicious behavior itself, but rather correlates existing alerts into a risk-based model.

## Recommendation
- Ingest Microsoft Defender alerts into Splunk using the Splunk Add-on for Microsoft Security.
- Configure the `ms365_defender_incident_alerts` macro to point to the correct index.
- Review the dynamically mapped MITRE annotations to confirm alignment with your internal threat intelligence sources.
- Fine-tune alert ingestion to suppress false positives based on specific environmental context or Defender configurations.
