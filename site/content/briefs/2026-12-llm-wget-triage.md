---
brief_id: brief-2026-12-15-llm-wget-triage
event_id: brief-2026-12-15-llm-wget-triage
revision: 1
activity_at: "2026-12-15T17:50:03Z"
title: 'Elastic: LLM-based Triage for Wget Activity'
slug: 2026-12-llm-wget-triage
description: This detection rule uses an LLM to analyze non-allowlisted wget activity on Linux, macOS, and Windows hosts to identify potential ingress tool transfer, command-and-control, or data exfiltration.
date: "2026-12-15T17:50:03Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic defined in source, requires environment configuration of Elastic Inference Service.
tags:
  - 'Domain: Endpoint'
  - 'OS: Linux'
  - 'OS: macOS'
  - 'OS: Windows'
  - 'Use Case: Threat Detection'
  - 'Tactic: Collection'
  - 'Tactic: Command and Control'
  - 'Tactic: Exfiltration'
  - 'Data Source: Elastic Defend'
  - 'Resources: LLM'
  - 'Rule Type: ES|QL'
affected_os:
  - Linux
  - macOS
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Decide if the activity indicates downloading a remote payload or script for later execution, command-and-control, ingress tool transfer
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: Decide if the activity indicates... data exfiltration through --post-file, --post-data, or --body-file
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: Decide if the activity indicates... data exfiltration through --post-file, --post-data, or --body-file to an untrusted host
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_wget_activity_llm_triage.toml
  - https://www.elastic.co/docs/explore-analyze/elastic-inference/eis-supported-models
  - https://www.elastic.co/security-labs/beyond-behaviors-ai-augmented-detection-engineering-with-esql-completion
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy and tune the LLM-based wget triage rule in the test environment.
      owner: Detection Engineering
      due: 48h
      evidence: Elastic detection rule 2fc14da3-03d1-4d8e-b42b-942566bf69b4
  hunt_leads:
    - lead: Investigate wget executions using POST or body file upload flags to untrusted destinations.
      technique_id: T1048
      data_needed:
        - process.name
        - process.args
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The rule instructions specifically identify --post-file, --post-data, and --body-file as indicators of potential exfiltration.
  mitigation_plan:
    - priority: short_term
      action: Update the rule allow-list with environment-specific trusted download locations.
      owner: Detection Engineering
      addresses: False positive reduction
      evidence: Rule instructions for false positive analysis
---

## Overview

The Elastic detection rule for LLM-Based Wget Activity Triage automates the analysis of wget command execution across Windows, Linux, and macOS platforms. The rule first applies deterministic filters to exclude known-benign infrastructure, package managers, and CI/CD destinations. Remaining executions are aggregated by host and destination, redacted for sensitive credentials, and processed by the Elastic Inference Service using Claude Sonnet 4.6. The LLM evaluates the context of the activity, including parent processes and sample command-line flags, and generates a verdict and confidence score. Only true positive (TP) or suspicious results with a confidence level exceeding 0.7 are elevated to alerts.

## Impact

The rule assists in identifying malicious use of wget, such as downloading remote payloads or scripts (Ingress Tool Transfer), C2 beaconing, or data exfiltration via POST or body file uploads. It significantly reduces false positives from legitimate automation tools while maintaining visibility into high-risk behavioral patterns.

## Recommendation

- Deploy this ES|QL rule in environments where Elastic Defend telemetry is enabled.
- Review the deterministic allow-list within the query and add persistent, verified benign destinations (e.g., internal mirrors) to minimize noise.
- For alerts with a TP or SUSPICIOUS verdict, perform manual investigation of the identified host, including parent process ancestry, user activity, and any files written or uploaded by the wget process.
- Ensure appropriate Elastic Cloud subscriptions are active to utilize the requested inference service (Claude Sonnet 4.6).
