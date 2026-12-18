---
brief_id: brief-2026-07-aws-nacl-defense-evasion
event_id: brief-2026-07-aws-nacl-defense-evasion
revision: 2
activity_at: "2026-12-18T13:32:18Z"
revision_history:
  - revision: 2
    at: "2026-12-18T13:32:18Z"
    checksum: sha256:aca36ae2e0ec2b82be692dcbb8de609a20094e5d82c52bf6af341d1082dee952
    summary: 'added detection rule: AWS EC2 NACL Entry Created or Replaced Allowing All Traffic by New Identity'
    changed_fields:
      - content
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - rules
      - source_assessment
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/defense_evasion_ec2_nacl_all_traffic_allowed_new_identity.toml
title: AWS EC2 NACL Entry Created or Replaced Allowing All Traffic by New Identity
slug: 2026-07-aws-nacl-defense-evasion
description: This rule identifies AWS CloudTrail events where a principal creates or replaces a Network Access Control List (NACL) entry allowing all traffic (protocol -1) if the identity was not observed in the environment in the preceding 7 days.
date: "2026-07-30T13:32:01Z"
lastmod: "2026-12-18T13:15:32Z"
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
  likelihood: likely
tags:
  - aws
  - cloud
  - defense-evasion
  - CloudTrail
  - Defense Evasion
  - Network Security
vendors:
  - Amazon
products:
  - AWS EC2
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.007
    subtechnique_name: Disable or Modify Cloud Firewall
    evidence: The rule detects attempts to create or replace AWS Network Access Control List (NACL) entries using protocol -1, which would disable network-layer controls.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/defense_evasion_ec2_nacl_all_traffic_allowed_new_identity.toml
  - https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateNetworkAclEntry.html
  - https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ReplaceNetworkAclEntry.html
rules:
  - title: AWS EC2 NACL Entry Created or Replaced Allowing All Traffic by New Identity
    description: Detects a principal account creating or replacing - or attempts to create or replace - an AWS Network Access Control List (NACL) entry using protocol -1 (all traffic). This signal only flags if this behavior was not observed historically in a specific time window.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1562.007
    data_sources:
      - cloud
      - aws
      - cloudtrail
rules_count: 1
updates:
  - at: "2026-12-18T13:15:32Z"
    level: L1
    summary: 'added detection rule: AWS EC2 NACL Entry Created or Replaced Allowing All Traffic by New Identity'
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/aws/defense_evasion_ec2_nacl_all_traffic_allowed_new_identity.toml
---

## Overview
This detection identifies AWS CloudTrail events where a principal account creates or replaces a Network Access Control List (NACL) entry using protocol -1 (all traffic), which passes all traffic regardless of port. The detection specifically triggers when this action is performed by an identity not observed historically within the preceding 7 days.

## Attack Chain
An adversary may modify NACL entries to neutralize network-layer controls, facilitating lateral movement or data exfiltration. The rule flags instances where new identities perform these modifications, which may indicate freshly compromised credentials or unauthorized principals performing reconnaissance or defense impairment.

## Impact
Permissive NACL entries disable network-layer security controls for the affected subnets, potentially exposing network resources to unauthorized traffic.

## Recommendation
- Deploy the provided detection logic to monitor AWS CloudTrail logs for CreateNetworkAclEntry and ReplaceNetworkAclEntry events.
- Investigate the creating principal to determine if they are authorized to modify network ACLs.
- Review associated NACL IDs, rule numbers, and CIDR blocks to assess the risk to affected subnets.
- Validate that permissive entries are authorized and monitor VPC flow logs for unusual traffic.
