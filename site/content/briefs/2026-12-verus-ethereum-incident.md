---
brief_id: brief-2026-12-23-verus-ethereum-incident
event_id: brief-2026-12-23-verus-ethereum-incident
revision: 1
activity_at: "2026-12-23T12:15:26Z"
title: 'Verus-Ethereum: Cross-chain bridge exploitation via notarization parsing mismatch'
slug: 2026-12-verus-ethereum-incident
description: An attacker exploited a discrepancy in how Verus and Ethereum bridge contracts parsed serialized notarization data to manipulate state roots and authorize fraudulent asset withdrawals.
date: "2026-12-23T12:15:26Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: very likely
has_poc: true
vendors:
  - Ethereum
  - Verus
products:
  - Verus-Ethereum bridge
references:
  - https://securelist.com/a-dfir-look-on-the-verus-ethereum-cross-chain-incident/122509/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Review smart contract code for duplicate key handling in proof root processing logic.
      owner: Detection Engineering
      evidence: Source identification of 'insert' vs 'loop and update' parsing discrepancy.
  hunt_leads:
    - lead: Investigate historical 'setLatestData()' calls to the bridge contract for notarization payloads containing duplicate system ID entries.
      technique_id: T1190
      data_needed:
        - Bridge contract interaction logs
        - Notarization payload data
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The attack utilized specific Ethereum transactions calling setLatestData() to inject the malicious state.
  mitigation_plan:
    - priority: immediate
      action: Update the Ethereum bridge contract parser to explicitly check for and reject duplicate system ID entries within notarization data.
      owner: IT Operations
      addresses: Verus-Ethereum bridge contract logic
      evidence: The root cause was the different interpretation of duplicate entries by the contract parser.
---

## Overview
On 23 July 2026, the Verus-Ethereum bridge was exploited, resulting in the theft of approximately $7.32 million to $7.54 million. The attack exploited a fundamental inconsistency in how the source and destination chains interpreted signed notarization data. While valid notary signatures were present, the bridge contract implementations on each chain contained divergent logic for processing proof roots containing duplicate system IDs. This parsing mismatch allowed the attacker to influence the bridge state root on Ethereum, enabling the submission of a fabricated import request that bypassed legitimate validation checks.

## Attack Chain
1. The attacker identifies a discrepancy in how Verus and Ethereum contract parsers handle serialized notarization data with duplicate system IDs.
2. The attacker initiates a small, legitimate VRSC export request to establish a baseline proof path and influence bridge state.
3. Malicious notarizations containing both legitimate and fraudulent proof root entries are submitted to the Verus network and signed by notaries.
4. The attacker relays these notarizations to Ethereum using 'setLatestData()' calls.
5. The Ethereum bridge parser, due to its loop-based implementation, overwrites the legitimate state root with the attacker-controlled root from the duplicate entries.
6. Using components from the prior legitimate export and the newly accepted malicious root, the attacker constructs and submits a fabricated import request.
7. The contract validates the request against the malicious state root and releases assets from reserves.

## Impact
Unauthorized withdrawal of approximately $7.32 million to $7.54 million in assets from the bridge reserves.

## Recommendation
- Audit cross-chain bridge contract logic for state-machine inconsistencies, specifically focusing on how proof roots and system IDs are stored and updated in map or array structures.
- Implement strict input validation to reject notarizations containing duplicate system IDs or overlapping proof root entries.
- Ensure consistent serialization and deserialization standards across different blockchain environments that share a common trust model.
