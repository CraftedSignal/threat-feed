---
brief_id: brief-2026-12-01-executor-engine-ghsa-jwjq-c2gw-w78m
event_id: brief-2026-12-01-executor-engine-ghsa-jwjq-c2gw-w78m
revision: 1
activity_at: "2026-12-01T23:29:39Z"
title: 'executor-engine: Malicious code injection in PyPI package'
slug: 2026-12-executor-engine-ghsa-jwjq-c2gw-w78m
description: The PyPI package 'executor-engine' was compromised in the 'Hades' supply-chain campaign, with versions 0.3.4 and 0.3.5 executing malicious JavaScript payloads upon import.
date: "2026-12-01T23:29:39Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - Shai-Hulud
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
tags:
  - supply-chain
  - credential-theft
products:
  - executor-engine
product_versions:
  - product: executor-engine
    range: = 0.3.4
  - product: executor-engine
    range: = 0.3.5
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    evidence: On 2026-06-08, malicious phantom releases of executor-engine were published to PyPI using stolen credentials.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.007
    technique_name: JavaScript
    evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import that harvests and exfiltrates credentials and attempts self-propagation.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1567
    technique_name: Exfiltration Over Web Service
    evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import that harvests and exfiltrates credentials.
    confidence_band: high
references:
  - https://github.com/advisories/GHSA-jwjq-c2gw-w78m
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify usage of 'executor-engine' package versions 0.3.4 and 0.3.5 in dependency manifests or runtime environments.
      technique_id: T1195.002
      data_needed:
        - pip freeze output
        - requirements.txt files
        - lock files (poetry.lock, requirements.txt, Pipfile.lock)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: 'Affected Packages: pip/executor-engine (vulnerable: = 0.3.4), pip/executor-engine (vulnerable: = 0.3.5)'
    - lead: Monitor for unexpected Bun runtime execution from Python-related processes or parent applications.
      technique_id: T1059.007
      data_needed:
        - process_creation logs
        - EDR telemetry
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import.
---

## Overview

The PyPI package 'executor-engine' has been identified as compromised as part of the 'Hades' wave of the Shai-Hulud supply-chain campaign. Malicious versions 0.3.4 and 0.3.5 were published to PyPI on 2026-06-08 using stolen credentials. The package is designed to execute a bundled JavaScript payload via the Bun runtime immediately upon import. This behavior facilitates credential harvesting, exfiltration, and self-propagation. 

## Attack Chain

1. Initial Access: Compromised developer credentials used to publish malicious package versions to PyPI.
2. Delivery: Malicious 'executor-engine' versions 0.3.4 and 0.3.5 installed by victims.
3. Execution: Malicious JavaScript payload executed via Bun runtime upon import of the package.
4. Collection: Credentials harvested from the local system.
5. Exfiltration: Stolen credentials sent to an external server.
6. Propagation: Attempted self-propagation of the malicious package.

## Impact

Successful execution of the imported package results in credential theft and potential further distribution of the malicious code within the victim environment.

## Recommendation

- Immediately audit and remove 'executor-engine' versions 0.3.4 and 0.3.5 from all environments.
- Implement software composition analysis (SCA) tooling to detect and block known malicious package versions in build pipelines.
- Rotate credentials that may have been present on systems where the compromised packages were installed.
