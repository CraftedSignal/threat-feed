---
brief_id: brief-2026-12-02-magique-ai-malicious-package-ghsa-298x-3jqf-3wvc
event_id: brief-2026-12-02-magique-ai-malicious-package-ghsa-298x-3jqf-3wvc
revision: 1
activity_at: "2026-12-02T21:51:47Z"
title: Malicious code in magique-ai (PyPI)
slug: 2026-12-magique-ai-malicious-package-ghsa-298x-3jqf-3wvc
description: Malicious versions of the magique-ai package were published to PyPI as part of the Hades supply-chain campaign.
date: "2026-12-02T21:51:47Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
vendors:
  - PyPI
products:
  - magique-ai
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    evidence: Part of the "Hades" wave of the Shai-Hulud supply-chain campaign. On 2026-06-08, malicious phantom releases of magique-ai were published to PyPI using stolen credentials.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import.
references:
  - https://github.com/advisories/GHSA-298x-3jqf-3wvc
action_plan:
  hunt_leads:
    - lead: Identify imports of 'magique-ai' version 0.4.4 or 0.4.5 within application environments to detect compromised supply chain artifacts.
      technique_id: T1195.002
      data_needed:
        - pip list
        - requirements.txt files
        - package manager audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: On 2026-06-08, malicious phantom releases of magique-ai were published to PyPI using stolen credentials.
    - lead: Monitor for execution of the 'bun' binary triggered by Python processes or originating from Python library import directories.
      technique_id: T1059
      data_needed:
        - Process execution logs
        - Parent-child process relationship logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import.
---

## Overview
On June 8, 2026, malicious versions (0.4.4 and 0.4.5) of the magique-ai package were published to PyPI using stolen credentials. These versions execute a bundled JavaScript payload via the Bun runtime upon import, which performs credential harvesting, exfiltration, and self-propagation.

## Impact
Systems importing affected versions of magique-ai are at risk of credential theft and unauthorized self-propagation of malicious code.

## Recommendation
Remove affected versions 0.4.4 and 0.4.5 from all environments. As no fixed version is identified in the source, verify if current or future versions are safe before use.
