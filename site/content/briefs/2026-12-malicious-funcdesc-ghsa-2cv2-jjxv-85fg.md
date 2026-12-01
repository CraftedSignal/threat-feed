---
brief_id: brief-2026-12-01-malicious-funcdesc-ghsa-2cv2-jjxv-85fg
event_id: brief-2026-12-01-malicious-funcdesc-ghsa-2cv2-jjxv-85fg
revision: 1
activity_at: "2026-12-01T23:29:44Z"
title: Malicious code in funcdesc (PyPI)
slug: 2026-12-malicious-funcdesc-ghsa-2cv2-jjxv-85fg
description: Malicious phantom releases of the PyPI package 'funcdesc' (versions 0.2.2 and 0.2.3) were published as part of the Hades supply-chain attack wave, executing a JavaScript payload upon import.
date: "2026-12-01T23:29:44Z"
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
cpes:
  - cpe:2.3:a:funcdesc_project:funcdesc:0.2.2:*:*:*:*:pypi:*:*
  - cpe:2.3:a:funcdesc_project:funcdesc:0.2.3:*:*:*:*:pypi:*:*
products:
  - funcdesc
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    evidence: On 2026-06-08, malicious phantom releases of funcdesc were published to PyPI using stolen credentials.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.007
    technique_name: JavaScript
    evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1567
    technique_name: Exfiltration Over Web Service
    evidence: that harvests and exfiltrates credentials and attempts self-propagation.
references:
  - https://github.com/advisories/GHSA-2cv2-jjxv-85fg
action_plan:
  hunt_leads:
    - lead: Identify installation of funcdesc version 0.2.2 or 0.2.3 within the developer environment or CI/CD pipeline, as these versions were published by unauthorized actors using stolen credentials.
      technique_id: T1195.002
      data_needed:
        - pip show
        - requirements.txt file monitoring
        - CI/CD build logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: On 2026-06-08, malicious phantom releases of funcdesc were published to PyPI using stolen credentials.
    - lead: Monitor for process execution of the 'bun' runtime initiated by python processes or import-related activities when the funcdesc package is accessed.
      technique_id: T1059.007
      data_needed:
        - Process creation logs
        - Command line arguments
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The package executes a bundled JavaScript payload (via the Bun runtime) on import
    - lead: Analyze outbound network traffic from systems where funcdesc is installed, looking for unauthorized data exfiltration patterns or connection attempts associated with credential harvesting.
      technique_id: T1567
      data_needed:
        - Network flow logs
        - DNS query logs
        - Proxy logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: that harvests and exfiltrates credentials and attempts self-propagation.
---

## Overview

On 2026-06-08, malicious releases of the PyPI package 'funcdesc' (versions 0.2.2 and 0.2.3) were published using stolen credentials as part of the Hades supply-chain attack wave. The package executes a bundled JavaScript payload via the Bun runtime upon import.

## Impact

The malicious payload harvests and exfiltrates credentials and attempts self-propagation.

## Recommendation

The source does not specify a patched version; remediation is unknown.
