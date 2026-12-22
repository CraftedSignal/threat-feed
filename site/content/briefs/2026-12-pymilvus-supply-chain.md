---
brief_id: brief-2026-12-22-pymilvus-supply-chain
event_id: brief-2026-12-22-pymilvus-supply-chain
revision: 1
activity_at: "2026-12-22T16:23:00Z"
title: 'PyMilvus: Supply chain compromise via malicious PyPI package'
slug: 2026-12-pymilvus-supply-chain
description: Threat actors compromised the PyMilvus release pipeline to distribute a malicious version of the Python SDK designed to steal developer credentials.
date: "2026-12-22T16:23:00Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against provided source.
tags:
  - supply-chain
  - malware
  - credential-theft
vendors:
  - Zilliz
products:
  - PyMilvus
product_versions:
  - product: PyMilvus
    range: 3.0.6
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195.002
    technique_name: Compromise Software Supply Chain
    subtechnique_id: T1195.002
    subtechnique_name: Compromise Software Supply Chain
    evidence: Cybersecurity researchers have disclosed a software supply chain attack targeting PyMilvus, the official Python SDK for Zilliz's open-source Milvus vector database.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204.002
    technique_name: Malicious File
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: The credential stealer is designed to execute automatically upon import.
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Inventory all development and CI/CD environments for the PyMilvus Python package.
      owner: SOC
      due: 24h
      evidence: Organizations using PyMilvus are advised to check their dependency manifests and installed package inventories for the affected versions.
    - action: Rotate all secrets and credentials that were accessible in environments where version 3.0.6 of PyMilvus was installed.
      owner: IT Operations
      due: 24h
      evidence: Revoke and rotate potentially exposed credentials.
  hunt_leads:
    - lead: Identify presence of PyMilvus version 3.0.6 in installed packages or virtual environments.
      technique_id: T1195.002
      data_needed:
        - pip freeze
        - dependency manifest files (requirements.txt, pyproject.toml)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Organizations using PyMilvus are advised to check their dependency manifests and installed package inventories for the affected versions.
  mitigation_plan:
    - priority: immediate
      action: Pin PyMilvus package to version 3.0.5 and purge version 3.0.6 caches.
      owner: IT Operations
      addresses: PyMilvus (3.0.6)
      evidence: The latest safe version is 3.0.5.
---

## Overview
Cybersecurity researchers identified a supply chain attack involving the compromise of the PyMilvus release pipeline. An attacker abused the repository's existing release workflow to inject a credential-stealing payload into version 3.0.6 of the PyPI package. The malicious version was available for approximately 30 minutes on December 22, 2026, before removal. The injected code attempted to steal cloud credentials, environment variables, and authentication tokens for various AI developer tools (e.g., Claude Code, Gemini CLI, OpenCode). An implementation error in the malicious code resulted in a crash during the credential collection routine, preventing successful exfiltration of the data to the hardcoded C2 server.

## Attack Chain
1. Attacker obtains unauthorized access to the project's GitHub automation account (sre-ci-robot).
2. Attacker commits malicious code into the "pymilvus/__init__.py" file under the guise of an initialization update.
3. Repository automation workflow triggers, resulting in the build of malicious version 3.0.6.
4. Attacker leverages PyPI Trusted Publishing to push the malicious package to the Python Package Index.
5. User installs or updates to PyMilvus version 3.0.6.
6. Malicious code executes automatically upon execution of "import pymilvus" in the user environment.
7. Credential collection routine fails due to a bug before data can be exfiltrated.

## Recommendation
- Verify installed PyPI packages and ensure PyMilvus is pinned to version 3.0.5 or earlier.
- For organizations that had version 3.0.6 installed, consider all developer secrets, cloud credentials, and AI tool API keys residing in those environments as potentially compromised; revoke and rotate these credentials immediately.
- Review build pipeline logs for unauthorized commits or unexpected workflow triggers originating from automation service accounts.
