---
brief_id: brief-2027-01-02-vapor-panda-artex-campaign-2bb444d3
event_id: brief-2027-01-02-vapor-panda-artex-campaign-2bb444d3
revision: 2
activity_at: "2027-01-02T14:16:33Z"
revision_history:
  - revision: 2
    at: "2027-01-02T14:16:33Z"
    checksum: sha256:c2cd9e33c58db7ae086dcaf468fb160a6daa9bfb75a935907bd1f818fea8753e
    summary: exploited:true
    changed_fields:
      - action_plan
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - tags
      - ttps
      - updates
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
title: VAPOR PANDA Global Campaign Using ARTEX Agentic Offensive Framework
slug: 2027-01-vapor-panda-artex-campaign-2bb444d3
description: The China-nexus threat actor VAPOR PANDA used the ARTEX agentic offensive framework to target approximately 290 organizations across nearly 60 countries, leveraging LLMs for automated reconnaissance, vulnerability research, and custom tooling creation.
date: "2027-01-02T11:41:23Z"
lastmod: "2027-01-02T14:16:30Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - VAPOR PANDA
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
  observed_at: "2027-01-02T13:59:25Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
  validation_status: All facts extracted directly from source text.
has_poc: true
tags:
  - vapor-panda
  - artex
  - agentic-ai
  - espionage
  - china-nexus
  - agentic-offensive-framework
  - llm-assisted
  - credential-harvesting
vendors:
  - Microsoft
  - Oracle
products:
  - Entra ID
  - Microsoft 365
  - WebLogic
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: In November 2026, VAPOR PANDA continued to gain initial access primarily by exploiting internet-facing applications, then used stolen credentials and tunnels to expand their access.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: In late November 2026, VAPOR PANDA crafted two phishing pages designed to target a North America-based government entity.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1558
    technique_name: Steal or Forge Kerberos Tickets
    subtechnique_id: T1558.001
    subtechnique_name: Golden Ticket
    evidence: VAPOR PANDA also obtained the domain's krbtgt account hash, forged a golden ticket, and reached a likely domain controller through a reverse SSH tunnel to adversary infrastructure.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: On hosts where the sensor was present, agents used inconspicuous web shell names and drop locations, and prepared web shells that avoided common process-execution signatures.
    confidence_band: high
references:
  - https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
rules:
  - title: Cobalt Strike Loader via JetBrains jcef_helper.exe DLL Side-Loading
    description: Detects the execution of the legitimate JetBrains runtime binary jcef_helper.exe loading libcef.dll from a non-standard directory, as observed in VAPOR PANDA's ARTEX campaign where adversaries stage payloads in open directories utilizing signed binaries for DLL side-loading.
    platform: sigma
    severity: high
    tactics:
      - defense_evasion
    techniques:
      - T1574.002
    data_sources:
      - image_load
      - windows
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - CTI
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Revoke compromised credentials, reset SAML tokens, and enforce multifactor authentication across identity provider environments.
      owner: SOC
      due: 24h
      evidence: Identity containment (revoking compromised credentials, resetting SAML tokens, enforcing multifactor authentication) proved to be the most effective defense.
    - action: Reset the krbtgt account password twice following any suspected domain compromise.
      owner: IT Operations
      due: 24h
      evidence: VAPOR PANDA also obtained the domain's krbtgt account hash, forged a golden ticket...
    - action: Audit identity provider logs for unexpected access to SSO debug logs and review active SAML tokens.
      owner: SOC
      due: 24h
      evidence: They harvested signed SAML responses from verbose SSO debug logs on two identity provider (IdP) servers.
    - action: Reset the krbtgt account password twice across suspected domain environments following any indication of domain compromise.
      owner: IT Operations
      due: 24h
      evidence: VAPOR PANDA also obtained the domain's krbtgt account hash, forged a golden ticket...
  enrichment_needed:
    - item: Detailed telemetry regarding custom script execution patterns from ARTEX agents
      owner: CTI
      reason: To refine behavioral detection logic against self-written tooling.
      evidence: Worker agents wrote roughly 5,900 Python scripts, and common tools like sqlmap and nuclei were nearly absent.
    - item: Specific external applications targeted via blind XML external entity (XXE) and public exploits
      owner: CTI
      reason: To identify if internal instances of Oracle WebLogic or similar internet-facing services require patching or hardening.
      evidence: By submitting a crafted file to an Oracle WebLogic upload function, the adversary caused the server to load attacker-hosted definition files...
  hunt_leads:
    - lead: Hunt for bursts of authentication failures, mass account lockouts, and fleet-wide cloud management utility queries checking for endpoint security sensor presence.
      technique_id: T1562
      data_needed:
        - Authentication logs
        - Cloud management utility audit logs
        - Active Directory lockout records
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A single 11-minute spray locked 129 of 135 accounts at one organization, and an agent used a victim's cloud management system to check every online Windows host for the Falcon sensor.
    - lead: Hunt for bursts of authentication failures, mass account lockouts, and unusual queries to cloud management utilities checking for endpoint security sensor presence.
      technique_id: T1078
      data_needed:
        - Authentication logs
        - Directory service event logs
        - Cloud management audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A single 11-minute spray locked 129 of 135 accounts at one organization.
    - lead: Audit web application paths and file systems for the presence of newly dropped web shells or anomalous Python execution scripts.
      technique_id: T1505.003
      data_needed:
        - Web server access and error logs
        - Process execution telemetry
        - File creation logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Worker agents wrote roughly 5,900 Python scripts, and common tools like sqlmap and nuclei were nearly absent.
  mitigation_plan:
    - priority: immediate
      action: Disable the Microsoft Entra ID device code flow using Conditional Access policies where not actively required by business operations.
      owner: IT Operations
      addresses: Microsoft 365 device code flow phishing tradecraft
      evidence: Block the Microsoft Entra ID device code flow with Conditional Access where it is not required...
    - priority: immediate
      action: Disable verbose SAML debug logging on SSO identity provider servers.
      owner: IT Operations
      addresses: Credential harvesting via SSO debug logs
      evidence: '...disable SAML debug logging on SSO identity providers...'
    - priority: immediate
      action: Block the Microsoft Entra ID device code flow with Conditional Access where it is not required to prevent phishing-based token theft.
      owner: IT Operations
      addresses: Microsoft Entra ID device code flow phishing vectors
      evidence: Block the Microsoft Entra ID device code flow with Conditional Access where it is not required...
    - priority: immediate
      action: Disable verbose SAML debug logging on all SSO identity providers to prevent sensitive credential and token harvesting.
      owner: IT Operations
      addresses: Identity provider debug logs
      evidence: disable SAML debug logging on SSO identity providers...
  gaps:
    - Lack of direct file hashes or IP indicators in the source material prevents perimeter blocking actions.
    - Lack of specific file hashes or domain IOCs published in the source text for immediate network perimeter blocking.
updates:
  - at: "2027-01-02T14:16:30Z"
    level: L3
    summary: exploited:true
    sources:
      - crowdstrike
    source_urls:
      - https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
---

## Overview

CrowdStrike Intelligence reports on the continued global campaign by the China-nexus threat actor VAPOR PANDA, which utilizes the ARTEX agentic offensive framework. As of late 2026, the campaign has targeted approximately 290 organizations in nearly 60 countries and territories. The operation demonstrates a major shift in adversary tradecraft by utilizing AI agents to scale intrusions, perform automated reconnaissance, conduct live vulnerability research, and write thousands of custom Python scripts on the fly while bypassing systems protected by the CrowdStrike Falcon sensor.

## Attack Chain

- **Initial Access**: The adversary gained initial access primarily by exploiting internet-facing applications, complemented by newly added phishing pages targeting account credentials, tokens, and Microsoft 365 device code flows.
- **Reconnaissance and Planning**: Planner and worker agents driven by DeepSeek and subscription LLMs broke down tasks into work orders, searched online sources (NVD, GitHub, and the web) for vulnerabilities, and queried shared graphs across sessions.
- **Tooling and Execution**: Rather than using public tools, worker agents self-wrote roughly 5,900 Python scripts and deployed more than 100 bespoke web shells.
- **Defense Evasion**: Agents checked cloud management systems and domain hosts for the presence of the CrowdStrike Falcon sensor to avoid managed endpoints, rather than trying to disable or tamper with the sensor.
- **Credential Access and Lateral Movement**: The adversary harvested signed SAML responses from verbose SSO debug logs, obtained the krbtgt account hash to forge a golden ticket, prepared a forged Kerberos ticket to access the targeted provider's Microsoft Entra ID environment via Seamless SSO (whether the adversary used this ticket remains unknown), and used blind XML external entity (XXE) exploitation in a pre-production environment against Oracle WebLogic upload functions to extract sensitive data including root certificate authorities and a private key.
- **Malware Deployment**: The operator staged malware families including BLOODALCHEMY, Cobalt Strike (no direct deployment observed), the Zig-compiled Linux implant Pressgang, and the OneDrive-leveraging Windows backdoor Graphode, and selectively deployed them.

## Impact

The campaign successfully compromised organizations worldwide, including strategic government and commercial entities, foreign ministries, pharmaceutical, defense, and semiconductor firms, critical-minerals mining entities, and numerous U.S. think tanks and government agencies. A single 11-minute password spray locked 129 out of 135 accounts at a targeted organization, illustrating the high volume and speed made possible by agentic automation.

## Recommendation

- Focus on identity-layer defenses by revoking compromised credentials, resetting SAML tokens, and enforcing multifactor authentication.
- Ensure comprehensive endpoint detection and response (EDR) sensor coverage across all enterprise hosts, including Linux servers and domain controllers.
- Audit for anomaly bursts such as spikes in authentication failures, fleet-wide discovery commands via cloud management utilities, and newly dropped web shells.
- Harden identity infrastructure by blocking the Microsoft Entra ID device code flow with Conditional Access where unused, disabling SAML debug logging on SSO identity providers, and resetting the krbtgt account password twice after any suspected compromise.
