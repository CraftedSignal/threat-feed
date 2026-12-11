---
brief_id: brief-2026-12-11-ml-lateral-movement-detection
event_id: brief-2026-12-11-ml-lateral-movement-detection
revision: 1
activity_at: "2026-12-11T12:29:15Z"
title: 'Kaspersky: Machine learning approach for detecting lateral movement'
slug: 2026-12-ml-lateral-movement-detection
description: Kaspersky researchers developed an unsupervised machine learning model to detect lateral movement by monitoring Windows event logs for anomalies in account-to-host and account-to-IP relationships.
date: "2026-12-11T12:29:15Z"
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
  likelihood: roughly even chance
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021
    technique_name: Remote Services
    evidence: To stay hidden, attackers may rely on legitimate tools for lateral movement, such as RDP, SMB, WinRM, or WMI.
references:
  - https://securelist.com/ml-algorithm-for-detecting-lateral-movement/122219/
action_plan:
  hunt_leads:
    - lead: Identify lateral movement anomalies by calculating the statistical deviation (z-score) of new host logons and new source IP addresses per user account. Baseline long-term user authentication history to flag accounts accessing an atypically large number of new hosts or originating from previously unseen source IP addresses, specifically targeting Network Logon Type 3 and 10 events.
      technique_id: T1021
      data_needed:
        - Windows Event ID 4624
        - Windows Event ID 4625
        - TargetUserName
        - TargetUserSid
        - IpAddress
        - LogonType
        - WorkstationName
        - Computer
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: To stay hidden, attackers may rely on legitimate tools for lateral movement, such as RDP, SMB, WinRM, or WMI. We searched Windows events with IDs 4624 (successful logon) and 4625 (failed logon). From these events, we selected only network logons, that is, events with a LogonType value of 3 or 10.
---

## Overview
Kaspersky researchers developed an ML-based approach to detect potential lateral movement by analyzing anomalous network logon behavior. The technique specifically targets Windows Event IDs 4624 (successful logon) and 4625 (failed logon), filtering for network logons with LogonType 3 or 10. The researchers identified that attackers often use legitimate tools such as RDP, SMB, WinRM, or WMI, making it difficult to distinguish malicious activity from administrative tasks using simple correlation rules.

## Attack Chain
Attackers leverage compromised accounts to access network hosts using tools such as RDP, SMB, WinRM, or WMI. The detection methodology focuses on identifying deviations in login history, specifically: 
- Known accounts logging on to previously unobserved hosts.
- Known accounts logging on from previously unobserved IP addresses.

## Impact
The use of ML-based anomaly detection aims to reduce the volume of alerts for Security Operations Center (SOC) teams, allowing for the identification of lateral movement that standard correlation rules might overlook or misidentify as legitimate administrative activity.

## Recommendation
- Implement log monitoring for Windows Event IDs 4624 and 4625, specifically filtering for network logons (LogonType 3 and 10).
- Build historical baselines for user account activity, specifically tracking associations between accounts, source IP addresses, and target hosts.
- Consider utilizing statistical metrics like Z-scores or relative scores to detect outliers in user logon patterns.
- Tune detection thresholds to manage the volume of anomalies, potentially by excluding known infrastructure like domain controllers or filtering by known VPN subnets.
