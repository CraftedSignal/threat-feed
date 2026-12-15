---
brief_id: brief-2026-12-15-stormbamboo-phishing
event_id: brief-2026-12-15-stormbamboo-phishing
revision: 1
activity_at: "2026-12-15T11:48:50Z"
title: StormBamboo targeting Tibetan organizations with Nepal-Tibet flood lures
slug: 2026-12-stormbamboo-phishing
description: StormBamboo is targeting Tibetan and Nepalese organizations with spear-phishing campaigns leveraging flood-related lures to deliver the Sliver implant.
date: "2026-12-15T11:48:50Z"
type: threat
types:
  - threat
severities:
  - high
actors:
  - StormBamboo
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html
  observed_at: "2026-12-15T11:48:50Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
tags:
  - phishing
  - cyber-espionage
  - sliver
  - stormbamboo
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: The targeted spear-phishing campaigns have been attributed to a cyber espionage group that Volexity tracks as StormBamboo
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    evidence: If the victim clicks on the object in the document, the OLE object extracts Application Form.zip from the document. This step writes the HEADACHE loader to disk and executes it.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1574
    technique_name: Hijack Execution Flow
    evidence: Video.zip, which contains a DLL sideloading pair... that's used to launch VShell
references:
  - https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html
iocs:
  - type: domain
    value: hr.aiimsraipur.edu.in
  - type: domain
    value: blog.tibetanmonasteries.com
  - type: domain
    value: lantern.it.com
ioc_counts:
  domain: 3
action_plan:
  hunt_leads:
    - lead: Identify email delivery events containing links to or attachments hosting archives (e.g., .tar.gz, .zip) from external domains, specifically targeting personnel involved in Tibetan or Nepalese organizational affairs.
      technique_id: T1566
      data_needed:
        - Email gateway logs
        - Proxy/URL filtering logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The targeted spear-phishing campaigns have been attributed to a cyber espionage group that Volexity tracks as StormBamboo... The email messages have been found to contain a link to a TAR.GZ archive
    - lead: Monitor for document-based execution flows where Microsoft Office applications (winword.exe, excel.exe) spawn archive extraction utilities (e.g., tar.exe, powershell.exe) or directly drop executable payloads (.dll, .exe) into user profile directories.
      technique_id: T1204
      data_needed:
        - Endpoint process execution logs
        - File creation events
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: If the victim clicks on the object in the document, the OLE object extracts Application Form.zip from the document. This step writes the HEADACHE loader to disk and executes it.
    - lead: Detect execution of known legitimate binaries (e.g., MpDlpService.exe, NVIDIA binaries) that subsequently load a DLL file from the same local directory rather than the standard system path.
      technique_id: T1574
      data_needed:
        - Endpoint process/image load logs
        - File system integrity monitoring
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Video.zip, which contains a DLL sideloading pair (a renamed version of "MpDlpService.exe" and "mpclient.dll") that's used to launch VShell
---

## Overview
StormBamboo (formerly StormCloud) has been observed conducting cyber espionage campaigns, including targeting Tibetan organizations following the August 2026 Nepal-Tibet floods. The group uses compromised email accounts and websites to distribute malware.

## Attack Chain
- Initial access via spear-phishing emails containing links to TAR.GZ archives or Microsoft Word documents with malicious OLE objects.
- Execution of a DLL-based dropper and loader named HEADACHE (aka Roxwrapper).
- HEADACHE facilitates the download and execution of the Sliver implant from a remote C2 server.
- Alternative campaigns involve DLL sideloading and the deployment of other backdoors such as VShell and NIMPLANT.

## Impact
Successful exploitation results in the deployment of backdoors and implants, including Sliver, VShell, and NIMPLANT, facilitating persistent unauthorized access to compromised hosts.

## Recommendation
Monitor for connections to identified infrastructure and scan for malicious DLL sideloading activity. The source does not provide specific fixed releases or patch information for the utilized techniques.
