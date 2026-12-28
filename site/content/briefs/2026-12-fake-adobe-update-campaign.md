---
brief_id: brief-2026-12-02-fake-adobe-update-campaign
event_id: brief-2026-12-02-fake-adobe-update-campaign
revision: 1
activity_at: "2026-12-02T15:20:32Z"
title: Phishing Campaigns Leveraging Fake Software Updates to Deploy Remote Access Tools
slug: 2026-12-fake-adobe-update-campaign
description: Threat actors are sending emails that push fake software updates to deliver legitimate remote access tools which are then abused as remote access trojans.
date: "2026-12-02T15:20:32Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers
  observed_at: "2026-12-02T15:20:32Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  likelihood: very likely
products:
  - ConnectWise ScreenConnect
  - Datto RMM
  - FleetDeck
  - GoTo
  - Itarian
  - Splashtop
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566.002
    technique_name: Spearphishing Link
    evidence: An email asks the reader to open a shared document, join a video meeting, or handle a tax matter.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1219
    technique_name: Remote Access Software
    evidence: The installer is a technically legitimate remote access tool that has been abused by threat actors to act as malware, typically a remote access trojan.
references:
  - https://cofense.com/blog/fake-adobe-update-emails-are-handing-threat-actors-remote-control-of-victims-computers
  - https://www.threathq.com/active-threat-reports/m-411304
  - https://www.threathq.com/active-threat-reports/m-425200
  - https://www.threathq.com/active-threat-reports/m-424010
  - https://www.threathq.com/active-threat-reports/m-424041
  - https://www.threathq.com/active-threat-reports/m-425066
action_plan:
  hunt_leads:
    - lead: Identify email delivery of URLs directing users to fake software update landing pages. Focus on common lure themes including requests to 'open a shared document', 'join a video meeting', or 'handle a tax matter'. Use email gateway logs to filter for suspicious domains or external links associated with common spoofed brands (Adobe, Zoom, Microsoft, Google, Docusign, or tax-related entities).
      technique_id: T1566.002
      data_needed:
        - Email gateway logs
        - Proxy/web filtering logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An email asks the reader to open a shared document, join a video meeting, or handle a tax matter.
    - lead: Baseline all authorized remote access software (e.g., ConnectWise, GoTo, Datto, FleetDeck, Splashtop, Itarian) in the environment. Hunt for unauthorized instances of these tools, specifically prioritizing binaries executed from the 'Downloads' folder or processes that establish network connections to external infrastructure not matching known corporate administrative servers.
      technique_id: T1219
      data_needed:
        - Endpoint process execution logs
        - Endpoint file creation logs
        - Network connection/DNS logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The installer is a technically legitimate remote access tool that has been abused by threat actors to act as malware, typically a remote access trojan.
---

## Overview
Threat actors are distributing emails that push fake software update pages, most often masquerading as Adobe, to trick users into installing legitimate remote access tools. These tools are abused as remote access trojans (RATs), granting attackers the ability to monitor user activity, control the system, and deploy additional malware. Cofense Intelligence reported a more than 5x increase in this activity from January to October 2026 compared to 2025.

## Attack Chain
1. Initial Access: Threat actors send emails impersonating brands such as Adobe, Zoom, Microsoft, Google, or Docusign, or tax agencies such as the IRS, Canada Revenue Agency, Australian Taxation Office, and Social Security, to entice victims to open a shared document, join a meeting, or handle a tax matter.
2. Lure Delivery: Clicking the email link directs the victim to a landing page, which may require a CAPTCHA, claiming software updates are required to view files or join meetings.
3. Installation: The page prompts the user to download an installer which is a technically legitimate remote access tool. Once executed, it functions as a remote access trojan.
4. Impact: The threat actor gains the ability to see the screen, use the keyboard and mouse, and copy, upload, download, or run files, often with the same privileges as the user or IT staff.

## Impact
Attackers gain persistent control over the victim's computer, enabling screen monitoring, keyboard/mouse input, and file system interaction. This access can be used to steal sensitive data, deploy additional malware, or move laterally within the network. Access gained may also be sold to other threat actors.

## Recommendation
- Establish and enforce a software allowlist for remote access tools; block any program not on the approved list, or at minimum, block the digital certificates of remote access tools not used by the organization.
- Alert security teams when new remote access tools or services appear, focusing on signals such as installers launched from the Downloads folder, connections to unfamiliar remote access tool servers, and newly installed services.
