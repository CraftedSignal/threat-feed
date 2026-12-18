---
brief_id: brief-2026-12-18-ncsc-impersonation
event_id: brief-2026-12-18-ncsc-impersonation
revision: 1
activity_at: "2026-12-18T11:41:36Z"
title: Fraudsters impersonating the Dutch National Cyber Security Center (NCSC)
slug: 2026-12-ncsc-impersonation
description: Fraudsters are using vishing and typosquatted domains to trick individuals into downloading malicious software by impersonating NCSC and bank officials.
date: "2026-12-18T11:41:36Z"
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
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against NCSC-NL advisory.
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.002
    subtechnique_name: Spearphishing Link
    evidence: De bellers beweren dat er misbruik is gemaakt van je bankrekening [...] Vervolgens vragen zij je om naar een website te gaan die sterk lijkt op ncsc.nl.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: Op deze valse pagina wordt gevraagd een app te downloaden en te installeren als zogenaamd 'veiligheidsprotocol' voor je telefoon.
    confidence_band: high
references:
  - https://www.ncsc.nl/nieuws/waarschuwing-oplichters-gebruiken-nagemaakte-ncsc-website
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Ensure security awareness training includes guidance on recognizing vishing and malicious URL typosquatting.
      owner: SOC
      due: 72h
      evidence: NCSC warning advises users to check URLs and hang up on suspicious callers.
  hunt_leads:
    - lead: Investigate network logs for access to domains similar to 'ncsc.nl' or other high-value organizational domains, especially from user endpoints.
      technique_id: T1566
      data_needed:
        - DNS query logs
        - Proxy/web gateway logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The advisory highlights the use of typosquatted domains to deliver malicious applications.
  mitigation_plan:
    - priority: short_term
      action: Configure web filtering/proxy solutions to block known typosquatted domains if they are detected in the environment.
      owner: IT Operations
      addresses: T1566
      evidence: NCSC advisory warns of the use of typosquatted domains to mimic official NCSC pages.
---

## Overview
The Dutch National Cyber Security Center (NCSC) has warned of an active fraud campaign where attackers impersonate bank employees over the phone. The attackers instruct victims to visit a website designed to resemble the official NCSC portal (ncsc.nl). On this site, victims are coerced into downloading and installing a mobile application presented as a mandatory security protocol. The NCSC reports that the goal of this application is likely to compromise personal data and bank accounts. The NCSC has filed a formal report regarding this fraudulent activity.

## Attack Chain
1. Attackers conduct a phone call impersonating bank officials (vishing).
2. Victims are informed of a fake security issue regarding their bank account.
3. Victims are directed to visit a typosquatted domain that mimics the legitimate NCSC website.
4. Attackers prompt the user to download an application from the site, claiming it is a security protocol.
5. Victims install the malicious application on their device.

## Recommendation
- Instruct users to verify URLs carefully, as attackers employ typosquatting to mimic official domains.
- Advise personnel that neither the NCSC nor banks will ever contact them by telephone to request the installation of apps or software.
- Encourage the use of official banking application features for verifying the identity of bank employees during inbound calls.
- Advise employees to report any suspicious contact attempts to the appropriate fraud helpdesk or local law enforcement agencies.
