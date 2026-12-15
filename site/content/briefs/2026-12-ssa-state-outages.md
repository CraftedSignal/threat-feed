---
brief_id: brief-2026-12-15-ssa-state-outages
event_id: brief-2026-12-15-ssa-state-outages
revision: 1
activity_at: "2026-12-15T15:02:31Z"
title: Social Security Administration and State Agency Service Disruptions
slug: 2026-12-ssa-state-outages
description: The Social Security Administration has temporarily suspended connections with state unemployment insurance systems following a series of cyberattacks impacting multiple U.S. government entities.
date: "2026-12-15T15:02:31Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://therecord.media/social-security-cuts-links-to-state-systems-unemployment
  observed_at: "2026-12-15T15:02:31Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  likelihood: very likely
tags:
  - cybercrime
  - government
  - ransomware
  - service-outage
products:
  - State unemployment insurance systems
  - Statewide Accounting Management System
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1486
    technique_name: Data Encrypted for Impact
    evidence: Mississippi’s Department of Transportation reported a cyberattack on Sunday after the Pear ransomware gang took credit for an attack and said it stole 164 TB of data.
references:
  - https://therecord.media/social-security-cuts-links-to-state-systems-unemployment
action_plan:
  hunt_leads:
    - lead: Monitor for anomalous, high-volume file read and write operations, or the rapid mass-modification of file extensions across critical file servers, which may indicate unauthorized data encryption activity by ransomware actors.
      technique_id: T1486
      data_needed:
        - Endpoint Detection and Response (EDR) file modification events
        - Data loss prevention (DLP) logs
        - Storage area network (SAN) audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Mississippi’s Department of Transportation reported a cyberattack on Sunday after the Pear ransomware gang took credit for an attack and said it stole 164 TB of data.
---

## Overview
The Social Security Administration (SSA) is temporarily suspending connections with state unemployment insurance systems to prevent cyber incidents from penetrating beyond their origination. This action follows a wave of cyberattacks that affected 17 state unemployment systems, forcing at least seven to shut down. The Department of Labor is coordinating with states to restore connections that have been confirmed secure. 

## Attack Chain
Multiple state and municipal agencies have reported cyber incidents. Specifically, the Statewide Accounting Management System - maintained by the third-party provider CGI - was taken offline following reports of suspicious activity by CGI, impacting payments for Iowa, Colorado, and Arizona. The Pear ransomware gang claimed responsibility for an attack against the Mississippi Department of Transportation. Additionally, the city of Tacoma, Washington, is investigating a cyberattack affecting several city systems, and multiple states including Connecticut, Pennsylvania, Tennessee, Maryland, Utah, New Jersey, Texas, Missouri, Kansas, and Illinois have reported cyberattacks or technical outages.

## Impact
Observed impacts include service outages across unemployment portals and accounting systems, potential data theft, and the declaration of a state of emergency in Maryland. The Pear ransomware gang claimed to have stolen 164 TB of data from the Mississippi Department of Transportation.

## Recommendation
Agencies are working with federal partners to safely restore connections to systems that have not been affected or are confirmed secure.
