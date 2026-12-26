---
brief_id: brief-2026-12-11-cisco-advance-notice
event_id: brief-2026-12-11-cisco-advance-notice
revision: 4
activity_at: "2026-12-17T15:29:50Z"
revision_history:
  - revision: 2
    at: "2026-12-17T15:29:50Z"
    checksum: sha256:538a811a2179321557f5fa37af023dafea6d90c5a3ffbe1e58c096e842d23ad9
    summary: severity → critical; exploited:true; KEV CVE-2026-131524; added CVE-2026-131524
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - exploitation_evidence
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - severity
      - summary
      - tags
      - title
      - ttps
      - updates
    source_urls:
      - https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:3d8a562e59eb2997f795ecaa78e6748a74acb3b5ba0a79b3ed63346eefaa9390
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-26T03:18:41Z"
    checksum: sha256:7fdc7d5e6610ad743217293a7ac5a39ff182fcab62914b89211c2f94140f2c89
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Cisco Secure Firewall ASA and FTD: Remote code execution and denial of service (CVE-2026-131524)'
slug: 2026-12-cisco-advance-notice
description: Cisco ASA and FTD devices contain a critical remote code execution and denial of service vulnerability in the Web VPN server, which is currently being exploited in the wild.
date: "2026-12-11T00:55:59Z"
lastmod: "2026-12-17T15:06:01Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-17T14:43:25Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against the Cisco PSIRT advance notification.
cpes:
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:10.0.0:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.0.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.0:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.1.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.2.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.2:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.3:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.4:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.5:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.6.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.6.2:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.6.3:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.6:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.7:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.8.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.8:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.0.9:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.2.0.1:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:secure_firewall_threat_defense:7.2.0:*:*:*:*:*:*:*
tags:
  - informational
  - product-news
  - cisco
  - vulnerability
  - remote-code-execution
  - denial-of-service
  - critical
  - cve-2026-131524
vendors:
  - Cisco
products:
  - Secure Firewall Adaptive Security Appliance (ASA)
  - Secure Firewall Adaptive Security Appliance (ASA) Software
  - Secure Firewall Threat Defense (FTD)
  - Secure Firewall Threat Defense (FTD) Software
product_versions:
  - product: Secure Firewall Adaptive Security Appliance (ASA)
    range: < 9.16.4.103, < 9.18.4.94, < 9.20.4.49, < 9.22.3.26, < 9.23.1.47, < 9.24.1.26
  - product: Secure Firewall Threat Defense (FTD)
    range: < 10.0.2, < 10.1.0, < 7.0.10, < 7.2.12, < 7.4.8, < 7.6.6, < 7.7.13
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Elle permet à un attaquant non authentifié de provoquer un déni de service à distance (Denial of Service, DoS) ou d'exécuter du code arbitraire à distance avec les droits root.
    confidence_band: high
cves:
  - id: CVE-2026-131524
    cvss: 10
    epss: 0.15465
    kev: true
    kev_status: "true"
references:
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-notice-j8koP0jH?vs_f=Cisco%20Security%20Advisory%26vs_cat=Security%20Intelligence%26vs_type=RSS%26vs_p=Cisco%20Advance%20Notification%20for%20Publication%20of%20December%2016,%202026,%20Security%20Advisories%26vs_k=1
  - https://blogs.cisco.com/security/strengthening-the-foundation-a-predictable-customer-focused-response-to-ai-accelerated-vulnerability-discovery
  - https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV
  - https://www.cve.org/CVERecord?id=CVE-2026-131524
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all internet-facing and internal Cisco Secure Firewall ASA and FTD appliances.
      owner: IT Operations
      due: 24h
      evidence: Source confirms upcoming security advisories for these specific product lines.
    - action: Patch all Cisco ASA and FTD devices to the versions specified in the Cisco advisory (cisco-sa-asaftd-vpn-rce-r4rHZ4QV)
      owner: IT Operations
      due: 24h
      evidence: Seule l'application de la mise à jour permet de vous prémunir contre l'exploitation de la vulnérabilité
    - action: Verify if Remote Access IKEv2 or SSL VPN features are enabled on perimeter appliances
      owner: SOC
      due: 24h
      evidence: 'Les équipements sont affectés s''ils exécutent une version vulnérable et si l''une des deux fonctionnalités suivantes est activée : VPN d''accès distant IKEv2 avec les services clients ; VPN SSL.'
  hunt_leads:
    - lead: Review firewall logs for unusual management or VPN connection attempts, particularly those originating from unexpected source IPs targeting the Web VPN service.
      technique_id: T1190
      data_needed:
        - Cisco ASA/FTD audit logs
        - Web VPN session logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: L'éditeur précise que la vulnérabilité fait l'objet d'une exploitation active.
  mitigation_plan:
    - priority: immediate
      action: Update Cisco ASA and FTD software to the latest supported release.
      owner: IT Operations
      addresses: CVE-2026-131524
      evidence: Seule l'application de la mise à jour permet de vous prémunir contre l'exploitation de la vulnérabilité correspondante.
updates:
  - at: "2026-12-17T15:06:01Z"
    level: L3
    summary: severity → critical; exploited:true; KEV CVE-2026-131524; added CVE-2026-131524
    sources:
      - anssi
    source_urls:
      - https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-023/
---

## Overview
Cisco has disclosed a critical vulnerability, CVE-2026-131524, affecting the Web VPN server component of Cisco Secure Firewall Adaptive Security Appliance (ASA) and Cisco Secure Firewall Threat Defense (FTD). An unauthenticated remote attacker can exploit this flaw to execute arbitrary code with root privileges or cause a denial of service (DoS). The vulnerability is triggered when the VPN appliance has either 'Remote Access IKEv2 with client services' or 'SSL VPN' enabled. Cisco confirms that active exploitation of this vulnerability has been observed since November 2026. Secure Firewall Management Center (FMC) is not affected.

## Impact
Successful exploitation allows an attacker to achieve complete system compromise by executing code with root-level privileges on the target device. It also permits remote denial of service, rendering the appliance unavailable.

## Recommendation
Immediate patching is required. Organizations must upgrade all affected appliances to the latest available software version as indicated by the vendor. In addition to patching CVE-2026-131524, the vendor advises updating to the most recent version to mitigate other vulnerabilities disclosed in CERT-FR advisory CERTFR-2026-AVI-1742. Disable unused VPN features as a defensive posture until patching is completed.
