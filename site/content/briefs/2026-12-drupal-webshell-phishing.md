---
brief_id: brief-2026-12-10-drupal-webshell-phishing
event_id: brief-2026-12-10-drupal-webshell-phishing
revision: 1
activity_at: "2026-12-10T01:00:01Z"
title: 'Drupal: Webshell-based Microsoft 365 AiTM phishing'
slug: 2026-12-drupal-webshell-phishing
description: An attacker with valid administrator credentials installed a malicious module as a webshell to deploy an Adversary-in-the-Middle phishing proxy directly on a Drupal site.
date: "2026-12-10T01:00:01Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against Huntress report
tags:
  - webshell
  - phishing
  - aitm
  - drupal
  - linux
vendors:
  - Drupal
products:
  - Drupal CMS
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: Installing a module is a normal administrator action in Drupal, so the logs show the attacker's code arriving through the site's own installer
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: Huntress detected malicious activity on a Linux web server running Drupal, after web server worker processes began launching shell, curl, and python3 commands.
    confidence_band: high
references:
  - https://www.huntress.com/blog/drupal-webshell-attack
iocs:
  - type: ip
    value: 185.158.138.61
  - type: ip
    value: 176.62.228.75
  - type: ip
    value: 87.249.157.194
ioc_counts:
  ip: 3
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Audit Drupal module directory for unknown or recently added modules
      owner: IT Operations
      due: 24h
      evidence: An attacker with a valid Drupal administrator login installed a webshell via a disguised module
    - action: Review web server access logs for anomalous requests to directories containing .htaccess files
      owner: SOC
      due: 24h
      evidence: A rewrite rule in an .htaccess file redirects every request in that directory to a single PHP file
  hunt_leads:
    - lead: Hunt for web server worker processes (e.g., Apache/Nginx child processes) executing shell, curl, or python3 commands.
      technique_id: T1059
      data_needed:
        - Endpoint EDR process creation events
        - Linux auditd process execution logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Huntress detected malicious activity on a Linux web server running Drupal, after web server worker processes began launching shell, curl, and python3 commands.
---

## Overview

Following successful authentication as an administrator, an attacker installed a malicious module on a Drupal Linux server. This module functioned as a webshell, providing unauthenticated remote code execution. The attacker used this access to perform internal network reconnaissance and deploy an Adversary-in-the-Middle (AiTM) phishing proxy for Microsoft 365, turning the compromised site into a phishing host. The attacker also deployed a tunnel client and scanning tools from an external staging server.

## Attack Chain

1. Reconnaissance: Attacker scanned the Drupal installation from multiple IP addresses to identify modules and core files.
2. Initial Access: Attacker performed a successful login with valid administrator credentials.
3. Persistence and Execution: Attacker used the module installer to deploy a malicious module disguised as a controller, establishing a webshell.
4. Reconnaissance: Attacker used the webshell to read server secrets, query cloud metadata services, and scan internal networks.
5. C2 Setup: Attacker deployed a tunnel client from an external staging server.
6. Phishing Deployment: Attacker dropped an AiTM phishing kit into a directory on the victim server and configured an .htaccess file to redirect traffic to the phishing proxy.

## Impact

Validated administrative access allowed the attacker to weaponize the victim's legitimate infrastructure to host phishing pages, increasing the likelihood of successful credential harvest.

## Recommendation

* Audit all installed Drupal modules for unauthorized or unknown entries.
* Implement strict access control for the Drupal administrator interface and require multi-factor authentication (MFA) for administrative accounts.
* Monitor web server worker processes for unexpected execution of commands such as 'shell', 'curl', or 'python3'.
* Review .htaccess files for suspicious rewrite rules redirecting traffic to specific PHP files within subdirectories.
