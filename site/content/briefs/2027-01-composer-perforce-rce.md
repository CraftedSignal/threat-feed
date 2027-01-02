---
brief_id: brief-2027-01-02-composer-perforce-rce
event_id: brief-2027-01-02-composer-perforce-rce
revision: 1
activity_at: "2027-01-02T06:37:11Z"
title: 'Composer: Perforce repository driver command injection (CVE-2026-40176, CVE-2026-40261)'
slug: 2027-01-composer-perforce-rce
description: Composer versions prior to 2.2.27 and between 2.3 and 2.9.5 contain a command injection vulnerability in the Perforce repository driver, allowing remote code execution through interpolated parameters in a malicious composer.json.
date: "2027-01-02T06:37:11Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against primary CVE text and exploit advisory documentation.
cpes:
  - cpe:2.3:a:getcomposer:composer:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-DAPTHEHUMAN-CVE-2026-40176-CVE-2026-40261&utm_source=rss&utm_medium=rss
tags:
  - command-injection
  - rce
  - php
  - composer
  - supply-chain
vendors:
  - Composer
products:
  - Composer
product_versions:
  - product: Composer
    range: < 2.2.27
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: An attacker can inject arbitrary commands through these values in a malicious composer.json declaring a Perforce VCS repository, leading to command execution in the context of the user running Composer
    confidence_band: high
cves:
  - id: CVE-2026-40176
    cvss: 7.8
    epss: 0.01154
    kev_status: "false"
  - id: CVE-2026-40261
    cvss: 8.8
    epss: 0.01863
    kev_status: "false"
references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-DAPTHEHUMAN-CVE-2026-40176-CVE-2026-40261&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-40176
  - https://cveawg.mitre.org/api/cve/CVE-2026-40261
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - Development Teams
  immediate_actions:
    - action: Upgrade Composer to version 2.2.27 or later across all development and build servers
      owner: IT Operations
      due: 24h
      evidence: This issue has been fixed in Composer 2.2.27 (2.2 LTS) and 2.9.6 (mainline).
    - action: Search projects for Perforce repository declarations in composer.json files
      owner: Development Teams
      due: 24h
      evidence: grep -r "perforce" */composer.json
  hunt_leads:
    - lead: Search filesystem or configuration files for composer.json instances defining Perforce repositories with anomalous parameters.
      technique_id: T1059
      data_needed:
        - File system search results for composer.json containing perforce repository types
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Search for Perforce repositories in your projects using grep -r "perforce" */composer.json
  mitigation_plan:
    - priority: immediate
      action: Upgrade Composer to version 2.2.27 or 2.9.6
      owner: IT Operations
      addresses: CVE-2026-40176 and CVE-2026-40261
      evidence: This issue has been fixed in Composer 2.2.27 (2.2 LTS) and 2.9.6 (mainline).
  gaps:
    - Endpoint telemetry for spawned shell processes originating from php.exe or composer.phar execution.
---

## Overview

A command injection vulnerability exists in Composer's Perforce repository driver (`Perforce::generateP4Command()`) due to insufficient input validation when processing repository parameters such as port, user, and client. Attackers can inject arbitrary commands by crafting a malicious `composer.json` file that declares a Perforce VCS repository, leading to command execution in the context of the user running Composer operations like `install` or `update`. VCS repositories are loaded from the root `composer.json` or composer config directory. This issue has been addressed in Composer version 2.2.27 (2.2 LTS) and 2.9.6 (mainline).

## Attack Chain

1. An attacker crafts a malicious `composer.json` file containing a `perforce` repository definition with injected system commands within the URL, user, or password parameters.
2. A victim clones or obtains the untrusted project and executes Composer commands (`composer install` or `composer update`).
3. Composer processes the Perforce configuration and interpolates the unescaped parameters into the constructed shell command string.
4. The underlying system executes the injected commands in the security context of the user running the Composer process.

## Impact

Successful exploitation results in arbitrary system command execution in the context of the user running Composer, potentially leading to full compromise of the local development or build environment.

## Recommendation

1. Upgrade Composer to version 2.2.27 or later using `composer self-update --2.2.27` or by downloading the patched release.
2. Review all `composer.json` files within projects for unknown or suspicious repository configurations, specifically checking for Perforce repository declarations.
3. Audit the software supply chain to verify that dependencies do not reference untrusted or unverified repositories.
