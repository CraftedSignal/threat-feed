---
brief_id: brief-2026-11-30-findbin-libs
event_id: brief-2026-11-30-findbin-libs
revision: 1
activity_at: "2026-11-30T02:56:55Z"
title: Vulnerabilities in Perl FindBin-libs and FindBin-Bin Modules
slug: 2026-11-findbin-libs
description: Multiple vulnerabilities in Perl modules FindBin-libs and FindBin-Bin allow for library hijacking and arbitrary code execution.
date: "2026-11-30T02:56:55Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
products:
  - FindBin-Bin (versions 4.0.1 before 5.4.0)
  - FindBin-libs (versions 4.1.0 before 5.4.0)
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: FindBin::Bin versions from 4.0.1 before 5.4.0 for Perl execute code from the script's directory name via a string eval.
    confidence_band: high
cves:
  - id: CVE-2026-120359
    kev_status: "false"
  - id: CVE-2026-120361
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/925
  - https://cveawg.mitre.org/api/cve/CVE-2026-120359
  - https://cveawg.mitre.org/api/cve/CVE-2026-120361
action_plan:
  hunt_leads:
    - lead: Identify Perl script executions where the directory path contains unexpected characters or symbolic links, potentially indicating an attempt to trigger code execution via the vulnerable FindBin::Bin string eval behavior.
      technique_id: T1059
      data_needed:
        - Process command line arguments
        - Script file path
        - Working directory
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: FindBin::Bin versions from 4.0.1 before 5.4.0 for Perl execute code from the script's directory name via a string eval.
---

## Overview
Two vulnerabilities have been identified in Perl modules associated with FindBin-libs, which are used in environments running Perl 5.40 and later.

### CVE-2026-120359
FindBin::libs versions 4.1.0 before 5.4.0 improperly configure the LD_LIBRARY_PATH environment variable via the ld_lib option. When LD_LIBRARY_PATH is unset, the module sets a trailing colon, which the dynamic linker interprets as the current directory. A local attacker with write access to the working directory can plant a shared library that executes with the privileges of the user running the script.

### CVE-2026-120361
FindBin::Bin versions 4.0.1 before 5.4.0 are vulnerable to arbitrary code execution due to improper handling of script directory paths within a string eval. By using a directory name containing a single quote, an attacker can escape the string literal and force the compilation of arbitrary Perl code. This allows code execution as the user running the script.

## Impact
Successful exploitation of these vulnerabilities allows a local attacker to execute arbitrary code or plant malicious shared libraries under the context of the user executing affected scripts.

## Recommendation
Users are advised to upgrade to FindBin-libs version 5.4.0 or later.
