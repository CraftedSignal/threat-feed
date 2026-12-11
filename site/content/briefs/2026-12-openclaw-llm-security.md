---
brief_id: brief-2026-12-11-openclaw-llm-security
event_id: brief-2026-12-11-openclaw-llm-security
revision: 1
activity_at: "2026-12-11T06:20:46Z"
title: 'OpenClaw: LLM-based agent frameworks vulnerable to arbitrary code execution'
slug: 2026-12-openclaw-llm-security
description: CrowdStrike research into the OpenClaw AI agent framework identifies a critical flaw where security enforcement is delegated to non-deterministic LLM reasoning, allowing unauthenticated attackers to execute arbitrary code via indirect prompt injection.
date: "2026-12-11T06:20:46Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against CrowdStrike blog post
has_poc: true
tags:
  - ai-security
  - llm
  - agentic-ai
  - prompt-injection
products:
  - OpenClaw
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    evidence: With a carefully crafted email, we were able to trick the agent into executing code on its host machine.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: We demonstrate practical attack vectors, including tool-use exploitation... that prove even well-intentioned and well-prompted agents can be coerced into executing unauthorized code.
    confidence_band: high
references:
  - https://www.crowdstrike.com/en-us/blog/crowdstrike-openclaw-research-exposes-llm-self-enforced-security-limitations/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Inventory AI agent frameworks currently deployed in the environment, specifically those integrating with external communication channels like email or webhooks.
      owner: SOC
      due: 72h
      evidence: OpenClaw is an open-source AI agent platform that connects LLMs to external services (such as Gmail...).
  hunt_leads:
    - lead: Monitor for anomalous process execution or file system access originating from AI agent framework service accounts.
      technique_id: T1059
      data_needed:
        - Process creation logs (e.g., Sysmon Event ID 1)
        - File system audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Attackers... manipulate the agent's environment, tools, and internal reasoning loops to execute sophisticated, multi-stage attacks.
---

## Overview
CrowdStrike research into the OpenClaw AI agent framework demonstrates that delegating security enforcement to the LLM's internal reasoning or system prompts is insufficient to prevent unauthorized actions. OpenClaw connects LLMs to external services like Gmail, allowing unauthenticated external content to be processed by the agent. Attackers can leverage this pipeline to perform indirect prompt injection, bypassing prompt-based filters to execute code on the host machine using framework-provided tools like 'exec' and 'read/write'.

## Impact
Successful exploitation allows an unauthenticated remote attacker to manipulate an agent into executing unauthorized code, accessing restricted data, or engaging in denial-of-service activities on the host system. The impact is elevated because the vulnerability lies in the architecture of agentic frameworks that treat external, untrusted content as internal instructions.

## Recommendation
- Implement deterministic security checks that operate independently of the LLM's internal reasoning to validate and sanitize agent tool invocations.
- Enforce strict, non-deterministic access control policies on all agent tool execution pathways (e.g., 'exec', 'file system access').
- Audit agent frameworks to ensure security controls are not exclusively reliant on prompt-based instructions or 'good sense' guidelines.
- Transition from model-based security enforcement to platform-level input validation for all external ingestion channels like email hooks.
