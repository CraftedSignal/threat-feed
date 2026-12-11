---
brief_id: brief-2026-12-11-writable-docker-socket
event_id: brief-2026-12-11-writable-docker-socket
revision: 1
activity_at: "2026-12-11T12:41:19Z"
title: Potential Privilege Escalation through Writable Docker Socket
slug: 2026-12-writable-docker-socket
description: Non-root users with write access to Docker sockets can potentially create and run containers to escalate privileges and access the host file system.
date: "2026-12-11T12:41:19Z"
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
tags:
  - privilege-escalation
  - container-escape
  - linux
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1611
    technique_name: Escape to Host
    evidence: Attackers that have permissions to write to these sockets may be able to create and run a container that allows them to escalate privileges and gain further access onto the host file system.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1610
    technique_name: Deploy Container
    evidence: Attackers that have permissions to write to these sockets may be able to create and run a container.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/privilege_escalation_writable_docker_socket.toml
action_plan:
  hunt_leads:
    - lead: Identify non-root user execution of Docker CLI commands or proxy utilities (e.g., socat) that specify target connections to Docker runtime sockets (docker.sock or dockershim.sock), indicating potential abuse of accessible sockets to perform unauthorized container deployment.
      technique_id: T1610
      data_needed:
        - process.name
        - process.args
        - user.Ext.real.id
        - group.Ext.real.id
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Attackers that have permissions to write to these sockets may be able to create and run a container.
    - lead: Search for process execution patterns where non-privileged users invoke Docker to interact with Unix sockets, serving as a precursor to host file system access or container-based breakout attempts.
      technique_id: T1611
      data_needed:
        - process.name
        - process.args
        - user.Ext.real.id
        - group.Ext.real.id
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Attackers that have permissions to write to these sockets may be able to create and run a container that allows them to escalate privileges and gain further access onto the host file system.
---

## Overview
Docker sockets provide communication between the Docker client and the daemon and are typically restricted to the root user and the docker group. Unauthorized write access to these sockets allows users to execute containers with elevated privileges, which can facilitate a container escape and lead to host file system access.

## Attack Chain
- Access: A non-root, non-docker group user gains interaction capability with the Docker or dockershim socket.
- Execution: The user utilizes tools such as the Docker client or socat to issue commands that create or run containers through the socket.
- Impact: The unauthorized container execution can lead to host system privilege escalation.

## Recommendation
- Audit system user and group memberships to ensure restrictive access to Docker socket files.
- Review system logs and Docker daemon logs for suspicious interactions with unix://*/docker.sock or unix://*/dockershim.sock.
- Investigate existing containers and their configurations for signs of unauthorized execution or privilege escalation attempts.
