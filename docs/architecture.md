# Endpoint Compliance Audit Architecture

## Overview
This repository implements a lightweight, agentless PowerShell auditing workflow for Windows endpoints aligned with representative **NIST SP 800-171** security controls. The solution separates baseline verification from configuration enforcement so Tier-2 support and security teams can audit machines safely without altering system state.

## Workflow Diagram

```mermaid
flowchart TD
    A[Endpoint Provisioning / Baseline Check] --> B{Execution Mode}
    B -->|Live Audit| C[Query Local Windows State]
    B -->|Simulated Mode| D[Load Representative Lab Dataset]
    C --> E[Evaluate NIST SP 800-171 Controls]
    D --> E
    E --> F{Control Compliant?}
    F -->|Yes| G[Record PASS + Actual State]
    F -->|No| H[Record FAIL + Remediation Guidance]
    G --> I[Generate Timestamped CSV & HTML Reports]
    H --> I
    I --> J[Tier-2 Remediation or Tier-3 Escalation]