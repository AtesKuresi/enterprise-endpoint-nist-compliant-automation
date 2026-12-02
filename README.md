# Enterprise Endpoint NIST SP 800-171 Compliance Automation

Automated PowerShell endpoint auditing and reporting toolkit aligned with core **NIST SP 800-171** security configuration controls. Designed for Tier-2 IT operations and security compliance workflows to validate Windows endpoints and generate audit-ready CSV and HTML evidence.

## Repository Structure

```text
enterprise-endpoint-nist-compliant-automation/
├── docs/
│   ├── architecture.md            # Workflow diagram, control mapping, and design notes
│   └── tier2-provisioning-sop.md  # Tier-2 execution, remediation, and escalation SOP
├── samples/
│   └── ...                        # Sample timestamped CSV and HTML audit reports
├── scripts/
│   └── 02-Audit-NIST-Baseline.ps1 # Read-only endpoint baseline audit script
└── README.md