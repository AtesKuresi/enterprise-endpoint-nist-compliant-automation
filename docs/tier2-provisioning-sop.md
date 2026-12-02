### 2. `docs/tier2-provisioning-sop.md`

```markdown
# Standard Operating Procedure: Tier-2 Endpoint NIST SP 800-171 Baseline Audit

## 1. Purpose
Define the repeatable Tier-2 desktop engineering workflow for verifying endpoint security baselines prior to production deployment or during routine compliance checks.

## 2. Scope & Prerequisites
* **Target Systems:** Windows 10 / Windows 11 Enterprise workstations and Windows Server member endpoints.
* **Permissions:** Local Administrator privileges (required to query `Get-WindowsOptionalFeature` and protected registry keys in live mode).
* **Runtime:** Windows PowerShell 5.1 or PowerShell 7+.

## 3. Execution Steps
1. **Launch Elevated Terminal:** Open PowerShell as Administrator and navigate to the repository root (`enterprise-endpoint-nist-compliant-automation`).
2. **Verify Execution Policy (Session-Scoped if Restricted):**
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass