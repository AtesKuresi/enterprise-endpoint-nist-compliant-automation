<#
.SYNOPSIS
    Audits key Windows endpoint settings against representative NIST SP 800-171 checks.
.DESCRIPTION
    Evaluates local firewall status, SMBv1 client state, Guest account status, and
    PowerShell script block logging. Outputs structured console summary, CSV, and HTML.
.EXAMPLE
    .\02-Audit-NIST-Baseline.ps1 -OutputDir .\samples
.EXAMPLE
    .\02-Audit-NIST-Baseline.ps1 -UseSimulatedData -OutputDir .\samples
#>
[CmdletBinding()]
param (
    [string]$OutputDir = ".\reports",
    [switch]$UseSimulatedData
)

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$results = [System.Collections.Generic.List[PSObject]]::new()

function Add-CheckResult {
    param (
        [string]$ControlId,
        [string]$CheckName,
        [string]$Expected,
        [string]$Actual,
        [bool]$Passed,
        [string]$Remediation
    )
    $results.Add([PSCustomObject]@{
        Timestamp   = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Computer    = if ($UseSimulatedData) { "LAB-WKSTN-04.corp.local" } else { $env:COMPUTERNAME }
        ControlId   = $ControlId
        CheckName   = $CheckName
        Expected    = $Expected
        Actual      = $Actual
        Status      = if ($Passed) { "PASS" } else { "FAIL" }
        Remediation = $Remediation
    })
}

if ($UseSimulatedData) {
    Add-CheckResult "3.13.1" "Windows Firewall (Domain/Private/Public)" "All Profiles Enabled" "Domain/Private Enabled; Public Disabled" $false "Enable Public firewall profile via GPO or Set-NetFirewallProfile."
    Add-CheckResult "3.14.6" "SMBv1 Protocol Client" "Disabled" "Disabled" $true "No action required."
    Add-CheckResult "3.1.1"  "Built-in Guest Account" "Disabled" "Disabled" $true "No action required."
    Add-CheckResult "3.3.1"  "PowerShell Script Block Logging" "Enabled (1)" "Not Configured" $false "Enable Module/Script Block Logging via Computer Configuration GPO."
}
else {
    # 1. Firewall check
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    if ($profiles) {$allEnabled = ($profiles | Where-Object { -not$_.Enabled }).Count -eq 0
        $summary = ($profiles | ForEach-Object { "$($_.Name):$($_.Enabled)" }) -join ", "
        Add-CheckResult "3.13.1" "Windows Firewall Profiles" "All Profiles True" $summary $allEnabled "Enable all firewall profiles using Set-NetFirewallProfile."
    }

    # 2. SMBv1 client feature check
    $smbFeature = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue
    if ($smbFeature) {
        $isDisabled = ($smbFeature.State -ne "Enabled")
        Add-CheckResult "3.14.6" "SMBv1 Client Feature" "Disabled" $smbFeature.State $isDisabled "Disable SMB1Protocol via Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol."
    }

    # 3. Guest account status
    $guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    if ($guest) {
        $guestDisabled = (-not$guest.Enabled)
        Add-CheckResult "3.1.1" "Local Guest Account" "Disabled (Enabled=False)" "Enabled=$($guest.Enabled)" $guestDisabled "Disable Guest account via Disable-LocalUser -Name Guest."
    }

    # 4. Script block logging registry check
    $sblPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    $sblVal = (Get-ItemProperty -Path $sblPath -Name "EnableScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
    $sblEnabled = ($sblVal -eq 1)
    Add-CheckResult "3.3.1" "PowerShell Script Block Logging" "1 (Enabled)" $(if ($null -eq$sblVal) { "Not Set" } else { "$sblVal" }) $sblEnabled "Configure Script Block Logging in GPO under Administrative Templates > Windows Components > Windows PowerShell."
}

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$csvPath  = Join-Path $OutputDir "nist-baseline-audit-$stamp.csv"
$htmlPath = Join-Path $OutputDir "nist-baseline-audit-$stamp.html"

$results | Export-Csv -Path $csvPath -NoTypeInformation

$rowsHtml = foreach ($r in $results) {
    $badgeColor = if ($r.Status -eq "PASS") { "#1b7f37" } else { "#cf222e" }
    "<tr><td>$($r.ControlId)</td><td>$($r.CheckName)</td><td>$($r.Expected)</td><td>$($r.Actual)</td><td style='color:$badgeColor;font-weight:bold;'>$($r.Status)</td><td>$($r.Remediation)</td></tr>"
}

$htmlDoc = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>NIST SP 800-171 Endpoint Audit Report</title>
<style>
  body { font-family: Arial, sans-serif; margin: 24px; color: #1f2328; }
  table { border-collapse: collapse; width: 100%; margin-top: 16px; }
  th, td { border: 1px solid #d0d7de; padding: 8px 10px; text-align: left; font-size: 14px; }
  th { background-color: #f6f8fa; }
</style>
</head>
<body>
  <h2>NIST SP 800-171 Endpoint Baseline Audit</h2>
  <p>Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
  <table>
    <thead>
      <tr><th>NIST Control</th><th>Check</th><th>Expected</th><th>Actual</th><th>Status</th><th>Remediation</th></tr>
    </thead>
    <tbody>
      $($rowsHtml -join "`n")
    </tbody>
  </table>
</body>
</html>
"@

Set-Content -Path $htmlPath -Value $htmlDoc -Encoding UTF8
$results | Format-Table -AutoSize
Write-Host "Saved CSV:  $csvPath"
Write-Host "Saved HTML: $htmlPath"