#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs the elevation gate as a Windows service running as a dedicated
  local administrator (`oc-elevate`), with state in ACL-locked
  %ProgramData%\OpenCodeElevation.

  Run from an elevated PowerShell:
    .\install-gate.ps1

  Re-running re-creates the service and re-locks ACLs. To remove:
    sc.exe delete OpenCodeElevationGate
    Remove-Item %ProgramData%\OpenCodeElevation -Recurse
  (the enrolled phone keys live in state.json; deleting the directory
  unenrolls every phone and they must be set up again).
#>
$ErrorActionPreference = 'Stop'

$serviceName = 'OpenCodeElevationGate'
$accountName = 'oc-elevate'
$stateDir = Join-Path $env:ProgramData 'OpenCodeElevation'
$gateExe = Join-Path $PSScriptRoot 'gate\gate.exe'

if (-not (Test-Path $gateExe)) {
    Push-Location (Join-Path $PSScriptRoot 'gate')
    try { go build -o gate.exe . } finally { Pop-Location }
}

New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
# Only SYSTEM and Administrators may touch gate state: the interactive user
# (and therefore the agent running as them) can talk to the gate but cannot
# read or rewrite enrolled keys, requests or the audit log.
icacls $stateDir /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null

$existing = Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue
if ($existing) {
    $password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    Set-LocalUser -Name $accountName -Password (ConvertTo-SecureString $password -AsPlainText -Force) -PasswordNeverExpires $true
} else {
    $password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    New-LocalUser -Name $accountName -Password (ConvertTo-SecureString $password -AsPlainText -Force) `
        -Description 'OpenCode elevation gate service account' -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group 'Administrators' -Member $accountName
}
$passwordPath = Join-Path $stateDir 'service-password.txt'
$password | Set-Content -Path $passwordPath -Encoding ascii
icacls $passwordPath /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null

sc.exe query $serviceName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { sc.exe stop $serviceName | Out-Null; sc.exe delete $serviceName | Out-Null }
$binPath = "`"$gateExe`" -dir `"$stateDir`" serve"
sc.exe create $serviceName binPath= $binPath start= auto obj= ".\$accountName" password= $password | Out-Null
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/30000/restart/120000 | Out-Null
sc.exe start $serviceName | Out-Null

Write-Host "Gate service $serviceName installed and started (state: $stateDir)."
Write-Host 'Publish it to the phone over Tailscale HTTPS (loopback bind stays private):'
Write-Host '  tailscale serve --bg --https=443 http://127.0.0.1:48152'
Write-Host 'Then copy the printed https://<machine>.<tailnet>.ts.net URL into the'
Write-Host 'OpenCode plugin option publicGateUrl (see ../README.md).'
