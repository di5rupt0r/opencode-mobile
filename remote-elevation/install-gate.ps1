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
# read or rewrite enrolled keys, requests or the audit log. SIDs, not names:
# group names are localized (Administradores on pt-BR) and fail to map.
$systemSid = '*S-1-5-18'
$adminsSid = '*S-1-5-32-544'
icacls $stateDir /inheritance:r /grant:r "${systemSid}:(OI)(CI)F" "${adminsSid}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $stateDir" }

function New-RandomPassword {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    [Convert]::ToBase64String($bytes)
}

$existing = Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue
if ($existing) {
    $password = New-RandomPassword
    Set-LocalUser -Name $accountName -Password (ConvertTo-SecureString $password -AsPlainText -Force) -PasswordNeverExpires $true
} else {
    $password = New-RandomPassword
    New-LocalUser -Name $accountName -Password (ConvertTo-SecureString $password -AsPlainText -Force) `
        -Description 'OpenCode elevation gate service account' -PasswordNeverExpires | Out-Null
    $adminsName = (Get-LocalGroup -SID 'S-1-5-32-544').Name
    Add-LocalGroupMember -Group $adminsName -Member $accountName
}
# Log on as a service right for the service account (secedit user rights).
# Without it SCM refuses to start the service ("logon failure").
$userSid = (Get-LocalUser -Name $accountName).SID.Value
$secpolInf = Join-Path $env:TEMP "oc-elevate-secpol-$PID.inf"
$secpolDb = Join-Path $env:TEMP "oc-elevate-secpol-$PID.sdb"
secedit.exe /export /cfg $secpolInf /areas USER_RIGHTS | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $secpolInf)) { throw "secedit export failed" }
# The INF is UTF-16LE with BOM (Unicode=yes); rewriting it as ASCII corrupts it.
$lines = ([IO.File]::ReadAllText($secpolInf) -split "`r?`n")
$updated = foreach ($line in $lines) {
    if ($line -match '^SeServiceLogonRight\s*=') {
        if ($line -match [regex]::Escape("*$userSid")) { $line }
        else { $line.TrimEnd() + ",*$userSid" }
    } else { $line }
}
if (-not ($updated -match '^SeServiceLogonRight\s*=')) {
    $updated = $updated + "SeServiceLogonRight = *$userSid"
}
[IO.File]::WriteAllText($secpolInf, ($updated -join "`r`n"), [Text.Encoding]::Unicode)
$secOut = secedit.exe /configure /db $secpolDb /cfg $secpolInf /areas USER_RIGHTS 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) { throw "secedit failed to grant SeServiceLogonRight: $secOut" }
Remove-Item $secpolInf, $secpolDb -Force -ErrorAction SilentlyContinue

# The service account gets explicit access; group membership alone may be
# filtered out of a service logon token. The interactive user stay excluded.
icacls $stateDir /grant:r "*$userSid`:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed granting the service account on $stateDir" }

# Stop and remove any previous registration first: the running exe is locked.
sc.exe query $serviceName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    sc.exe stop $serviceName | Out-Null
    sc.exe delete $serviceName | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Process gate -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Seconds 1
    }
}

# Never run the binary from a user profile: copy it under the locked state dir.
$binDir = Join-Path $stateDir 'bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
icacls $binDir /grant:r "${systemSid}:(OI)(CI)F" "${adminsSid}:(OI)(CI)F" "*$userSid`:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $binDir" }
$installedExe = Join-Path $binDir 'gate.exe'
$copied = $false
for ($i = 0; $i -lt 10 -and -not $copied; $i++) {
    try {
        [IO.File]::Copy($gateExe, $installedExe, $true)
        $copied = $true
    } catch {
        Start-Sleep -Seconds 1
    }
}
if (-not $copied) { throw "failed to copy $gateExe to $installedExe" }

$passwordPath = Join-Path $stateDir 'service-password.txt'
$password | Set-Content -Path $passwordPath -Encoding ascii
icacls $passwordPath /inheritance:r /grant:r "${systemSid}:F" "${adminsSid}:F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $passwordPath" }

sc.exe query $serviceName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { sc.exe stop $serviceName | Out-Null; sc.exe delete $serviceName | Out-Null }
$binPath = "`"$installedExe`" -dir `"$stateDir`" serve"
sc.exe create $serviceName binPath= $binPath start= auto obj= ".\$accountName" password= $password | Out-Null
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/30000/restart/120000 | Out-Null
sc.exe start $serviceName | Out-Null

$healthy = $false
for ($i = 0; $i -lt 15 -and -not $healthy; $i++) {
    Start-Sleep -Seconds 1
    try {
        $health = Invoke-WebRequest -UseBasicParsing http://127.0.0.1:48152/health -TimeoutSec 3
        $healthy = $health.StatusCode -eq 200
    } catch { }
}
if (-not $healthy) { throw "gate service did not become healthy; check the System event log for $serviceName" }

Write-Host "Gate service $serviceName installed and started (state: $stateDir)."
Write-Host 'Publish it to the phone over Tailscale HTTPS (loopback bind stays private):'
Write-Host '  tailscale serve --bg --https=443 http://127.0.0.1:48152'
Write-Host 'Then copy the printed https://<machine>.<tailnet>.ts.net URL into the'
Write-Host 'OpenCode plugin option publicGateUrl (see ../README.md).'
