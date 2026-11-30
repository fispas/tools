<#
.SYNOPSIS
    Correzione locale e immediata del time sync del PDC Emulator (NTP esterno).

.DESCRIPTION
    Strumento di emergenza: configura in locale il PDC come sorgente ora
    sincronizzata con server NTP esterni. La configurazione stabile va fatta
    via GPO con Set-TimeSyncGpo: una GPO che impone Type=NT5DS al PDC
    sovrascrive questa correzione al refresh successivo.

    Fasi: verifica shell elevata e scrittura nel registro W32Time (si ferma
    prima di toccare nulla se negata); verifica ruolo PDC FSMO; verifica delle
    policy W32Time applicate (se una GPO impone Type diverso da NTP si ferma,
    salvo -Force); test UDP 123 verso il primo peer. Fin qui sola lettura: le
    fasi successive richiedono -Apply (configurazione w32tm, NtpClient e
    parentesi MaxPos/MaxNegPhaseCorrection, riavvio servizio, resync, verifica,
    ricerca in sola lettura delle GPO con impostazioni W32Time).

.PARAMETER NtpServers
    Server NTP esterni. Default: 0-3.it.pool.ntp.org.
.PARAMETER PeerFlags
    Flag dei peer NTP. Default 0x8 (modalita' client).
.PARAMETER Apply
    Applica la configurazione. Senza questo switch: solo controlli.
.PARAMETER SkipGpoScan
    Salta la ricerca delle GPO con impostazioni W32Time.
.PARAMETER Force
    Prosegue anche se una GPO impone un Type diverso da NTP.

.EXAMPLE
    .\Repair-PdcTimeSync.ps1
.EXAMPLE
    .\Repair-PdcTimeSync.ps1 -Apply -NtpServers 'ntp1.inrim.it','ntp2.inrim.it'

.NOTES
    Versione: 1.1.0
    Repo:     fispas/tools
#>

#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string[]]$NtpServers = @('0.it.pool.ntp.org','1.it.pool.ntp.org','2.it.pool.ntp.org','3.it.pool.ntp.org'),
    [string]$PeerFlags = '0x8',
    [switch]$Apply,
    [switch]$SkipGpoScan,
    [switch]$Force   # prosegue anche se una GPO locale impone la config W32Time
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$HostName   = $env:COMPUTERNAME
$svcBase    = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
$polBase    = 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time'
$gpPolBase  = 'HKLM\Software\Policies\Microsoft\W32Time'

function Write-Step($t) { Write-Host "`n$t" -ForegroundColor Yellow }
function Write-Ok($t)   { Write-Host "    $t" -ForegroundColor Green }
function Write-Warn($t) { Write-Host "    $t" -ForegroundColor Yellow }
function Write-Err($t)  { Write-Host "    $t" -ForegroundColor Red }
function Write-Info($t) { Write-Host "    $t" }

# Esegue w32tm senza che stderr diventi eccezione (PS 5.1 + ErrorAction Stop)
function Invoke-W32tm {
    param([string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& w32tm.exe @Arguments 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    [pscustomobject]@{ Code = $code; Out = "$out".Trim() }
}

function Get-PolicyValues {
    $res = @()
    foreach ($sub in @('Parameters','TimeProviders\NtpClient','Config')) {
        $p = Join-Path $polBase $sub
        if (Test-Path $p) {
            $props = Get-ItemProperty $p
            foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
                $res += [pscustomobject]@{ Key = $sub; Name = $n.Name; Value = $n.Value }
            }
        }
    }
    $res
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " TIME SYNC FIX - PDC  ($HostName)" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

# ---------------------------------------------------------------
# 0. Pre-check elevazione + accesso registry
# ---------------------------------------------------------------
Write-Step "[0/7] Pre-check privilegi..."

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Info ("Utente  : {0}" -f $id.Name)
Write-Info ("Elevato : {0}" -f $isAdmin)

if (-not $isAdmin) {
    Write-Err "Shell NON elevata. Apri PowerShell con 'Esegui come amministratore'."
    Write-Err "Interrotto, nessuna modifica applicata."
    return
}

$regWriteOk = $true
foreach ($sub in @('Parameters','TimeProviders\NtpClient','Config')) {
    $rel = "SYSTEM\CurrentControlSet\Services\W32Time\$sub"
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($rel, $true)
        if ($null -eq $k) { Write-Warn "Chiave assente: $rel" } else { $k.Close(); Write-Ok "Scrittura OK: W32Time\$sub" }
    } catch {
        $regWriteOk = $false
        Write-Err ("Scrittura NEGATA: W32Time\{0} ({1})" -f $sub, $_.Exception.Message)
        try {
            $acl = Get-Acl -Path (Join-Path $svcBase $sub)
            Write-Info ("Owner: {0}" -f $acl.Owner)
            $acl.Access | ForEach-Object {
                Write-Info ("  {0,-45} {1,-25} {2}" -f $_.IdentityReference, $_.RegistryRights, $_.AccessControlType)
            }
        } catch { }
    }
}
if (-not $regWriteOk) {
    Write-Err "Shell elevata ma registry W32Time non scrivibile:"
    Write-Err " - ACL della chiave alterate (vedi sopra: Administrators deve avere FullControl), oppure"
    Write-Err " - EDR/antivirus con tamper/registry protection che blocca la scrittura."
    Write-Err "Interrotto, nessuna modifica applicata."
    return
}

# ---------------------------------------------------------------
# 1. PDC FSMO
# ---------------------------------------------------------------
Write-Step "[1/7] Verifica ruolo PDC FSMO..."

$pdcShort = $null
try {
    $nc = ([ADSI]'LDAP://RootDSE').defaultNamingContext
    $fsmo = "$(([ADSI]"LDAP://$nc").fsmoRoleOwner)"
    if ($fsmo -match '^CN=NTDS Settings,CN=([^,]+),') { $pdcShort = $Matches[1] }
} catch { }
if (-not $pdcShort) {
    try { $pdcShort = ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().PdcRoleOwner.Name -split '\.')[0] } catch { }
}

Write-Info ("PDC FSMO owner : '{0}'" -f $pdcShort)
if (-not $pdcShort) { Write-Err "Impossibile determinare il PDC. Interrotto, nessuna modifica."; return }
if ($pdcShort -ine $HostName) {
    Write-Err ("Questo server NON e' il PDC (il PDC e' {0}). Interrotto, nessuna modifica." -f $pdcShort)
    return
}
Write-Ok "Questo server e' il PDC."

# ---------------------------------------------------------------
# 2. Policy W32Time effettiva su questo server
# ---------------------------------------------------------------
Write-Step "[2/7] Policy W32Time applicate localmente (GPO)..."

$pol = @(Get-PolicyValues)
$policyBlocks = $false
if ($pol.Count -eq 0) {
    Write-Ok "Nessuna policy W32Time: vale la configurazione locale."
} else {
    $pol | ForEach-Object { Write-Warn ("Policy {0}\{1} = {2}" -f $_.Key, $_.Name, $_.Value) }
    $polType = ($pol | Where-Object { $_.Key -eq 'Parameters' -and $_.Name -eq 'Type' }).Value
    if ($polType -and $polType -ne 'NTP') {
        $policyBlocks = $true
        Write-Err "Una GPO impone Type=$polType su questo PDC: la config locale verra' IGNORATA."
        Write-Err "Correggi la GPO (vedi fase 7 / gpresult) prima, oppure rilancia con -Force."
        if (-not $Force) { Write-Err "Interrotto, nessuna modifica applicata."; return }
    }
}

# ---------------------------------------------------------------
# 3. Test raggiungibilita' NTP
# ---------------------------------------------------------------
Write-Step "[3/7] Test NTP (UDP 123) verso $($NtpServers[0])..."

$sc = Invoke-W32tm @('/stripchart', "/computer:$($NtpServers[0])", '/samples:3', '/dataonly')
$sc.Out -split "`n" | Select-Object -Last 4 | ForEach-Object { Write-Info $_ }
if ($sc.Out -match 'error|0x800705B4') {
    Write-Warn "Nessuna risposta NTP: verifica firewall/perimetro per UDP 123 in uscita. Proseguo comunque."
} else {
    Write-Ok "Il server NTP risponde."
}

# ---------------------------------------------------------------
# 4. Configurazione via w32tm
# ---------------------------------------------------------------
if (-not $Apply) {
    Write-Host ""
    Write-Warn "SIMULAZIONE: nessuna modifica applicata. Rilancia con -Apply per configurare il PDC."
    Write-Info ("Peer che verrebbero impostati: {0}" -f (($NtpServers | ForEach-Object { "$_,$PeerFlags" }) -join ' '))
    return
}

Write-Step "[4/7] Configurazione W32Time..."

$peerStr = ($NtpServers | ForEach-Object { "$_,$PeerFlags" }) -join ' '
$r = Invoke-W32tm @('/config', "/manualpeerlist:$peerStr", '/syncfromflags:manual', '/reliable:yes', '/update')
if ($r.Code -ne 0) {
    Write-Err ("w32tm /config fallito (codice {0}): {1}" -f $r.Code, $r.Out)
    return
}
Write-Ok "Peer : $peerStr"
Write-Ok "Type : NTP (syncfromflags:manual), reliable:yes"

# ---------------------------------------------------------------
# 5. NtpClient + parentesi di correzione
# ---------------------------------------------------------------
Write-Step "[5/7] Check NtpClient e parentesi di correzione..."

$ntpClientPath = Join-Path $svcBase 'TimeProviders\NtpClient'
$ntpClient = Get-ItemProperty $ntpClientPath -ErrorAction SilentlyContinue
if ($ntpClient.Enabled -ne 1) {
    Set-ItemProperty -Path $ntpClientPath -Name 'Enabled' -Value 1 -Type DWord
    Write-Ok ("NtpClient.Enabled -> 1 (prima: '{0}')" -f $ntpClient.Enabled)
} else { Write-Ok "NtpClient.Enabled = 1" }

$cfgPath = Join-Path $svcBase 'Config'
$cfg = Get-ItemProperty $cfgPath -ErrorAction SilentlyContinue
foreach ($p in @('MaxPosPhaseCorrection','MaxNegPhaseCorrection')) {
    $v = $cfg.$p
    Write-Info ("{0} = {1}" -f $p, $v)
    # 0xFFFFFFFF = nessun limite: va bene, non toccare
    if ($null -eq $v -or ([uint32]$v -ne [uint32]::MaxValue -and [uint32]$v -lt 3600)) {
        Set-ItemProperty -Path $cfgPath -Name $p -Value 172800 -Type DWord
        Write-Ok ("{0} -> 172800 (48h). Prima: '{1}'" -f $p, $v)
    }
}

$null = Invoke-W32tm @('/config', '/update')
Write-Info "Riavvio W32Time..."
Restart-Service -Name w32time -Force
Write-Ok "Servizio riavviato."

# ---------------------------------------------------------------
# 6. Resync + verifica
# ---------------------------------------------------------------
Write-Step "[6/7] Risincronizzazione e verifica..."

$ok = $false
for ($i = 1; $i -le 5; $i++) {
    Start-Sleep -Seconds 3
    $rs = Invoke-W32tm @('/resync', '/rediscover')
    if ($rs.Code -eq 0) { $ok = $true; break }
}
if ($ok) { Write-Ok "Resync OK." } else { Write-Warn "Resync non riuscito: $($rs.Out)" }

Start-Sleep -Seconds 2
$src = (Invoke-W32tm @('/query', '/source')).Out
Write-Info "Source: $src"
if ($src -match 'LOCL|Free-running|Local CMOS') {
    Write-Err "Sorgente ancora LOCALE: sync non riuscita (UDP 123 / policy)."
} elseif ($NtpServers | Where-Object { $src -like "$_*" }) {
    Write-Ok "Sorgente NTP esterna attiva."
} else {
    Write-Warn "Sorgente inattesa: verifica."
}

Write-Host "`n    --- w32tm /query /status /verbose ---" -ForegroundColor Gray
(Invoke-W32tm @('/query', '/status', '/verbose')).Out -split "`n" | ForEach-Object { Write-Info $_ }

Write-Host "`n    --- w32tm /query /configuration (Policy vs Local) ---" -ForegroundColor Gray
(Invoke-W32tm @('/query', '/configuration')).Out -split "`n" |
    Where-Object { $_ -match '^(Type|NtpServer|Enabled|MaxPosPhaseCorrection|MaxNegPhaseCorrection|AnnounceFlags)\s*:' } |
    ForEach-Object { Write-Info $_ }

Write-Host "`n    --- w32tm /monitor ---" -ForegroundColor Gray
$dcNames = @()
try { $dcNames = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName) } catch { }
$monArgs = @('/monitor')
if ($dcNames.Count -gt 0) { $monArgs += "/computers:$($dcNames -join ',')" }
(Invoke-W32tm $monArgs).Out -split "`n" | ForEach-Object { Write-Info $_ }

# ---------------------------------------------------------------
# 7. Ricerca GPO con setting W32Time (solo lettura)
# ---------------------------------------------------------------
if (-not $SkipGpoScan) {
    Write-Step "[7/7] Ricerca GPO con setting Windows Time (solo lettura)..."
    try {
        Import-Module GroupPolicy -ErrorAction Stop
        $targets = New-Object System.Collections.Generic.List[string]
        try {
            foreach ($dc in @(Get-ADDomainController -Filter *)) {
                $ou = $dc.ComputerObjectDN -replace '^CN=[^,]+,', ''
                if ($ou -and -not $targets.Contains($ou)) { $targets.Add($ou) }
            }
        } catch { }
        if ($targets.Count -eq 0) { $targets.Add(([ADSI]'LDAP://RootDSE').defaultNamingContext.ToString()) }

        $seen = @{}
        foreach ($t in $targets) {
            Write-Info "Target: $t"
            foreach ($link in (Get-GPInheritance -Target $t).InheritedGpoLinks) {
                if ($seen.ContainsKey($link.GpoId)) { continue }
                $seen[$link.GpoId] = $true
                $vals = @()
                foreach ($sub in @('Parameters','TimeProviders\NtpClient','Config')) {
                    try {
                        Get-GPRegistryValue -Guid $link.GpoId -Key "$gpPolBase\$sub" -ErrorAction Stop |
                            Where-Object { $_.ValueName } |
                            ForEach-Object { $vals += ("{0}\{1}={2}" -f $sub, $_.ValueName, $_.Value) }
                    } catch { }
                }
                if ($vals.Count -gt 0) {
                    Write-Err ("GPO '{0}' (link su {1}, enforced={2}): {3}" -f $link.DisplayName, $link.Target, $link.Enforced, ($vals -join '; '))
                } else {
                    Write-Host ("    GPO '{0}': nessun setting W32Time" -f $link.DisplayName) -ForegroundColor DarkGray
                }
            }
        }
        Write-Info "Nota: GPO linkate a livello di Sito non sono coperte; in dubbio: gpresult /scope computer /h gp.html"
    } catch {
        Write-Warn "Modulo GroupPolicy non disponibile: usa gpresult /scope computer /h gp.html"
    }
}

# ---------------------------------------------------------------
# Riepilogo
# ---------------------------------------------------------------
$polNow = @(Get-PolicyValues)
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
if (($polNow | Where-Object { $_.Key -eq 'Parameters' -and $_.Name -eq 'Type' -and $_.Value -ne 'NTP' })) {
    Write-Host " ESITO: una GPO impone ancora Type<>NTP sul PDC. Correggila" -ForegroundColor Red
    Write-Host " (WMI filter PDC o esclusione), gpupdate /force, poi rilancia." -ForegroundColor Red
} elseif ($src -match 'LOCL|Free-running|Local CMOS') {
    Write-Host " ESITO: config corretta ma nessuna sync. Verifica UDP 123 in uscita." -ForegroundColor Yellow
} else {
    Write-Host " ESITO: PDC sincronizzato con sorgente esterna." -ForegroundColor Green
    Write-Host " Sugli altri DC: w32tm /config /syncfromflags:domhier /update" -ForegroundColor Green
    Write-Host "                 w32tm /resync /rediscover" -ForegroundColor Green
}
Write-Host "================================================================" -ForegroundColor Cyan
