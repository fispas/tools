<#
.SYNOPSIS
    Inventario in sola lettura delle GPO che agiscono sul servizio Ora di Windows.

.DESCRIPTION
    Scansiona tutte le GPO del dominio (anche non collegate) e cerca: modelli
    amministrativi "Servizio Ora di Windows", valori registry.pol sotto W32Time,
    preferenze GPP (Registro W32Time/VMICTimeProvider, Servizi w32time e
    vmictimesync, attivita' pianificate con w32tm), script e file in
    SYSVOL/NETLOGON che usano w32tm/W32Time.
    Per ogni GPO: link (dominio, OU, siti), link disattivati/enforced, filtro WMI
    con query, filtro di protezione (incluse le DENY), stato GPO e applicazione
    effettiva al computer corrente (gpresult). In coda lo stato W32Time locale
    (valori da criterio e locali). Non modifica nulla.

.PARAMETER Domain
    Dominio da analizzare. Default: dominio dell'utente corrente.
.PARAMETER OutputPath
    Cartella per report HTML e CSV. Default: cartella dello script.
.PARAMETER SkipSysvolScan
    Non analizza il contenuto degli script in SYSVOL/NETLOGON.
.PARAMETER SkipRsop
    Non calcola l'applicazione effettiva al computer corrente.

.EXAMPLE
    .\Get-TimeSyncGpoInventory.ps1
.EXAMPLE
    .\Get-TimeSyncGpoInventory.ps1 -Domain contoso.local -OutputPath C:\Temp

.NOTES
    Versione: 1.0.0
    Repo:     fispas/tools
#>

[CmdletBinding()]
param(
    [string]$Domain = $env:USERDNSDOMAIN,
    [string]$OutputPath = $(if ($PSScriptRoot) { $PSScriptRoot } else { [Environment]::GetFolderPath('Desktop') }),
    [switch]$SkipSysvolScan,
    [switch]$SkipRsop
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

if (-not $Domain) { Write-Host "Dominio non rilevato: usa -Domain." -ForegroundColor Red; return }
try { Import-Module GroupPolicy -ErrorAction Stop } catch {
    Write-Host "Modulo GroupPolicy assente: installa RSAT 'Gestione Criteri di gruppo'." -ForegroundColor Red; return
}

$textPattern  = 'w32tm|W32Time|NT5DS|NtpServer|VMICTimeProvider|vmictimesync'
$catPattern   = 'Windows Time|Ora di Windows|W32Time|\bNTP\b'
$keyPattern   = 'W32Time|VMICTimeProvider|vmictimesync'
$svcPattern   = '^(w32time|vmictimesync)$'

function Get-Child([System.Xml.XmlNode]$Node, [string]$Name) {
    $c = $Node.SelectSingleNode("*[local-name()='$Name']")
    if ($c) { $c.InnerText }
}
function Get-Nodes([System.Xml.XmlNode]$Node, [string]$Name) {
    @($Node.SelectNodes(".//*[local-name()='$Name']"))
}
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $o = (& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $old }
    $o
}

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " INVENTARIO GPO TIME SYNC - $Domain  (da $env:COMPUTERNAME)" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

# ---------------------------------------------------------------
# Contesto AD: DN dominio, link GPO sui siti
# ---------------------------------------------------------------
$rootDse = [ADSI]"LDAP://$Domain/RootDSE"
$domDn   = "$($rootDse.defaultNamingContext)"
$cfgDn   = "$($rootDse.configurationNamingContext)"

$siteLinks = @{}
try {
    $ds = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$Domain/CN=Sites,$cfgDn", '(objectClass=site)')
    [void]$ds.PropertiesToLoad.AddRange(@('name','gPLink'))
    foreach ($s in $ds.FindAll()) {
        $gl = "$($s.Properties['gplink'])"
        foreach ($m in [regex]::Matches($gl, '\{([0-9A-Fa-f-]{36})\};(\d)')) {
            $gid = $m.Groups[1].Value.ToLower()
            $opt = [int]$m.Groups[2].Value   # 1 = link disattivato, 2 = enforced
            $txt = "Sito: $($s.Properties['name'][0])"
            if ($opt -band 1) { $txt += ' [link disattivato]' }
            if ($opt -band 2) { $txt += ' [enforced]' }
            if (-not $siteLinks.ContainsKey($gid)) { $siteLinks[$gid] = @() }
            $siteLinks[$gid] += $txt
        }
    }
} catch { Write-Host "    Lettura link di sito non riuscita: $($_.Exception.Message)" -ForegroundColor Yellow }

# ---------------------------------------------------------------
# RSoP di questo computer
# ---------------------------------------------------------------
$rsopMap = @{}
if (-not $SkipRsop) {
    Write-Host "`n[1/3] RSoP computer locale (gpresult)..." -ForegroundColor Yellow
    $rsopFile = Join-Path $env:TEMP ("rsop_{0}.xml" -f $env:COMPUTERNAME)
    $null = Invoke-Native 'gpresult.exe' @('/scope', 'computer', '/x', $rsopFile, '/f')
    if (Test-Path $rsopFile) {
        try {
            $rsop = New-Object System.Xml.XmlDocument
            $rsop.Load($rsopFile)
            foreach ($g in $rsop.SelectNodes("//*[local-name()='ComputerResults']/*[local-name()='GPO']")) {
                $id = $g.SelectSingleNode("*[local-name()='Path']/*[local-name()='Identifier']")
                if (-not $id) { continue }
                $gid = $id.InnerText.Trim('{}').ToLower()
                $denied   = (Get-Child $g 'AccessDenied')  -eq 'true'
                $fltOk    = (Get-Child $g 'FilterAllowed') -ne 'false'
                $valid    = (Get-Child $g 'IsValid')       -ne 'false'
                $applied  = @($g.SelectNodes("*[local-name()='Link']/*[local-name()='AppliedOrder']") | Where-Object { $_.InnerText -ne '0' }).Count -gt 0
                $rsopMap[$gid] =
                    if ($denied)          { 'NO - negata (filtro di protezione)' }
                    elseif (-not $fltOk)  { 'NO - negata (filtro WMI)' }
                    elseif (-not $valid)  { 'NO - non valida' }
                    elseif ($applied)     { 'SI' }
                    else                  { 'NO' }
            }
            Write-Host ("    GPO valutate su questo computer: {0}" -f $rsopMap.Count) -ForegroundColor Green
        } catch { Write-Host "    Parsing RSoP non riuscito: $($_.Exception.Message)" -ForegroundColor Yellow }
    } else { Write-Host "    gpresult non ha prodotto output (serve shell elevata)." -ForegroundColor Yellow }
}

# ---------------------------------------------------------------
# Scansione GPO
# ---------------------------------------------------------------
Write-Host "`n[2/3] Scansione di tutte le GPO del dominio..." -ForegroundColor Yellow

$gpos    = @(Get-GPO -All -Domain $Domain | Sort-Object DisplayName)
$sysvol  = "\\$Domain\SYSVOL\$Domain\Policies"
$rows    = New-Object System.Collections.Generic.List[object]
$summary = New-Object System.Collections.Generic.List[object]
$i = 0

foreach ($g in $gpos) {
    $i++
    Write-Progress -Activity 'Scansione GPO' -Status $g.DisplayName -PercentComplete ($i * 100 / $gpos.Count)
    $gidL = $g.Id.ToString().ToLower()
    $findings = @()

    try {
        $raw = Get-GPOReport -Guid $g.Id -ReportType Xml -Domain $Domain
        $xml = New-Object System.Xml.XmlDocument
        $xml.LoadXml($raw)
    } catch {
        Write-Host ("    {0}: report non leggibile ({1})" -f $g.DisplayName, $_.Exception.Message) -ForegroundColor Yellow
        continue
    }

    # Modelli amministrativi
    foreach ($p in Get-Nodes $xml 'Policy') {
        $cat = Get-Child $p 'Category'; $name = Get-Child $p 'Name'
        if ("$cat $name" -notmatch $catPattern) { continue }
        $vals = @()
        foreach ($sub in $p.ChildNodes) {
            if ($sub.LocalName -in @('EditText','Numeric','DropDownList','CheckBox')) {
                $v = @((Get-Child $sub 'Value'), (Get-Child $sub 'State')) | Where-Object { $_ } | Select-Object -First 1
                $vals += ("{0}={1}" -f (Get-Child $sub 'Name'), $v)
            }
        }
        $findings += [pscustomobject]@{ Tipo = 'Modello amministrativo'; Impostazione = "$cat > $name"; Valore = ("{0} {1}" -f (Get-Child $p 'State'), ($vals -join '; ')).Trim() }
    }

    # Registro extra (registry.pol fuori ADMX)
    foreach ($r in Get-Nodes $xml 'RegistrySetting') {
        $kp = Get-Child $r 'KeyPath'
        if ($kp -notmatch $keyPattern) { continue }
        $v = $r.SelectSingleNode("*[local-name()='Value']")
        $vv = ''
        if ($v) {
            $data = @('Number','String','Binary') | ForEach-Object { Get-Child $v $_ } | Where-Object { $_ } | Select-Object -First 1
            $vv = "{0}={1}" -f (Get-Child $v 'Name'), $data
        }
        $findings += [pscustomobject]@{ Tipo = 'Registro (registry.pol)'; Impostazione = $kp; Valore = $vv }
    }

    # GPP Registro
    foreach ($r in Get-Nodes $xml 'Registry') {
        $pr = $r.SelectSingleNode("*[local-name()='Properties']")
        if (-not $pr -or $pr.GetAttribute('key') -notmatch $keyPattern) { continue }
        $act = @{ C = 'Crea'; R = 'Sostituisci'; U = 'Aggiorna'; D = 'Elimina' }[$pr.GetAttribute('action')]
        $val = "{0} {1}={2} ({3})" -f $act, $pr.GetAttribute('name'), $pr.GetAttribute('value'), $pr.GetAttribute('type')
        $flt = $r.SelectSingleNode("*[local-name()='Filters']")
        if ($flt -and $flt.HasChildNodes) { $val += ' [targeting a livello di elemento]' }
        if ($r.GetAttribute('disabled') -eq '1') { $val += ' [elemento disattivato]' }
        $findings += [pscustomobject]@{ Tipo = 'GPP Registro'; Impostazione = ("{0}\{1}" -f $pr.GetAttribute('hive'), $pr.GetAttribute('key')); Valore = $val }
    }

    # GPP Servizi
    foreach ($s in Get-Nodes $xml 'NTService') {
        $pr = $s.SelectSingleNode("*[local-name()='Properties']")
        if (-not $pr -or $pr.GetAttribute('serviceName') -notmatch $svcPattern) { continue }
        $findings += [pscustomobject]@{ Tipo = 'GPP Servizio'; Impostazione = $pr.GetAttribute('serviceName'); Valore = ("avvio={0} azione={1}" -f $pr.GetAttribute('startupType'), $pr.GetAttribute('serviceAction')) }
    }

    # GPP Attivita' pianificate
    foreach ($tn in @('Task','TaskV2','ImmediateTask','ImmediateTaskV2')) {
        foreach ($t in Get-Nodes $xml $tn) {
            if ($t.OuterXml -notmatch $textPattern) { continue }
            $findings += [pscustomobject]@{ Tipo = "GPP Attivita' pianificata"; Impostazione = $t.GetAttribute('name'); Valore = ([regex]::Match($t.OuterXml, "(?i).{0,60}($textPattern).{0,60}").Value) }
        }
    }

    # Script
    foreach ($s in Get-Nodes $xml 'Script') {
        $cmd = Get-Child $s 'Command'; $par = Get-Child $s 'Parameters'
        if ("$cmd $par" -match $textPattern) {
            $findings += [pscustomobject]@{ Tipo = 'Script (' + (Get-Child $s 'Type') + ')'; Impostazione = $cmd; Valore = $par }
        }
    }

    # File in SYSVOL della GPO (contenuto degli script)
    if (-not $SkipSysvolScan) {
        $gDir = Join-Path $sysvol ("{" + $g.Id + "}")
        if (Test-Path $gDir) {
            Get-ChildItem $gDir -Recurse -File -Include *.ps1,*.psm1,*.bat,*.cmd,*.vbs,*.js,*.wsf -ErrorAction SilentlyContinue |
                Select-String -Pattern $textPattern -ErrorAction SilentlyContinue |
                ForEach-Object {
                    $findings += [pscustomobject]@{ Tipo = 'File SYSVOL'; Impostazione = ($_.Path -replace [regex]::Escape($gDir), '...'); Valore = ("riga {0}: {1}" -f $_.LineNumber, $_.Line.Trim()) }
                }
        }
    }

    # Fallback: testo nel report non riconosciuto dai parser sopra
    if ($findings.Count -eq 0 -and $raw -match $textPattern) {
        $findings += [pscustomobject]@{ Tipo = 'Altro (testo nel report)'; Impostazione = '-'; Valore = ([regex]::Match($raw, "(?i).{0,80}($textPattern).{0,80}").Value) }
    }

    if ($findings.Count -eq 0) { continue }

    # Metadati GPO
    $links = @()
    foreach ($l in Get-Nodes $xml 'LinksTo') {
        $t = Get-Child $l 'SOMPath'
        if ((Get-Child $l 'Enabled') -eq 'false')   { $t += ' [link disattivato]' }
        if ((Get-Child $l 'NoOverride') -eq 'true') { $t += ' [enforced]' }
        $links += $t
    }
    if ($siteLinks.ContainsKey($gidL)) { $links += $siteLinks[$gidL] }
    $links = @($links | Select-Object -Unique)
    if ($links.Count -eq 0) { $links = @('(nessun link)') }

    $wmi = '-'
    if ($g.WmiFilter) {
        $wmi = $g.WmiFilter.Name
        try {
            $fid = [regex]::Match($g.WmiFilter.Path, '\{[0-9A-Fa-f-]{36}\}').Value
            $parm = "$(([ADSI]"LDAP://$Domain/CN=$fid,CN=SOM,CN=WMIPolicy,CN=System,$domDn").'msWMI-Parm2')"
            $q = [regex]::Match($parm, 'WQL;[^;]+;([^;]+);').Groups[1].Value
            if ($q) { $wmi += " -> $q" }
        } catch { }
    }

    $sec = '-'
    try {
        $sec = (@(Get-GPPermission -Guid $g.Id -All -Domain $Domain |
                Where-Object { $_.Permission -eq 'GpoApply' -or $_.Denied } |
                ForEach-Object { if ($_.Denied) { "DENY: $($_.Trustee.Name)" } else { $_.Trustee.Name } }) -join ', ')
    } catch { }

    $applied = if ($SkipRsop) { 'n/d' } elseif ($rsopMap.ContainsKey($gidL)) { $rsopMap[$gidL] } else { 'NO (non in ambito)' }

    $summary.Add([pscustomobject]@{
        GPO = $g.DisplayName; Guid = $g.Id; Stato = "$($g.GpoStatus)"; Modificata = $g.ModificationTime
        Link = ($links -join ' | '); FiltroWMI = $wmi; FiltroProtezione = $sec; ApplicataQui = $applied; Impostazioni = $findings.Count
    })
    foreach ($f in $findings) {
        $rows.Add([pscustomobject]@{ GPO = $g.DisplayName; ApplicataQui = $applied; Tipo = $f.Tipo; Impostazione = $f.Impostazione; Valore = $f.Valore })
    }
}
Write-Progress -Activity 'Scansione GPO' -Completed

# NETLOGON (script referenziati fuori dalle GPO)
$netlogonHits = @()
if (-not $SkipSysvolScan) {
    try {
        $netlogonHits = @(Get-ChildItem "\\$Domain\NETLOGON" -Recurse -File -Include *.ps1,*.psm1,*.bat,*.cmd,*.vbs,*.js,*.wsf -ErrorAction SilentlyContinue |
            Select-String -Pattern $textPattern -ErrorAction SilentlyContinue |
            ForEach-Object { [pscustomobject]@{ File = $_.Path; Riga = $_.LineNumber; Testo = $_.Line.Trim() } })
    } catch { }
}

# Output console
Write-Host ("    GPO scansionate: {0} - con impostazioni time sync: {1}" -f $gpos.Count, $summary.Count) -ForegroundColor Green
foreach ($s in $summary) {
    $col = if ($s.ApplicataQui -eq 'SI') { 'Yellow' } else { 'White' }
    Write-Host ""
    Write-Host ("  >> {0}" -f $s.GPO) -ForegroundColor $col
    Write-Host ("     Applicata qui : {0}" -f $s.ApplicataQui) -ForegroundColor $col
    Write-Host ("     Stato GPO     : {0}   (modificata {1})" -f $s.Stato, $s.Modificata)
    Write-Host ("     Link          : {0}" -f $s.Link)
    Write-Host ("     Filtro WMI    : {0}" -f $s.FiltroWMI)
    Write-Host ("     Protezione    : {0}" -f $s.FiltroProtezione)
    foreach ($r in ($rows | Where-Object { $_.GPO -eq $s.GPO })) {
        Write-Host ("       - [{0}] {1}" -f $r.Tipo, $r.Impostazione) -ForegroundColor Gray
        if ($r.Valore) { Write-Host ("           {0}" -f $r.Valore) -ForegroundColor DarkGray }
    }
}
if ($netlogonHits.Count -gt 0) {
    Write-Host "`n  >> Riferimenti in NETLOGON:" -ForegroundColor Yellow
    $netlogonHits | ForEach-Object { Write-Host ("       {0}:{1}  {2}" -f $_.File, $_.Riga, $_.Testo) -ForegroundColor Gray }
}

# ---------------------------------------------------------------
# Stato effettivo locale
# ---------------------------------------------------------------
Write-Host "`n[3/3] Stato W32Time effettivo su $env:COMPUTERNAME..." -ForegroundColor Yellow
$local = New-Object System.Collections.Generic.List[object]
$polBase = 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time'
if (Test-Path $polBase) {
    foreach ($k in @(Get-Item $polBase) + @(Get-ChildItem $polBase -Recurse)) {
        $p = Get-ItemProperty $k.PSPath
        foreach ($n in ($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
            $local.Add([pscustomobject]@{ Origine = 'Policy'; Chiave = ($k.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM'); Valore = "$($n.Name)=$($n.Value)" })
        }
    }
}
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
$par = Get-ItemProperty "$svc\Parameters" -ErrorAction SilentlyContinue
$vmic = Get-ItemProperty "$svc\TimeProviders\VMICTimeProvider" -ErrorAction SilentlyContinue
$local.Add([pscustomobject]@{ Origine = 'Local'; Chiave = 'W32Time\Parameters'; Valore = "Type=$($par.Type)" })
$local.Add([pscustomobject]@{ Origine = 'Local'; Chiave = 'W32Time\Parameters'; Valore = "NtpServer=$($par.NtpServer)" })
if ($vmic) { $local.Add([pscustomobject]@{ Origine = 'Local'; Chiave = 'W32Time\TimeProviders\VMICTimeProvider'; Valore = "Enabled=$($vmic.Enabled)" }) }
$local | ForEach-Object { Write-Host ("    [{0,-6}] {1} : {2}" -f $_.Origine, $_.Chiave, $_.Valore) }

$src = (Invoke-Native 'w32tm.exe' @('/query', '/source')) -join ' '
$cfgLines = @(Invoke-Native 'w32tm.exe' @('/query', '/configuration') | Where-Object { $_ -match '^(Type|NtpServer|AnnounceFlags):' })
Write-Host "    w32tm source : $($src.Trim())"
$cfgLines | ForEach-Object { Write-Host "    w32tm config : $_" }

# ---------------------------------------------------------------
# Report HTML + CSV
# ---------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$csv  = Join-Path $OutputPath "TimeSyncGPO_${Domain}_$stamp.csv"
$html = Join-Path $OutputPath "TimeSyncGPO_${Domain}_$stamp.html"

$rows | Export-Csv -Path $csv -NoTypeInformation -Delimiter ';' -Encoding UTF8

$css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px;color:#222}
h1{font-size:20px}h2{font-size:16px;margin-top:28px;border-bottom:1px solid #ccc}
table{border-collapse:collapse;width:100%;margin-top:8px}
th,td{border:1px solid #ddd;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f2f2f2}tr:nth-child(even){background:#fafafa}
</style>
'@
$body  = "<h1>Inventario GPO Time Sync - $Domain</h1><p>Generato il $(Get-Date -Format 'dd/MM/yyyy HH:mm') da $env:COMPUTERNAME. GPO scansionate: $($gpos.Count). Con impostazioni time sync: $($summary.Count).</p>"
$body += '<h2>GPO</h2>'      + ($summary | Select-Object GPO, ApplicataQui, Stato, Link, FiltroWMI, FiltroProtezione, Impostazioni, Modificata | ConvertTo-Html -Fragment)
$body += '<h2>Impostazioni</h2>' + ($rows | ConvertTo-Html -Fragment)
if ($netlogonHits.Count -gt 0) { $body += '<h2>NETLOGON</h2>' + ($netlogonHits | ConvertTo-Html -Fragment) }
$body += "<h2>Stato effettivo su $env:COMPUTERNAME</h2>" + ($local | ConvertTo-Html -Fragment)
$body += "<p>w32tm source: $([System.Net.WebUtility]::HtmlEncode($src.Trim()))<br>" + (($cfgLines | ForEach-Object { [System.Net.WebUtility]::HtmlEncode($_) }) -join '<br>') + '</p>'
ConvertTo-Html -Head $css -Body $body -Title "Time Sync GPO - $Domain" | Out-File -FilePath $html -Encoding UTF8

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Report: $html" -ForegroundColor Cyan
Write-Host " CSV   : $csv" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
