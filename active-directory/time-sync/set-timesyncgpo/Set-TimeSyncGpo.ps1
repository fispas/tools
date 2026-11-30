<#
.SYNOPSIS
    Time sync di dominio gestito tramite GPO: PDC su NTP esterno, altri DC sulla
    gerarchia di dominio, DC virtuali Hyper-V senza VMICTimeProvider.

.DESCRIPTION
    Si esegue una volta per dominio, su un DC (meglio sul PDC Emulator). Rileva
    dominio, foresta, PDC, OU dei DC, DC (con piattaforma) e GPO esistenti.

    Analisi: inventario DC (avvisa per DC fuori dall'OU dei DC e per DC su
    VMware/altri hypervisor) e GPO con impostazioni Windows Time, classificate
    ELIMINA (solo time sync), PULISCI (anche altro o Default Policy: si tolgono
    solo le impostazioni W32Time), MANUALE (script/attivita'/servizi: solo
    segnalate). Nessuna GPO e' preselezionata per la pulizia.

    Crea/aggiorna filtri WMI e GPO collegate all'OU dei DC (filtro associato
    prima del link): PDC (DomainRole = 5, solo dominio radice) con Type=NTP,
    AnnounceFlags=5, UtilizeSslTimeData=0; DC (DomainRole = 4, o >= 4 nei
    domini figli) con Type=NT5DS; DC virtuali Hyper-V con GPP
    VMICTimeProvider\Enabled=0. Se il ruolo PDC viene trasferito la
    configurazione segue il nuovo PDC.

    Backup (Backup-GPO) di ogni GPO toccata, poi eliminazione/pulizia con
    verifica. Verifica finale: gpupdate + resync sul PDC, gpupdate remoto sugli
    altri DC e sorgente ora di ognuno.

.PARAMETER NtpServers
    Server NTP esterni del PDC. Default: ntp1.inrim.it, ntp2.inrim.it,
    0.it.pool.ntp.org, 1.it.pool.ntp.org.
.PARAMETER PeerFlags
    Flag dei peer NTP. Default 0x8 (modalita' client).
.PARAMETER PdcGpoName
    Nome della GPO del PDC.
.PARAMETER DcGpoName
    Nome della GPO dei DC (gerarchia di dominio).
.PARAMETER VmicGpoName
    Nome della GPO dei DC virtuali Hyper-V.
.PARAMETER WmiPdcName
    Nome del filtro WMI del PDC.
.PARAMETER WmiDcName
    Nome del filtro WMI dei DC.
.PARAMETER WmiVdcName
    Nome del filtro WMI dei DC virtuali Hyper-V.
.PARAMETER BackupPath
    Cartella per backup GPO e log. Default: GPO-Backup-TimeSync accanto allo script.
.PARAMETER Cleanup
    Solo -NoGui: elimina/ripulisce tutte le GPO rilevate (non MANUALE).
.PARAMETER CleanupGpo
    Solo -NoGui: elimina/ripulisce solo le GPO indicate.
.PARAMETER NoDcGpo
    Non crea la GPO dei DC.
.PARAMETER NoVmicGpo
    Non crea la GPO dei DC virtuali Hyper-V.
.PARAMETER NoAnnounceReliable
    AnnounceFlags 10 invece di 5 sul PDC.
.PARAMETER KeepSecureTimeSeeding
    Non imposta UtilizeSslTimeData=0 sul PDC.
.PARAMETER NoLocalApply
    Salta gpupdate/resync/verifica finali.
.PARAMETER NoRemoteGpupdate
    Salta il gpupdate remoto sugli altri DC.
.PARAMETER Preview
    Solo -NoGui: mostra il piano senza modificare nulla.
.PARAMETER Yes
    Solo -NoGui: non chiede conferma.
.PARAMETER NoGui
    Esecuzione da console.

.EXAMPLE
    .\Set-TimeSyncGpo.ps1
.EXAMPLE
    .\Set-TimeSyncGpo.ps1 -NoGui -Preview
.EXAMPLE
    .\Set-TimeSyncGpo.ps1 -NoGui -CleanupGpo 'GPO-NTP-Vecchia'
.EXAMPLE
    .\Set-TimeSyncGpo.ps1 -NoGui -Yes -NtpServers 'ntp1.inrim.it','ntp2.inrim.it'

.NOTES
    Versione: 1.4.1
    Repo:     fispas/tools
    Ripristino: Restore-GPO / Import-GPO dalla cartella di backup indicata nel log.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string[]]$NtpServers = @('ntp1.inrim.it', 'ntp2.inrim.it', '0.it.pool.ntp.org', '1.it.pool.ntp.org'),
    [string]$PeerFlags = '0x8',
    [string]$PdcGpoName  = 'GPO-TimeSync-PDC-NTP',
    [string]$DcGpoName   = 'GPO-TimeSync-DC-DomHier',
    [string]$VmicGpoName = 'GPO-TimeSync-VirtualDC-NoVMIC',
    [string]$WmiPdcName  = 'TimeSync - PDC Emulator',
    [string]$WmiDcName   = 'TimeSync - DC gerarchia dominio',
    [string]$WmiVdcName  = 'TimeSync - DC virtuali Hyper-V',
    [string]$BackupPath  = (Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { [Environment]::GetFolderPath('Desktop') }) 'GPO-Backup-TimeSync'),
    [switch]$Cleanup,
    [string[]]$CleanupGpo,
    [switch]$NoDcGpo,
    [switch]$NoVmicGpo,
    [switch]$NoAnnounceReliable,
    [switch]$KeepSecureTimeSeeding,
    [switch]$NoLocalApply,
    [switch]$NoRemoteGpupdate,
    [switch]$Preview,
    [switch]$Yes,
    [switch]$NoGui
)

$ScriptVersion = '1.4.1'
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$script:LogBox  = $null
$script:LogFile = $null
$script:Cands   = @()
$script:Dcs     = @()

$catPattern  = 'Windows Time|Ora di Windows|W32Time|\bNTP\b'
$keyPattern  = 'W32Time|VMICTimeProvider|vmictimesync'
$textPattern = 'w32tm|W32Time|NT5DS|VMICTimeProvider|vmictimesync'
$DdpGuid     = '31b2f340-016d-11d2-945f-00c04fb984f9'
$DdcpGuid    = '6ac1786c-016f-11d2-945f-00c04fb984f9'
$PolBase     = 'HKLM\Software\Policies\Microsoft\W32Time'
$SvcBase     = 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time'
$QueryPdc    = 'SELECT * FROM Win32_ComputerSystem WHERE DomainRole = 5'
$QueryVdc    = "SELECT * FROM Win32_ComputerSystem WHERE Model = 'Virtual Machine' AND Manufacturer = 'Microsoft Corporation' AND DomainRole >= 4"
$NotSynced   = 'LOCL|CMOS|Free-running|esecuzione libera|error'

# ==============================================================================
# Utility
# ==============================================================================
function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line  = "{0} [{1,-4}] {2}" -f (Get-Date -Format 'HH:mm:ss'), $Level, $Msg
    $color = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERR = 'Red'; STEP = 'Cyan' }[$Level]
    if (-not $color) { $color = 'Gray' }
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) { try { Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 } catch { } }
    if ($script:LogBox) {
        $script:LogBox.AppendText($line + [Environment]::NewLine)
        [System.Windows.Forms.Application]::DoEvents()
    }
}

function Invoke-UiPump { if ($script:LogBox) { [System.Windows.Forms.Application]::DoEvents() } }

function Start-Wait([int]$Seconds) {
    for ($i = 0; $i -lt $Seconds; $i++) { Start-Sleep -Seconds 1; Invoke-UiPump }
}

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $o = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) } finally { $ErrorActionPreference = $old }
    $o
}

function Get-Child([System.Xml.XmlNode]$Node, [string]$Name) {
    $c = $Node.SelectSingleNode("*[local-name()='$Name']")
    if ($c) { $c.InnerText }
}
function Get-Nodes([System.Xml.XmlNode]$Node, [string]$Name) {
    @($Node.SelectNodes(".//*[local-name()='$Name']"))
}
function ConvertTo-LdapValue([string]$s) {
    $s.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
}

# ==============================================================================
# Contesto dominio e inventario DC
# ==============================================================================
function Get-DomainContext {
    $d     = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    $root  = $d.Forest.RootDomain.Name
    $pdc   = $d.PdcRoleOwner.Name
    $rdse  = [ADSI]"LDAP://$pdc/RootDSE"
    $domDn = "$($rdse.defaultNamingContext)"
    $dcOu  = $null
    # Contenitore DC tramite well-known GUID (funziona anche se l'OU e' stata rinominata)
    try { $dcOu = "$(([ADSI]"LDAP://$pdc/<WKGUID=a361b2ffffd211d1aa4b00c04fd7d83a,$domDn>").distinguishedName)" } catch { }
    if (-not $dcOu) { $dcOu = "OU=Domain Controllers,$domDn" }
    [pscustomobject]@{
        Dns          = $d.Name
        Pdc          = $pdc
        PdcShort     = ($pdc -split '\.')[0]
        DomDn        = $domDn
        DcOu         = $dcOu
        IsPdc        = (($pdc -split '\.')[0] -ieq $env:COMPUTERNAME)
        ForestRoot   = $root
        IsRootDomain = ($root -ieq $d.Name)
    }
}

function Get-MachinePlatform([string]$Computer) {
    $cs = $null
    $isLocal = (($Computer -split '\.')[0] -ieq $env:COMPUTERNAME)
    try {
        if ($isLocal) { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop }
        else { $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $Computer -OperationTimeoutSec 10 -ErrorAction Stop }
    } catch {
        try {
            $s = New-CimSession -ComputerName $Computer -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 10 -ErrorAction Stop
            try { $cs = Get-CimInstance -CimSession $s -ClassName Win32_ComputerSystem -ErrorAction Stop } finally { Remove-CimSession $s }
        } catch { }
    }
    if (-not $cs) { return [pscustomobject]@{ Kind = 'Sconosciuto'; Text = 'non interrogabile via CIM (WinRM/DCOM)' } }
    $man = "$($cs.Manufacturer)"; $mod = "$($cs.Model)"
    $kind = if ($man -match 'Microsoft' -and $mod -match 'Virtual Machine') { 'Hyper-V' }
            elseif ("$man $mod" -match 'VMware') { 'VMware' }
            elseif ("$man $mod" -match 'QEMU|KVM|Xen|Nutanix|VirtualBox|Proxmox|Parallels|Amazon|Google') { 'Altra VM' }
            else { 'Fisico' }
    [pscustomobject]@{ Kind = $kind; Text = "$man / $mod" }
}

function Get-DcInventory($Ctx) {
    # DC scrivibili (SERVER_TRUST_ACCOUNT) e RODC (PARTIAL_SECRETS_ACCOUNT)
    $flt = '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))'
    $ds = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$($Ctx.Pdc)/$($Ctx.DomDn)", $flt)
    [void]$ds.PropertiesToLoad.AddRange(@('name', 'dNSHostName', 'distinguishedName', 'userAccountControl'))
    $ds.PageSize = 500
    $list = @()
    foreach ($r in $ds.FindAll()) {
        $name = "$($r.Properties['name'][0])"
        $fqdn = "$($r.Properties['dnshostname'][0])"; if (-not $fqdn) { $fqdn = $name }
        $dn   = "$($r.Properties['distinguishedname'][0])"
        $uac  = [int]$r.Properties['useraccountcontrol'][0]
        Invoke-UiPump
        $plat = Get-MachinePlatform $fqdn
        $list += [pscustomobject]@{
            Name = $name; Fqdn = $fqdn; Dn = $dn
            InDcOu = ($dn -like "*,$($Ctx.DcOu)")
            IsRodc = (($uac -band 67108864) -ne 0)
            IsPdc  = ($name -ieq $Ctx.PdcShort)
            Platform = $plat.Kind; Hardware = $plat.Text
        }
    }
    @($list | Sort-Object Name)
}

function Write-DcInventory($Dcs) {
    foreach ($dc in $Dcs) {
        $flags = @(); if ($dc.IsPdc) { $flags += 'PDC' }; if ($dc.IsRodc) { $flags += 'RODC' }
        Write-Log ("  {0,-18} {1,-9} {2,-11} {3}" -f $dc.Name, ($flags -join ','), $dc.Platform, $dc.Hardware)
        if (-not $dc.InDcOu) { Write-Log "      ! fuori dall'OU dei DC ($($dc.Dn)): non ricevera' le GPO del time sync. Spostalo nell'OU Domain Controllers." WARN }
        switch ($dc.Platform) {
            'VMware'   { Write-Log "      ! VM VMware: verifica/disattiva la sincronizzazione ora di VMware Tools (VMwareToolboxCmd.exe timesync status | disable)." WARN }
            'Altra VM' { Write-Log "      ! VM non Hyper-V: disattiva la sincronizzazione ora dell'hypervisor/guest agent su questo DC." WARN }
        }
    }
}

# ==============================================================================
# Analisi GPO esistenti
# ==============================================================================
function Get-GpoTimeSyncInfo($Ctx, $Gpo) {
    $xml = New-Object System.Xml.XmlDocument
    $xml.LoadXml((Get-GPOReport -Guid $Gpo.Id -ReportType Xml -Domain $Ctx.Dns -Server $Ctx.Pdc))
    $hits   = New-Object System.Collections.Generic.List[string]
    $manual = New-Object System.Collections.Generic.List[string]
    $other  = $false
    $xsi    = 'http://www.w3.org/2001/XMLSchema-instance'

    foreach ($ext in $xml.SelectNodes("//*[local-name()='ExtensionData']/*[local-name()='Extension']")) {
        $type = $ext.GetAttribute('type', $xsi)
        if ($type -notmatch 'Registry') {
            $other = $true
            if ($ext.OuterXml -match $textPattern) {
                $snip = [regex]::Match($ext.OuterXml, "(?i).{0,60}($textPattern).{0,60}").Value
                $snip = (($snip -replace '<[^>]*>', ' ') -replace '\s+', ' ').Trim()
                $manual.Add(("{0}: ...{1}..." -f ($type -replace '^.*:', ''), $snip))
            }
            continue
        }
        foreach ($p in Get-Nodes $ext 'Policy') {
            if ("$(Get-Child $p 'Category') $(Get-Child $p 'Name')" -match $catPattern) {
                $hits.Add("Modello amm.: $(Get-Child $p 'Name') ($(Get-Child $p 'State'))")
            } else { $other = $true }
        }
        foreach ($r in Get-Nodes $ext 'RegistrySetting') {
            $kp = Get-Child $r 'KeyPath'
            if ($kp -match $keyPattern) { $hits.Add("Registro: $kp") } else { $other = $true }
        }
        foreach ($r in Get-Nodes $ext 'Registry') {
            $pr = $r.SelectSingleNode("*[local-name()='Properties']")
            if (-not $pr) { continue }
            if ($pr.GetAttribute('key') -match $keyPattern) {
                $hits.Add(("GPP: {0}\{1}={2}" -f $pr.GetAttribute('key'), $pr.GetAttribute('name'), $pr.GetAttribute('value')))
            } else { $other = $true }
        }
    }

    # Contenuto degli script della GPO in SYSVOL
    $gDir = "\\$($Ctx.Dns)\SYSVOL\$($Ctx.Dns)\Policies\{$($Gpo.Id)}"
    foreach ($sub in @('Machine\Scripts', 'User\Scripts')) {
        $p = Join-Path $gDir $sub
        if (Test-Path $p) {
            Get-ChildItem $p -Recurse -File -Include *.ps1, *.psm1, *.bat, *.cmd, *.vbs, *.js, *.wsf -ErrorAction SilentlyContinue |
                Select-String -Pattern $textPattern -ErrorAction SilentlyContinue |
                ForEach-Object { $manual.Add("Script $($_.Filename) riga $($_.LineNumber): $($_.Line.Trim())") }
        }
    }

    $links = @(Get-Nodes $xml 'LinksTo' | ForEach-Object {
        $t = Get-Child $_ 'SOMPath'
        if ((Get-Child $_ 'Enabled') -eq 'false') { $t += ' (link disattivato)' }
        $t
    })
    [pscustomobject]@{ Hits = @($hits | Select-Object -Unique); Manual = @($manual | Select-Object -Unique); Other = $other; Links = $links }
}

function Find-TimeSyncGpo($Ctx, [string[]]$ExcludeNames) {
    $list = @()
    $all  = @(Get-GPO -All -Domain $Ctx.Dns -Server $Ctx.Pdc | Sort-Object DisplayName)
    $n = 0
    foreach ($g in $all) {
        $n++
        if ($n % 10 -eq 0) { Write-Log "  ... $n/$($all.Count) GPO analizzate" }
        Invoke-UiPump
        if ($ExcludeNames -contains $g.DisplayName) { continue }
        try { $info = Get-GpoTimeSyncInfo $Ctx $g } catch {
            Write-Log ("  {0}: report non leggibile ({1})" -f $g.DisplayName, $_.Exception.Message) WARN
            continue
        }
        if ($info.Hits.Count -eq 0 -and $info.Manual.Count -eq 0) { continue }
        $gid  = $g.Id.ToString().ToLower()
        $mode = if ($info.Manual.Count -gt 0) { 'Manuale' }
                elseif (($gid -eq $DdpGuid) -or ($gid -eq $DdcpGuid) -or $info.Other) { 'Pulisci' }
                else { 'Elimina' }
        $list += [pscustomobject]@{ Name = $g.DisplayName; Guid = $g.Id; Mode = $mode; Hits = $info.Hits; Manual = $info.Manual; Links = $info.Links }
    }
    $list
}

function Write-Candidates($Cands) {
    if (@($Cands).Count -eq 0) { Write-Log "  Nessuna GPO (oltre a quelle dello script) con impostazioni W32Time." OK; return }
    foreach ($c in $Cands) {
        $lvl = if ($c.Mode -eq 'Manuale') { 'WARN' } else { 'INFO' }
        Write-Log ("  [{0}] {1}" -f $c.Mode.ToUpper(), $c.Name) $lvl
        Write-Log ("      link: {0}" -f $(if ($c.Links.Count) { $c.Links -join ' | ' } else { '(nessuno)' }))
        $c.Hits   | ForEach-Object { Write-Log "      - $_" }
        $c.Manual | ForEach-Object { Write-Log "      ! $_  (da gestire a mano)" WARN }
    }
}

# ==============================================================================
# Test NTP
# ==============================================================================
function Test-NtpServers([string[]]$Servers) {
    $res = @()
    foreach ($s in $Servers) {
        Invoke-UiPump
        $out  = Invoke-Native 'w32tm.exe' @('/stripchart', "/computer:$s", '/samples:2', '/dataonly')
        $line = @($out | Where-Object { $_ -match '^\d{1,2}:\d{2}:\d{2}[^,]*,' }) | Select-Object -Last 1
        if ($line -and $line -notmatch 'error') {
            $txt = ($line -split ',', 2)[1].Trim()
            $off = $null
            $m = [regex]::Match($txt, '([+-]?\d+)[\.,](\d+)s')
            if ($m.Success) { $off = [double]::Parse("$($m.Groups[1].Value).$($m.Groups[2].Value)", [Globalization.CultureInfo]::InvariantCulture) }
            Write-Log ("  {0,-24} risponde, scarto di questo computer {1}" -f $s, $txt) OK
            $res += [pscustomobject]@{ Server = $s; Ok = $true; Offset = $off }
        } else {
            Write-Log ("  {0,-24} NON risponde: {1}" -f $s, (($out | Where-Object { $_ }) | Select-Object -Last 1)) WARN
            $res += [pscustomobject]@{ Server = $s; Ok = $false; Offset = $null }
        }
    }
    $res
}

# ==============================================================================
# Filtri WMI
# ==============================================================================
function Get-WmiFilterUsers($Ctx, [string]$FilterId) {
    $ds = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$($Ctx.Pdc)/CN=Policies,CN=System,$($Ctx.DomDn)", "(&(objectClass=groupPolicyContainer)(gPCWMIFilter=*$FilterId*))")
    [void]$ds.PropertiesToLoad.Add('displayName')
    @($ds.FindAll() | ForEach-Object { "$($_.Properties['displayname'][0])" })
}

function Get-OrCreateWmiFilter {
    param($Ctx, [string]$Name, [string]$Query, [string]$Desc, [string[]]$OwnGpoNames)
    $somDn = "CN=SOM,CN=WMIPolicy,CN=System,$($Ctx.DomDn)"
    $parm2 = "1;3;10;$($Query.Length);WQL;root\CIMv2;$Query;"
    $now   = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss.ffffff') + '-000'

    $ds  = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$($Ctx.Pdc)/$somDn", "(&(objectClass=msWMI-Som)(msWMI-Name=$(ConvertTo-LdapValue $Name)))")
    $res = $ds.FindOne()
    if ($res) {
        $o  = $res.GetDirectoryEntry()
        $id = "$($o.Properties['msWMI-ID'].Value)"
        if ("$($o.Properties['msWMI-Parm2'].Value)" -ne $parm2) {
            $users = @(Get-WmiFilterUsers $Ctx $id | Where-Object { $OwnGpoNames -notcontains $_ })
            if ($users.Count -gt 0) {
                throw "Il filtro WMI '$Name' esiste gia' con una query diversa ed e' usato da: $($users -join ', '). Scegli un altro nome per il filtro."
            }
            $o.Put('msWMI-Parm2', $parm2); $o.Put('msWMI-ChangeDate', $now); $o.SetInfo()
            Write-Log "  Filtro WMI '$Name' esistente: query aggiornata ($Query)." OK
        } else { Write-Log "  Filtro WMI '$Name' esistente e corretto." }
        return $id
    }

    $guid = '{' + [guid]::NewGuid().ToString().ToUpper() + '}'
    $cont = [ADSI]"LDAP://$($Ctx.Pdc)/$somDn"
    $o = $cont.Create('msWMI-Som', "CN=$guid")
    $o.Put('msWMI-Name', $Name)
    $o.Put('msWMI-Parm1', $Desc)
    $o.Put('msWMI-Parm2', $parm2)
    $o.Put('msWMI-Author', "$env:USERNAME@$($Ctx.Dns)")
    $o.Put('msWMI-ID', $guid)
    $o.Put('instanceType', 4)
    $o.Put('showInAdvancedViewOnly', 'TRUE')
    $o.Put('msWMI-ChangeDate', $now)
    $o.Put('msWMI-CreationDate', $now)
    $o.SetInfo()
    Write-Log "  Filtro WMI '$Name' creato: $Query" OK
    $guid
}

function Set-GpoWmiFilter {
    param($Ctx, $Gpo, [string]$FilterName, [string]$FilterGuid)
    if ($FilterGuid -and $FilterGuid -notmatch '^\{') { $FilterGuid = "{$FilterGuid}" }
    $dom = New-Object Microsoft.GroupPolicy.GPDomain($Ctx.Dns, $Ctx.Pdc)
    $all = @($dom.SearchWmiFilters((New-Object Microsoft.GroupPolicy.GPSearchCriteria)))
    $wf  = $all | Where-Object {
        ($FilterName -and $_.Name -eq $FilterName) -or ($FilterGuid -and $_.Path -match [regex]::Escape($FilterGuid))
    } | Select-Object -First 1
    if (-not $wf) {
        throw ("filtro WMI non trovato (nome '{0}', guid '{1}'). Filtri presenti: {2}" -f $FilterName, $FilterGuid, (($all | ForEach-Object { $_.Name }) -join ', '))
    }
    $gp = $dom.GetGpo([guid]$Gpo.Id)
    $gp.WmiFilter = $wf
    $check = (New-Object Microsoft.GroupPolicy.GPDomain($Ctx.Dns, $Ctx.Pdc)).GetGpo([guid]$Gpo.Id).WmiFilter
    if (-not $check -or $check.Name -ne $wf.Name) { throw "il filtro risulta non associato dopo la scrittura" }
    Write-Log "  Filtro WMI '$($wf.Name)' associato a '$($Gpo.DisplayName)'." OK
}

# ==============================================================================
# GPO: creazione, link, valori
# ==============================================================================
function Get-OrCreateGpo($Ctx, [string]$Name, [string]$Comment) {
    $g = $null
    try { $g = Get-GPO -Name $Name -Domain $Ctx.Dns -Server $Ctx.Pdc -ErrorAction Stop } catch { }
    if ($g) { Write-Log "  GPO '$Name' esistente: la aggiorno." }
    else {
        $g = New-GPO -Name $Name -Comment $Comment -Domain $Ctx.Dns -Server $Ctx.Pdc
        Write-Log "  GPO '$Name' creata." OK
    }
    try { $g.GpoStatus = [Microsoft.GroupPolicy.GpoStatus]::UserSettingsDisabled } catch {
        Write-Log "  Impossibile disattivare la parte Utente: $($_.Exception.Message)" WARN
    }
    $g
}

function Set-GpoLinkSafe($Ctx, $Gpo, [string]$Target) {
    $existing = @((Get-GPInheritance -Target $Target -Domain $Ctx.Dns -Server $Ctx.Pdc).GpoLinks | Where-Object { $_.GpoId -eq $Gpo.Id })
    if ($existing.Count -gt 0) {
        if (-not $existing[0].Enabled) {
            Set-GPLink -Guid $Gpo.Id -Target $Target -LinkEnabled Yes -Domain $Ctx.Dns -Server $Ctx.Pdc | Out-Null
            Write-Log "  Link su $Target riattivato." OK
        } else { Write-Log "  Link su $Target gia' presente." }
    } else {
        New-GPLink -Guid $Gpo.Id -Target $Target -LinkEnabled Yes -Domain $Ctx.Dns -Server $Ctx.Pdc | Out-Null
        Write-Log "  Link creato su $Target." OK
    }
}

function Set-GpoFilterThenLink {
    param($Ctx, $Gpo, [string]$FilterName, [string]$FilterGuid)
    try {
        Set-GpoWmiFilter -Ctx $Ctx -Gpo $Gpo -FilterName $FilterName -FilterGuid $FilterGuid
    } catch {
        try {
            $l = @((Get-GPInheritance -Target $Ctx.DcOu -Domain $Ctx.Dns -Server $Ctx.Pdc).GpoLinks | Where-Object { $_.GpoId -eq $Gpo.Id })
            if ($l.Count -gt 0) {
                Set-GPLink -Guid $Gpo.Id -Target $Ctx.DcOu -LinkEnabled No -Domain $Ctx.Dns -Server $Ctx.Pdc | Out-Null
                Write-Log "  Link di '$($Gpo.DisplayName)' DISATTIVATO per sicurezza (filtro non associato)." WARN
            }
        } catch { }
        Write-Log "  Associa a mano il filtro '$FilterName' in GPMC (scheda Ambito) e riattiva il link." WARN
        throw "Associazione filtro WMI fallita: $($_.Exception.Message)"
    }
    Set-GpoLinkSafe $Ctx $Gpo $Ctx.DcOu
}

function Set-GpReg($Ctx, $Gpo, [string]$Key, [string]$Name, [string]$Type, $Value) {
    Set-GPRegistryValue -Guid $Gpo.Id -Domain $Ctx.Dns -Server $Ctx.Pdc -Key $Key -ValueName $Name -Type $Type -Value $Value | Out-Null
    Write-Log ("    {0}\{1} = {2}" -f ($Key -replace '^HKLM\\Software\\Policies\\Microsoft\\', ''), $Name, $Value)
}

function Get-PeerString($Cfg) { ($Cfg.NtpServers | ForEach-Object { "$_,$($Cfg.PeerFlags)" }) -join ' ' }

function Set-NtpClientCommon($Ctx, $Gpo) {
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'Enabled' DWord 1
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'CrossSiteSyncFlags' DWord 2
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'ResolvePeerBackoffMinutes' DWord 15
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'ResolvePeerBackoffMaxTimes' DWord 7
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'SpecialPollInterval' DWord 3600
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpClient" 'EventLogFlags' DWord 0
    Set-GpReg $Ctx $Gpo "$PolBase\TimeProviders\NtpServer" 'Enabled' DWord 1
}

function Get-GlobalConfig($Cfg) {
    $g = [ordered]@{
        FrequencyCorrectRate = 4; HoldPeriod = 5; LargePhaseOffset = 50000000; MaxAllowedPhaseOffset = 300
        MaxNegPhaseCorrection = 172800; MaxPosPhaseCorrection = 172800; PhaseCorrectRate = 1; PollAdjustFactor = 5
        SpikeWatchPeriod = 900; UpdateInterval = 100; AnnounceFlags = $(if ($Cfg.Announce5) { 5 } else { 10 })
        EventLogFlags = 2; LocalClockDispersion = 10; MaxPollInterval = 10; MinPollInterval = 6
        ChainEntryTimeout = 16; ChainMaxEntries = 128; ChainMaxHostEntries = 4; ChainDisable = 0; ChainLoggingRate = 30
    }
    if ($Cfg.NoSsl) { $g['UtilizeSslTimeData'] = 0 }
    $g
}

function Set-PdcGpo {
    param($Ctx, $Cfg, [string]$FilterName, [string]$FilterGuid)
    $g = Get-OrCreateGpo $Ctx $Cfg.PdcGpoName "PDC Emulator (dominio radice): ora da NTP esterno. Set-TimeSyncGpo v$ScriptVersion, $(Get-Date -Format 'dd/MM/yyyy HH:mm')."
    Write-Log "  Client NTP (Type=NTP), client e server NTP abilitati:"
    Set-GpReg $Ctx $g "$PolBase\Parameters" 'NtpServer' String (Get-PeerString $Cfg)
    Set-GpReg $Ctx $g "$PolBase\Parameters" 'Type' String 'NTP'
    Set-NtpClientCommon $Ctx $g
    Write-Log "  Global Configuration Settings:"
    $gc = Get-GlobalConfig $Cfg
    foreach ($k in $gc.Keys) { Set-GpReg $Ctx $g "$PolBase\Config" $k DWord ([int]$gc[$k]) }
    Set-GpoFilterThenLink -Ctx $Ctx -Gpo $g -FilterName $FilterName -FilterGuid $FilterGuid
    $g
}

function Set-DcGpo {
    param($Ctx, $Cfg, [string]$FilterName, [string]$FilterGuid)
    $g = Get-OrCreateGpo $Ctx $Cfg.DcGpoName "DC: ora dalla gerarchia di dominio (NT5DS). Set-TimeSyncGpo v$ScriptVersion, $(Get-Date -Format 'dd/MM/yyyy HH:mm')."
    Write-Log "  Client NTP (Type=NT5DS = gerarchia di dominio; NtpServer richiesto dal modello ma ignorato con NT5DS):"
    Set-GpReg $Ctx $g "$PolBase\Parameters" 'NtpServer' String 'time.windows.com,0x9'
    Set-GpReg $Ctx $g "$PolBase\Parameters" 'Type' String 'NT5DS'
    Set-NtpClientCommon $Ctx $g
    Set-GpoFilterThenLink -Ctx $Ctx -Gpo $g -FilterName $FilterName -FilterGuid $FilterGuid
    $g
}

function Set-VmicGpo {
    param($Ctx, $Cfg, [string]$FilterName, [string]$FilterGuid)
    $g = Get-OrCreateGpo $Ctx $Cfg.VmicGpoName "DC virtuali Hyper-V: VMICTimeProvider disattivato. Set-TimeSyncGpo v$ScriptVersion, $(Get-Date -Format 'dd/MM/yyyy HH:mm')."
    $key = "$SvcBase\TimeProviders\VMICTimeProvider"
    try { Remove-GPPrefRegistryValue -Guid $g.Id -Domain $Ctx.Dns -Server $Ctx.Pdc -Context Computer -Key $key -ValueName 'Enabled' -ErrorAction Stop | Out-Null } catch { }
    Set-GPPrefRegistryValue -Guid $g.Id -Domain $Ctx.Dns -Server $Ctx.Pdc -Context Computer -Key $key -ValueName 'Enabled' -Value 0 -Type DWord -Action Update | Out-Null
    Write-Log "    GPP Registro (Aggiorna): $key\Enabled = 0" OK
    Set-GpoFilterThenLink -Ctx $Ctx -Gpo $g -FilterName $FilterName -FilterGuid $FilterGuid
    $g
}

# ==============================================================================
# Pulizia GPO esistenti
# ==============================================================================
function Remove-GpoTimeSyncSettings($Ctx, $Cand) {
    $subs = @('Parameters', 'TimeProviders\NtpClient', 'TimeProviders\NtpServer', 'TimeProviders\VMICTimeProvider', 'Config')
    foreach ($s in ($subs + @(''))) {
        $key = if ($s) { "$PolBase\$s" } else { $PolBase }
        try {
            Remove-GPRegistryValue -Guid $Cand.Guid -Domain $Ctx.Dns -Server $Ctx.Pdc -Key $key -ErrorAction Stop | Out-Null
            Write-Log "    rimossi criteri sotto $key"
        } catch { }
    }
    foreach ($s in $subs) {
        $key = "$SvcBase\$s"
        try {
            Remove-GPPrefRegistryValue -Guid $Cand.Guid -Domain $Ctx.Dns -Server $Ctx.Pdc -Context Computer -Key $key -ErrorAction Stop | Out-Null
            Write-Log "    rimosse preferenze GPP su $key"
        } catch { }
    }
    $g = Get-GPO -Guid $Cand.Guid -Domain $Ctx.Dns -Server $Ctx.Pdc
    $left = (Get-GpoTimeSyncInfo $Ctx $g).Hits
    if ($left.Count -gt 0) {
        Write-Log "  ATTENZIONE: in '$($Cand.Name)' restano impostazioni W32Time, rimuovile da GPMC:" WARN
        $left | ForEach-Object { Write-Log "    - $_" WARN }
        return $false
    }
    Write-Log "  '$($Cand.Name)' ripulita: nessuna impostazione W32Time residua." OK
    $true
}

# ==============================================================================
# Verifica
# ==============================================================================
function Invoke-GpUpdateSafe([int]$TimeoutSec = 150) {
    # gpupdate in finestra nascosta con timeout: se una GPO chiede riavvio o
    # disconnessione, il prompt (letto dalla console, non da stdin) non blocca lo script.
    # Terminare gpupdate.exe non interrompe il refresh: lo esegue il servizio gpsvc.
    $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\gpupdate.exe') -ArgumentList '/target:computer', '/force', '/wait:120' -WindowStyle Hidden -PassThru
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not $p.HasExited -and $sw.Elapsed.TotalSeconds -lt $TimeoutSec) { Start-Sleep -Milliseconds 500; Invoke-UiPump }
    if (-not $p.HasExited) {
        try { $p.Kill() } catch { }
        Write-Log "  gpupdate in attesa di una risposta (riavvio/disconnessione) dopo $TimeoutSec s: terminato. Il refresh dei criteri prosegue nel servizio." WARN
        Write-Log "  Una GPO applicata a questo DC richiede un riavvio (es. installazione software): da pianificare." WARN
        return $false
    }
    Write-Log "  gpupdate completato (codice $($p.ExitCode))." OK
    $true
}

function Invoke-LocalApply($Ctx, $Cfg) {
    Write-Log "Applicazione e verifica sul PDC ($env:COMPUTERNAME)..." STEP
    Write-Log "  gpupdate /target:computer /force in corso (max 150 secondi)..."
    $null = Invoke-GpUpdateSafe 150

    # Solo rilettura della configurazione: la fonte e' la GPO, nessuna config locale
    $null = Invoke-Native 'w32tm.exe' @('/config', '/update')
    Restart-Service -Name w32time -Force
    Write-Log "  W32Time riavviato, attendo la sincronizzazione..."

    $synced = $false
    for ($i = 1; $i -le 9; $i++) {
        Start-Wait 10
        $null = Invoke-Native 'w32tm.exe' @('/resync', '/rediscover')
        $src = ((Invoke-Native 'w32tm.exe' @('/query', '/source')) -join ' ').Trim()
        Write-Log "  tentativo $i/9 - source: $src"
        if ($src -and $src -notmatch $NotSynced) { $synced = $true; break }
    }

    $cfgOut = Invoke-Native 'w32tm.exe' @('/query', '/configuration')
    foreach ($l in ($cfgOut | Where-Object { $_ -match '^(Type|NtpServer|AnnounceFlags):' })) {
        $lvl = if ($l -match '\((Policy|Criteri[^)]*)\)') { 'OK' } else { 'WARN' }
        Write-Log "  $l" $lvl
    }
    $vmic = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider' -ErrorAction SilentlyContinue
    if ($vmic) { Write-Log ("  VMICTimeProvider Enabled = {0}" -f $vmic.Enabled) $(if ($vmic.Enabled -eq 0) { 'OK' } else { 'WARN' }) }

    $peersOut = Invoke-Native 'w32tm.exe' @('/query', '/peers')
    $active   = @($peersOut | Where-Object { $_ -match '^(State|Stato):\s*(Active|Attiv)' }).Count
    $total    = @($peersOut | Where-Object { $_ -match '^Peer:' }).Count
    Write-Log ("  Peer attivi: {0}/{1}" -f $active, $total) $(if ($active -gt 0) { 'OK' } else { 'WARN' })

    if ($synced) { Write-Log "  PDC sincronizzato con sorgente esterna." OK }
    else { Write-Log "  Il PDC non e' ancora sincronizzato. Se Type non risulta da criterio, attendi la replica e rilancia gpupdate /force." WARN }
}

function Invoke-DcVerify($Ctx, $Cfg, $Dcs) {
    $targets = @($Dcs | Where-Object { -not ($_.IsPdc -and $Ctx.IsPdc) -and $_.InDcOu })
    if ($targets.Count -eq 0) { return }
    Write-Log "Verifica sugli altri DC..." STEP
    if ($Cfg.RemoteGpupdate) {
        $started = 0
        foreach ($dc in $targets) {
            try {
                Invoke-GPUpdate -Computer $dc.Fqdn -Target Computer -Force -RandomDelayInMinutes 0 -ErrorAction Stop
                Write-Log "  $($dc.Name): gpupdate remoto avviato." OK
                $started++
            } catch {
                Write-Log "  $($dc.Name): gpupdate remoto non riuscito ($($_.Exception.Message)). Applichera' le GPO al prossimo refresh (~5 min)." WARN
            }
        }
        if ($started -gt 0) { Write-Log "  Attendo 45 secondi per l'applicazione dei criteri..."; Start-Wait 45 }
    }
    foreach ($dc in $targets) {
        $src = ((Invoke-Native 'w32tm.exe' @('/query', "/computer:$($dc.Fqdn)", '/source')) -join ' ').Trim()
        $exp = if ($dc.IsPdc -and $Ctx.IsRootDomain -and $Cfg.DoPdc) { 'NTP esterno' } else { 'un DC' }
        $lvl = if (-not $src -or $src -match $NotSynced) { 'WARN' } else { 'OK' }
        Write-Log ("  {0,-18} source: {1}   (atteso: {2})" -f $dc.Name, $src, $exp) $lvl
    }
    Write-Log "  Ricontrollo completo tra qualche minuto: w32tm /monitor"
}

# ==============================================================================
# Orchestrazione
# ==============================================================================
function Invoke-TimeSyncSetup($Ctx, $Cfg, $Dcs, [switch]$Preview) {
    if (-not $script:LogFile) {
        if (-not (Test-Path $Cfg.BackupPath)) { New-Item -ItemType Directory -Path $Cfg.BackupPath -Force | Out-Null }
        $script:LogFile = Join-Path $Cfg.BackupPath ("Set-TimeSyncGpo_{0}_{1}.log" -f $Ctx.Dns, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    }
    $own     = @($Cfg.PdcGpoName, $Cfg.DcGpoName, $Cfg.VmicGpoName)
    $queryDc = if ($Ctx.IsRootDomain) { 'SELECT * FROM Win32_ComputerSystem WHERE DomainRole = 4' } else { 'SELECT * FROM Win32_ComputerSystem WHERE DomainRole >= 4' }

    Write-Log "================ PIANO (Set-TimeSyncGpo v$ScriptVersion) ================" STEP
    Write-Log "Dominio $($Ctx.Dns) - foresta $($Ctx.ForestRoot) - PDC $($Ctx.Pdc) - OU DC $($Ctx.DcOu)"
    if (-not $Ctx.IsRootDomain) { Write-Log "Dominio FIGLIO: il PDC deve restare sulla gerarchia (NT5DS). La GPO NTP esterno va creata solo nel dominio radice $($Ctx.ForestRoot)." WARN }
    if ($Cfg.DoPdc) {
        Write-Log "[CREA/AGGIORNA] Filtro WMI '$($Cfg.WmiPdcName)': $QueryPdc"
        Write-Log "[CREA/AGGIORNA] GPO '$($Cfg.PdcGpoName)' -> $($Ctx.DcOu)"
        Write-Log "                NtpServer = $(Get-PeerString $Cfg) ; Type = NTP ; AnnounceFlags = $(if ($Cfg.Announce5) { 5 } else { 10 })$(if ($Cfg.NoSsl) { ' ; UtilizeSslTimeData = 0' })"
    }
    if ($Cfg.DoDc) {
        Write-Log "[CREA/AGGIORNA] Filtro WMI '$($Cfg.WmiDcName)': $queryDc"
        Write-Log "[CREA/AGGIORNA] GPO '$($Cfg.DcGpoName)' -> $($Ctx.DcOu) ; Type = NT5DS"
    }
    if ($Cfg.DoVmic) {
        Write-Log "[CREA/AGGIORNA] Filtro WMI '$($Cfg.WmiVdcName)': $QueryVdc"
        Write-Log "[CREA/AGGIORNA] GPO '$($Cfg.VmicGpoName)' -> $($Ctx.DcOu) ; GPP VMICTimeProvider\Enabled = 0"
    }
    foreach ($c in $Cfg.Cleanup) {
        $verb = if ($c.Mode -eq 'Elimina') { '[ELIMINA]      ' } else { '[PULISCI]      ' }
        Write-Log "$verb GPO '$($c.Name)' (backup prima della modifica)"
    }
    if (@($Cfg.Cleanup).Count -eq 0) { Write-Log "[PULIZIA]       nessuna GPO selezionata" }
    $outside = @($Dcs | Where-Object { -not $_.InDcOu })
    if ($outside.Count) { Write-Log "[ATTENZIONE]    DC fuori dall'OU dei DC (non riceveranno le GPO): $(($outside | ForEach-Object Name) -join ', ')" WARN }
    $vmw = @($Dcs | Where-Object { $_.Platform -in @('VMware', 'Altra VM') })
    if ($vmw.Count) { Write-Log "[ATTENZIONE]    DC su hypervisor non Hyper-V (sync ora del guest agent da verificare a mano): $(($vmw | ForEach-Object Name) -join ', ')" WARN }
    if ($Cfg.LocalApply) {
        if ($Ctx.IsPdc) { Write-Log "[VERIFICA]      gpupdate + resync su questo PDC, poi controllo degli altri DC" }
        else { Write-Log "[VERIFICA]      questo server non e' il PDC: solo controllo remoto dei DC" WARN }
    }

    $reach = 0
    $offs  = @()
    if ($Cfg.DoPdc) {
        Write-Log "Test server NTP (UDP 123):" STEP
        $tests = @(Test-NtpServers $Cfg.NtpServers)
        $reach = @($tests | Where-Object { $_.Ok }).Count
        $offs  = @($tests | Where-Object { $_.Ok -and $null -ne $_.Offset } | ForEach-Object { [math]::Abs($_.Offset) })
        if ($offs.Count -and $Ctx.IsPdc) {
            $max = ($offs | Measure-Object -Maximum).Maximum
            if ($max -gt 172800) { Write-Log "Scarto del PDC oltre 48 ore: W32Time rifiutera' i campioni. Correggi prima l'ora a mano (Set-Date)." ERR }
            elseif ($max -gt 300) { Write-Log "Scarto del PDC oltre 5 minuti: alla prima sincronizzazione l'ora verra' corretta con un salto." WARN }
        }
    }

    if ($Preview) { Write-Log "ANTEPRIMA: nessuna modifica applicata." OK; return $true }

    if (-not ($Cfg.DoPdc -or $Cfg.DoDc -or $Cfg.DoVmic -or @($Cfg.Cleanup).Count)) { Write-Log "Niente da fare." WARN; return $true }
    if ($Cfg.DoPdc -and @($Cfg.NtpServers).Count -eq 0) { Write-Log "Nessun server NTP indicato. Interrotto." ERR; return $false }
    if ($Cfg.DoPdc -and $reach -eq 0) { Write-Log "Nessun server NTP raggiungibile (UDP 123 in uscita?). Interrotto, nessuna modifica." ERR; return $false }
    if ($Cfg.DoPdc -and $Ctx.IsPdc -and $offs.Count -and (($offs | Measure-Object -Maximum).Maximum -gt 172800)) { Write-Log "Interrotto: correggi prima l'ora del PDC." ERR; return $false }

    # --- Backup
    Write-Log "================ BACKUP ================" STEP
    $bk = Join-Path $Cfg.BackupPath (Get-Date -Format 'yyyyMMdd_HHmmss')
    New-Item -ItemType Directory -Path $bk -Force | Out-Null
    $toBackup = @($Cfg.Cleanup | ForEach-Object { $_.Guid })
    foreach ($n in $own) { try { $toBackup += (Get-GPO -Name $n -Domain $Ctx.Dns -Server $Ctx.Pdc -ErrorAction Stop).Id } catch { } }
    foreach ($gid in ($toBackup | Select-Object -Unique)) {
        try {
            $b = Backup-GPO -Guid $gid -Path $bk -Domain $Ctx.Dns -Server $Ctx.Pdc -Comment "Set-TimeSyncGpo v$ScriptVersion $(Get-Date -Format 'dd/MM/yyyy HH:mm')"
            Write-Log "  Backup '$($b.DisplayName)' -> $bk" OK
        } catch { Write-Log "  Backup di $gid fallito: $($_.Exception.Message). Interrotto, nessuna modifica." ERR; return $false }
    }
    if ($toBackup.Count -eq 0) { Write-Log "  Nessuna GPO esistente da salvare." }

    # --- Creazione
    Write-Log "================ CREAZIONE ================" STEP
    try {
        if ($Cfg.DoPdc) {
            $f = Get-OrCreateWmiFilter -Ctx $Ctx -Name $Cfg.WmiPdcName -Query $QueryPdc -Desc 'PDC Emulator (DomainRole = 5)' -OwnGpoNames $own
            $null = Set-PdcGpo -Ctx $Ctx -Cfg $Cfg -FilterName $Cfg.WmiPdcName -FilterGuid $f
        }
        if ($Cfg.DoDc) {
            $f = Get-OrCreateWmiFilter -Ctx $Ctx -Name $Cfg.WmiDcName -Query $queryDc -Desc 'DC che seguono la gerarchia di dominio' -OwnGpoNames $own
            $null = Set-DcGpo -Ctx $Ctx -Cfg $Cfg -FilterName $Cfg.WmiDcName -FilterGuid $f
        }
        if ($Cfg.DoVmic) {
            $f = Get-OrCreateWmiFilter -Ctx $Ctx -Name $Cfg.WmiVdcName -Query $QueryVdc -Desc 'Domain Controller virtuali su Hyper-V' -OwnGpoNames $own
            $null = Set-VmicGpo -Ctx $Ctx -Cfg $Cfg -FilterName $Cfg.WmiVdcName -FilterGuid $f
        }
    } catch {
        Write-Log "Errore in creazione: $($_.Exception.Message)" ERR
        Write-Log "Pulizia GPO vecchie NON eseguita." ERR
        return $false
    }

    # --- Pulizia
    Write-Log "================ PULIZIA ================" STEP
    $allClean = $true
    foreach ($c in $Cfg.Cleanup) {
        try {
            if ($c.Mode -eq 'Elimina') {
                Remove-GPO -Guid $c.Guid -Domain $Ctx.Dns -Server $Ctx.Pdc -Confirm:$false | Out-Null
                Write-Log "  GPO '$($c.Name)' eliminata (link rimossi)." OK
            } elseif ($c.Mode -eq 'Pulisci') {
                Write-Log "  Pulizia impostazioni W32Time da '$($c.Name)':"
                if (-not (Remove-GpoTimeSyncSettings $Ctx $c)) { $allClean = $false }
            }
        } catch { Write-Log "  '$($c.Name)': $($_.Exception.Message)" ERR; $allClean = $false }
    }
    if (@($Cfg.Cleanup).Count -eq 0) { Write-Log "  Nessuna GPO selezionata." }

    # --- Verifica
    if ($Cfg.LocalApply) {
        if ($Ctx.IsPdc) { Invoke-LocalApply $Ctx $Cfg }
        Invoke-DcVerify $Ctx $Cfg $Dcs
    }

    Write-Log "================ FINE ================" STEP
    Write-Log "Backup GPO: $bk  (ripristino: Restore-GPO / Import-GPO)"
    Write-Log "Log: $($script:LogFile)"
    if (-not $Ctx.IsPdc) { Write-Log "Sul PDC $($Ctx.PdcShort): gpupdate /force ; w32tm /resync /rediscover ; w32tm /query /source" WARN }
    Write-Log "Server membri e client restano sulla gerarchia di dominio (default): nessuna azione."
    Write-Log "VM non DC su Hyper-V prendono l'ora dall'host: l'host deve essere allineato (gerarchia di dominio o NTP)."
    if (-not $allClean) { Write-Log "Alcune pulizie richiedono un intervento manuale (vedi sopra)." WARN }
    $true
}

# ==============================================================================
# GUI
# ==============================================================================
function Show-Gui($Ctx) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    function New-Ctl($Type, $X, $Y, $W, $H, $Text, $Parent) {
        $c = New-Object "System.Windows.Forms.$Type"
        $c.Location = New-Object System.Drawing.Point($X, $Y)
        $c.Size = New-Object System.Drawing.Size($W, $H)
        if ($null -ne $Text) { $c.Text = $Text }
        $Parent.Controls.Add($c)
        $c
    }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Set-TimeSyncGpo v$ScriptVersion - $($Ctx.Dns)"
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Size = New-Object System.Drawing.Size(1010, [Math]::Min(900, $wa.Height - 20))
    $form.AutoScroll = $true
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    $pdcInfo  = if ($Ctx.IsPdc) { 'questo e'' il PDC' } else { 'NON e'' il PDC: solo verifica remota' }
    $rootInfo = if ($Ctx.IsRootDomain) { 'dominio radice' } else { "dominio FIGLIO di $($Ctx.ForestRoot)" }
    $null = New-Ctl Label 12 10 960 20 ("Dominio: {0} ({1})    PDC: {2}    Eseguito su: {3} ({4})" -f $Ctx.Dns, $rootInfo, $Ctx.PdcShort, $env:COMPUTERNAME, $pdcInfo) $form

    # Server NTP
    $grpNtp  = New-Ctl GroupBox 12 34 470 232 'Server NTP del PDC (uno per riga)' $form
    $txtNtp  = New-Ctl TextBox 10 22 450 160 $null $grpNtp
    $txtNtp.Multiline = $true; $txtNtp.ScrollBars = 'Vertical'
    $txtNtp.Text = ($NtpServers -join "`r`n")
    $null     = New-Ctl Label 10 199 70 20 'Flag peer:' $grpNtp
    $txtFlags = New-Ctl TextBox 82 196 70 23 $PeerFlags $grpNtp
    $btnTest  = New-Ctl Button 170 193 130 28 'Test NTP' $grpNtp

    # Nomi
    $grpNames = New-Ctl GroupBox 494 34 470 232 'Nomi e percorsi' $form
    $labels = @('GPO PDC:', 'GPO DC:', 'GPO DC virtuali:', 'Filtro WMI PDC:', 'Filtro WMI DC:', 'Filtro WMI DC virt.:', 'Cartella backup/log:')
    $values = @($PdcGpoName, $DcGpoName, $VmicGpoName, $WmiPdcName, $WmiDcName, $WmiVdcName, $BackupPath)
    $tb = @()
    for ($i = 0; $i -lt $labels.Count; $i++) {
        $null = New-Ctl Label 10 (25 + 29 * $i) 130 20 $labels[$i] $grpNames
        $tb += New-Ctl TextBox 140 (22 + 29 * $i) 320 23 $values[$i] $grpNames
    }

    # Opzioni
    $grpOpt    = New-Ctl GroupBox 12 272 952 122 'Opzioni' $form
    $chkPdc    = New-Ctl CheckBox 10 22 460 22 'GPO PDC: NTP esterno (filtro DomainRole = 5)' $grpOpt
    $chkAnn    = New-Ctl CheckBox 10 46 460 22 'AnnounceFlags = 5 (PDC sempre sorgente affidabile)' $grpOpt
    $chkSsl    = New-Ctl CheckBox 10 70 460 22 'Disattiva Secure Time Seeding sul PDC (UtilizeSslTimeData = 0)' $grpOpt
    $chkDc     = New-Ctl CheckBox 480 22 460 22 'GPO DC: gerarchia di dominio NT5DS (segue il ruolo PDC)' $grpOpt
    $chkVmic   = New-Ctl CheckBox 480 46 460 22 'GPO DC virtuali Hyper-V: VMICTimeProvider = 0' $grpOpt
    $chkLocal  = New-Ctl CheckBox 480 70 460 22 'Al termine: gpupdate + resync sul PDC e verifica dei DC' $grpOpt
    $chkRemote = New-Ctl CheckBox 480 94 460 22 'gpupdate remoto sugli altri DC (Invoke-GPUpdate)' $grpOpt
    $chkPdc.Checked    = $Ctx.IsRootDomain
    $chkPdc.Enabled    = $Ctx.IsRootDomain
    if (-not $Ctx.IsRootDomain) { $chkPdc.Text = 'GPO PDC: non disponibile in un dominio figlio' }
    $chkAnn.Checked    = -not $NoAnnounceReliable
    $chkSsl.Checked    = -not $KeepSecureTimeSeeding
    $chkDc.Checked     = -not $NoDcGpo
    $chkVmic.Checked   = -not $NoVmicGpo
    $chkLocal.Checked  = -not $NoLocalApply
    $chkRemote.Checked = -not $NoRemoteGpupdate

    # GPO esistenti
    $grpOld  = New-Ctl GroupBox 12 400 952 163 'GPO esistenti con impostazioni Windows Time da eliminare/ripulire (seleziona solo dopo aver letto il log)' $form
    $clb     = New-Ctl CheckedListBox 10 22 815 130 $null $grpOld
    $clb.CheckOnClick = $true
    $btnScan = New-Ctl Button 836 22 106 30 'Analizza' $grpOld
    $lblHint = New-Ctl Label 836 60 108 92 'Ogni GPO toccata viene salvata con Backup-GPO. Le MANUALE sono solo nel log.' $grpOld
    $lblHint.ForeColor = [System.Drawing.Color]::DimGray

    # Pulsanti + log
    $btnPreview = New-Ctl Button 12 571 120 32 'Anteprima' $form
    $btnApply   = New-Ctl Button 142 571 120 32 'Applica' $form
    $btnClose   = New-Ctl Button 844 571 120 32 'Chiudi' $form
    $txtLog = New-Ctl TextBox 12 611 952 240 $null $form
    $txtLog.Multiline = $true; $txtLog.ReadOnly = $true; $txtLog.ScrollBars = 'Both'; $txtLog.WordWrap = $false
    $txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
    $txtLog.BackColor = [System.Drawing.Color]::White
    $script:LogBox = $txtLog

    $setBusy = {
        param([bool]$busy)
        foreach ($b in @($btnPreview, $btnApply, $btnScan, $btnTest, $btnClose)) { $b.Enabled = -not $busy }
        $form.Cursor = if ($busy) { [System.Windows.Forms.Cursors]::WaitCursor } else { [System.Windows.Forms.Cursors]::Default }
    }

    $scan = {
        & $setBusy $true
        try {
            Write-Log "Inventario Domain Controller..." STEP
            $script:Dcs = @(Get-DcInventory $Ctx)
            Write-DcInventory $script:Dcs
            $clb.Items.Clear()
            Write-Log "Analisi GPO del dominio..." STEP
            $found = @(Find-TimeSyncGpo $Ctx @($tb[0].Text.Trim(), $tb[1].Text.Trim(), $tb[2].Text.Trim()))
            Write-Candidates $found
            $script:Cands = @($found | Where-Object { $_.Mode -ne 'Manuale' })
            foreach ($c in $script:Cands) {
                [void]$clb.Items.Add(("[{0}]  {1}   ({2} impostazioni)   link: {3}" -f $c.Mode.ToUpper(), $c.Name, $c.Hits.Count, ($c.Links -join ' | ')), $false)
            }
            Write-Log "Analisi completata. Seleziona le GPO da eliminare/ripulire, poi Anteprima." OK
        } catch { Write-Log "Analisi fallita: $($_.Exception.Message)" ERR }
        finally { & $setBusy $false }
    }

    $getCfg = {
        $sel = @()
        foreach ($idx in $clb.CheckedIndices) { $sel += $script:Cands[$idx] }
        @{
            NtpServers = @($txtNtp.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            PeerFlags  = $txtFlags.Text.Trim()
            PdcGpoName = $tb[0].Text.Trim(); DcGpoName = $tb[1].Text.Trim(); VmicGpoName = $tb[2].Text.Trim()
            WmiPdcName = $tb[3].Text.Trim(); WmiDcName = $tb[4].Text.Trim(); WmiVdcName = $tb[5].Text.Trim()
            BackupPath = $tb[6].Text.Trim()
            DoPdc = ($chkPdc.Checked -and $Ctx.IsRootDomain); Announce5 = $chkAnn.Checked; NoSsl = $chkSsl.Checked
            DoDc = $chkDc.Checked; DoVmic = $chkVmic.Checked
            LocalApply = $chkLocal.Checked; RemoteGpupdate = $chkRemote.Checked
            Cleanup = $sel
        }
    }

    $btnScan.Add_Click({ & $scan })
    $btnTest.Add_Click({
        & $setBusy $true
        try { Write-Log "Test server NTP:" STEP; $null = Test-NtpServers @($txtNtp.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        catch { Write-Log $_.Exception.Message ERR } finally { & $setBusy $false }
    })
    $btnPreview.Add_Click({
        & $setBusy $true
        try { $null = Invoke-TimeSyncSetup $Ctx (& $getCfg) $script:Dcs -Preview } catch { Write-Log $_.Exception.Message ERR } finally { & $setBusy $false }
    })
    $btnApply.Add_Click({
        $cfg = & $getCfg
        $msg = "Applico le modifiche alle GPO di $($Ctx.Dns)?`r`n`r`nGPO da eliminare/ripulire: $(@($cfg.Cleanup).Count)`r`nOgni GPO toccata viene prima salvata in:`r`n$($cfg.BackupPath)"
        $r = [System.Windows.Forms.MessageBox]::Show($msg, 'Conferma', 'YesNo', 'Warning')
        if ($r -ne [System.Windows.Forms.DialogResult]::Yes) { return }
        & $setBusy $true
        try {
            $ok = Invoke-TimeSyncSetup $Ctx $cfg $script:Dcs
            if ($ok) { & $scan }
        } catch { Write-Log $_.Exception.Message ERR } finally { & $setBusy $false }
    })
    $btnClose.Add_Click({ $form.Close() })
    $form.Add_Shown({
        $form.TopMost = $true; $form.Activate(); $form.TopMost = $false
        & $scan
    })

    [void]$form.ShowDialog()
}

# ==============================================================================
# Main
# ==============================================================================
try { Import-Module GroupPolicy -ErrorAction Stop } catch {
    Write-Host "Modulo GroupPolicy assente: installa la funzionalita' 'Gestione Criteri di gruppo' (GPMC)." -ForegroundColor Red
    return
}
try { $ctx = Get-DomainContext } catch {
    Write-Host "Impossibile contattare il dominio/PDC: $($_.Exception.Message)" -ForegroundColor Red
    return
}

if (-not $NoGui) {
    Write-Host "Set-TimeSyncGpo v$ScriptVersion - apertura GUI (la console resta in attesa finche' la finestra e' aperta)" -ForegroundColor Cyan
    Show-Gui $ctx
    return
}

Write-Log "Set-TimeSyncGpo v$ScriptVersion - dominio $($ctx.Dns), PDC $($ctx.Pdc), eseguito su $env:COMPUTERNAME" STEP
Write-Log "Inventario Domain Controller..." STEP
$dcs = @(Get-DcInventory $ctx)
Write-DcInventory $dcs
Write-Log "Analisi GPO del dominio..." STEP
$found = @(Find-TimeSyncGpo $ctx @($PdcGpoName, $DcGpoName, $VmicGpoName))
Write-Candidates $found
$actionable = @($found | Where-Object { $_.Mode -ne 'Manuale' })

$sel = @()
if ($CleanupGpo) {
    $sel = @($actionable | Where-Object { $CleanupGpo -contains $_.Name })
    foreach ($n in $CleanupGpo) { if (-not ($actionable | Where-Object { $_.Name -eq $n })) { Write-Log "GPO '$n' indicata in -CleanupGpo non trovata tra quelle gestibili: ignorata." WARN } }
} elseif ($Cleanup) {
    $sel = $actionable
} elseif ($actionable.Count) {
    Write-Log "Pulizia non richiesta: per includerla usa -CleanupGpo 'Nome1','Nome2' oppure -Cleanup." WARN
}

$cfg = @{
    NtpServers = @($NtpServers | Where-Object { $_ }); PeerFlags = $PeerFlags
    PdcGpoName = $PdcGpoName; DcGpoName = $DcGpoName; VmicGpoName = $VmicGpoName
    WmiPdcName = $WmiPdcName; WmiDcName = $WmiDcName; WmiVdcName = $WmiVdcName
    BackupPath = $BackupPath
    DoPdc = $ctx.IsRootDomain; Announce5 = -not $NoAnnounceReliable; NoSsl = -not $KeepSecureTimeSeeding
    DoDc = -not $NoDcGpo; DoVmic = -not $NoVmicGpo
    LocalApply = -not $NoLocalApply; RemoteGpupdate = -not $NoRemoteGpupdate
    Cleanup = $sel
}

$null = Invoke-TimeSyncSetup $ctx $cfg $dcs -Preview
if ($Preview) { return }
if (-not $Yes) {
    $ans = Read-Host "`nApplico il piano sopra? Digita SI per confermare"
    if ($ans -cne 'SI') { Write-Log "Annullato dall'utente, nessuna modifica." WARN; return }
}
$null = Invoke-TimeSyncSetup $ctx $cfg $dcs
