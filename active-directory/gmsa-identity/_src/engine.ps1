
    #region SPECIFICO: gMSA su servizi e attivita' pianificate

    function Get-ToolDefaultConfig {
        [ordered]@{
            Computers         = @()
            Gmsa              = ''
            DomainController  = ''
            ScanServices      = $true
            ScanTasks         = $true
            IncludeLocal      = $false
            IncludeInteractive = $false
            ExcludeAccounts   = @()
            ExcludeTaskPaths  = @('\Microsoft\')
            Action            = 'Imposta il gMSA'
            GrantRights       = $true
            UpgradeTaskSchema = $true
            RestartServices   = $false
            VerifyAfter       = $true
            BackupDir         = (Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name + '\Backup'))
            RestorePassword   = ''
            LogDir            = (Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name + '\Log'))
            DryRun            = $true
        }
    }

    function Get-ToolPrereqIssues($Config) {
        $w = @()
        if (-not (Get-Module -ListAvailable -Name ScheduledTasks -ErrorAction SilentlyContinue)) {
            $w += 'Modulo ScheduledTasks non disponibile: le attivita'' pianificate non potranno essere lette ne'' modificate.'
        }
        if (-not $env:USERDNSDOMAIN) { $w += 'Questa macchina non sembra in dominio: la ricerca del gMSA in AD potrebbe non funzionare.' }
        $w
    }

    # ------------------------------------------------------------------ LSA: diritti di accesso, anche remoti
    function Initialize-GiLsa {
        if ('FispaTools.GiLsa' -as [type]) { return }
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace FispaTools {
  public static class GiLsa {
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaOpenPolicy(ref LSA_UNICODE_STRING SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaAddAccountRights(IntPtr PolicyHandle, byte[] AccountSid, LSA_UNICODE_STRING[] UserRights, uint CountOfRights);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaRemoveAccountRights(IntPtr PolicyHandle, byte[] AccountSid, bool AllRights, LSA_UNICODE_STRING[] UserRights, uint CountOfRights);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint LsaEnumerateAccountRights(IntPtr PolicyHandle, byte[] AccountSid, out IntPtr UserRights, out uint CountOfRights);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr ObjectHandle);
    [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr Buffer);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint Status);

    const uint POLICY_VIEW_LOCAL_INFORMATION = 0x00000001;
    const uint POLICY_CREATE_ACCOUNT = 0x00000010;
    const uint POLICY_LOOKUP_NAMES = 0x00000800;
    const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;

    static LSA_UNICODE_STRING Str(string s) {
      LSA_UNICODE_STRING u = new LSA_UNICODE_STRING();
      if (s == null) { u.Buffer = IntPtr.Zero; u.Length = 0; u.MaximumLength = 0; return u; }
      u.Buffer = Marshal.StringToHGlobalUni(s);
      u.Length = (ushort)(s.Length * 2);
      u.MaximumLength = (ushort)(u.Length + 2);
      return u;
    }

    static IntPtr Open(string system) {
      LSA_UNICODE_STRING name = Str(string.IsNullOrEmpty(system) ? null : system);
      LSA_OBJECT_ATTRIBUTES attr = new LSA_OBJECT_ATTRIBUTES();
      attr.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
      IntPtr h;
      uint st = LsaOpenPolicy(ref name, ref attr, POLICY_VIEW_LOCAL_INFORMATION | POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, out h);
      if (name.Buffer != IntPtr.Zero) Marshal.FreeHGlobal(name.Buffer);
      if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
      return h;
    }

    public static string[] GetRights(string system, byte[] sid) {
      IntPtr h = Open(system);
      try {
        IntPtr buf; uint n;
        uint st = LsaEnumerateAccountRights(h, sid, out buf, out n);
        if (st == STATUS_OBJECT_NAME_NOT_FOUND) return new string[0];
        if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
        List<string> list = new List<string>();
        try {
          int size = Marshal.SizeOf(typeof(LSA_UNICODE_STRING));
          for (int i = 0; i < n; i++) {
            LSA_UNICODE_STRING u = (LSA_UNICODE_STRING)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + i * size), typeof(LSA_UNICODE_STRING));
            list.Add(Marshal.PtrToStringUni(u.Buffer, u.Length / 2));
          }
        } finally { LsaFreeMemory(buf); }
        return list.ToArray();
      } finally { LsaClose(h); }
    }

    public static void AddRight(string system, byte[] sid, string right) {
      IntPtr h = Open(system);
      LSA_UNICODE_STRING[] r = new LSA_UNICODE_STRING[1];
      r[0] = Str(right);
      try {
        uint st = LsaAddAccountRights(h, sid, r, 1);
        if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
      } finally { Marshal.FreeHGlobal(r[0].Buffer); LsaClose(h); }
    }

    public static void RemoveRight(string system, byte[] sid, string right) {
      IntPtr h = Open(system);
      LSA_UNICODE_STRING[] r = new LSA_UNICODE_STRING[1];
      r[0] = Str(right);
      try {
        uint st = LsaRemoveAccountRights(h, sid, false, r, 1);
        if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
      } finally { Marshal.FreeHGlobal(r[0].Buffer); LsaClose(h); }
    }
  }
}
'@
    }

    function ConvertTo-GiSidBytes([string]$Sid) {
        $s = New-Object System.Security.Principal.SecurityIdentifier($Sid)
        $b = New-Object byte[] ($s.BinaryLength)
        $s.GetBinaryForm($b, 0)
        , $b
    }

    function Get-GiAccountRights([string]$Computer, [string]$Sid) {
        Initialize-GiLsa
        [FispaTools.GiLsa]::GetRights($Computer, (ConvertTo-GiSidBytes $Sid))
    }

    function Grant-GiAccountRight([string]$Computer, [string]$Sid, [string]$Right) {
        Initialize-GiLsa
        [FispaTools.GiLsa]::AddRight($Computer, (ConvertTo-GiSidBytes $Sid), $Right)
    }

    # ------------------------------------------------------------------ Active Directory (solo ADSI)
    function Get-GiDcPrefix($Config) {
        if ($Config.DomainController) { return "LDAP://$($Config.DomainController)/" }
        'LDAP://'
    }

    function Get-GiDefaultNc($Config) {
        $root = [adsi]((Get-GiDcPrefix $Config) + 'RootDSE')
        [string]$root.Properties['defaultNamingContext'][0]
    }

    function New-GiSearcher($Config, [string]$Filter, [string[]]$Props) {
        $root = New-Object System.DirectoryServices.DirectoryEntry(((Get-GiDcPrefix $Config) + (Get-GiDefaultNc $Config)))
        $s = New-Object System.DirectoryServices.DirectorySearcher($root)
        $s.Filter = $Filter
        $s.PageSize = 500
        foreach ($p in $Props) { [void]$s.PropertiesToLoad.Add($p) }
        $s
    }

    function ConvertTo-GiSidString($Value) {
        if ($null -eq $Value) { return '' }
        try { (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$Value, 0)).Value } catch { '' }
    }

    # gMSA del dominio: se $Name e' vuoto restituisce tutti
    function Get-GiGmsa($Config, [string]$Name) {
        $f = '(objectClass=msDS-GroupManagedServiceAccount)'
        if ($Name) {
            $n = ($Name -replace '\$$', '') -replace '[()\\*\0]', ''
            $f = "(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=$n`$))"
        }
        $s = New-GiSearcher $Config $f @('sAMAccountName', 'distinguishedName', 'objectSid', 'msDS-GroupMSAMembership', 'dNSHostName')
        try {
            foreach ($r in $s.FindAll()) {
                [pscustomobject]@{
                    Sam        = [string]$r.Properties['samaccountname'][0]
                    Dn         = [string]$r.Properties['distinguishedname'][0]
                    Sid        = ConvertTo-GiSidString $r.Properties['objectsid'][0]
                    Membership = $(if ($r.Properties['msds-groupmsamembership'].Count) { [byte[]]$r.Properties['msds-groupmsamembership'][0] } else { $null })
                }
            }
        } finally { $s.Dispose() }
    }

    # Nome completo DOMINIO\gmsa$ ricavato dal SID (nessuna ipotesi sul dominio di chi esegue)
    function Get-GiGmsaAccount($Gmsa) {
        $sam = $Gmsa.Sam
        if ($sam -notmatch '\$$') { $sam += '$' }
        try {
            $nt = (New-Object System.Security.Principal.SecurityIdentifier($Gmsa.Sid)).Translate([System.Security.Principal.NTAccount]).Value
            if ($nt -match '\\') { return $nt }
        } catch { }
        if ($env:USERDOMAIN) { return "$env:USERDOMAIN\$sam" }
        $sam
    }

    # SID autorizzati a leggere la password del gMSA (DACL di msDS-GroupMSAMembership)
    function Get-GiGmsaPrincipals($Gmsa) {
        if (-not $Gmsa.Membership) { return @() }
        try {
            $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($Gmsa.Membership, 0)
            @($sd.DiscretionaryAcl | Where-Object { $_.AceType -eq 'AccessAllowed' } | ForEach-Object { $_.SecurityIdentifier.Value })
        } catch { @() }
    }

    # SID del computer piu' quelli dei gruppi di cui fa parte (tokenGroups)
    function Get-GiComputerSids($Config, [string]$Computer) {
        $n = $Computer -replace '[()\\*\0]', ''
        $s = New-GiSearcher $Config "(&(objectClass=computer)(|(cn=$n)(sAMAccountName=$n`$)(dNSHostName=$n)))" @('distinguishedName', 'objectSid', 'operatingSystem')
        try {
            $r = $s.FindOne()
            if (-not $r) { return $null }
            $dn = [string]$r.Properties['distinguishedname'][0]
            $sids = New-Object System.Collections.Generic.List[string]
            $sids.Add((ConvertTo-GiSidString $r.Properties['objectsid'][0]))
            try {
                $de = New-Object System.DirectoryServices.DirectoryEntry(((Get-GiDcPrefix $Config) + $dn.Replace('/', '\/')))
                $ts = New-Object System.DirectoryServices.DirectorySearcher($de)
                $ts.SearchScope = 'Base'
                $ts.Filter = '(objectClass=*)'
                [void]$ts.PropertiesToLoad.Add('tokenGroups')
                $tr = $ts.FindOne()
                if ($tr) { foreach ($b in $tr.Properties['tokengroups']) { $sids.Add((ConvertTo-GiSidString $b)) } }
                $ts.Dispose()
            } catch { }
            [pscustomobject]@{
                Dn   = $dn
                Sid  = $sids[0]
                Sids = @($sids | Where-Object { $_ })
                OS   = [string]$r.Properties['operatingsystem'][0]
            }
        } finally { $s.Dispose() }
    }

    function Get-GiServerList($Config) {
        $s = New-GiSearcher $Config '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' @('dNSHostName', 'cn')
        try {
            foreach ($r in $s.FindAll()) {
                $h = [string]$r.Properties['cn'][0]
                if ($r.Properties['dnshostname'].Count) { $h = [string]$r.Properties['dnshostname'][0] }
                $h
            }
        } finally { $s.Dispose() }
    }

    # ------------------------------------------------------------------ CIM
    function New-GiCim([string]$Computer) {
        if ($Computer -eq '.' -or $Computer -eq $env:COMPUTERNAME -or $Computer -eq [string]([System.Net.Dns]::GetHostName())) {
            return $null   # locale: nessuna sessione, le cmdlet lavorano in locale
        }
        $err = @()
        foreach ($proto in @('WSMan', 'Dcom')) {
            try {
                $o = New-CimSessionOption -Protocol $proto
                return New-CimSession -ComputerName $Computer -SessionOption $o -OperationTimeoutSec 90 -ErrorAction Stop
            } catch { $err += "$proto`: $($_.Exception.Message)" }
        }
        throw ("Connessione a $Computer non riuscita - " + ($err -join ' | '))
    }

    function Get-GiCimParams($Cim) {
        if ($Cim) { return @{ CimSession = $Cim } }
        @{}
    }

    # ------------------------------------------------------------------ classificazione degli account
    $script:GiBuiltIn = '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|SYSTEM$|LOCAL SERVICE$|NETWORK SERVICE$|BUILTIN\\|S-1-5-(18|19|20)$)'

    function Test-GiUserAccount($Config, [string]$Account, [string]$Computer) {
        if (-not $Account) { return $false }
        if ($Account -match $script:GiBuiltIn) { return $false }
        if ($Account -match '\$$') { return $false }          # gia' un account macchina / gMSA
        foreach ($x in @($Config.ExcludeAccounts)) { if ($x -and $Account -like $x) { return $false } }
        if (-not $Config.IncludeLocal) {
            $dom = ($Account -split '\\')[0]
            if ($Account -notmatch '\\') { return $false }
            if ($dom -eq $Computer -or $dom -eq '.' -or $dom -eq $env:COMPUTERNAME) { return $false }
        }
        $true
    }

    function Get-GiOsVersion($Cim) {
        try {
            $p = Get-GiCimParams $Cim
            $os = Get-CimInstance @p -ClassName Win32_OperatingSystem -ErrorAction Stop
            [version]$os.Version
        } catch { $null }
    }

    # versione dello schema XML delle attivita' pianificate supportata dal sistema
    function Get-GiTaskVersion($OsVersion) {
        if (-not $OsVersion) { return '1.3' }
        if ($OsVersion.Major -ge 10) { return '1.4' }
        if ($OsVersion.Major -eq 6 -and $OsVersion.Minor -ge 2) { return '1.3' }
        '1.3'
    }

    # ------------------------------------------------------------------ analisi
    function Get-GiComputers($Config) {
        $list = @($Config.Computers | Where-Object { $_ })
        if (-not $list.Count) { return , @([string]$env:COMPUTERNAME) }
        if ($list -contains '*') { return , @(Get-GiServerList $Config | Sort-Object -Unique) }
        , @($list | Sort-Object -Unique)
    }

    function Test-ToolConfig($Config, [switch]$Scan) {
        $e = @()
        if (-not $Config.ScanServices -and -not $Config.ScanTasks) { $e += 'Selezionare almeno servizi o attivita'' pianificate.' }
        if ($Scan) { return $e }
        if ($Config.Action -eq 'Imposta il gMSA') {
            if (-not $Config.Gmsa) { $e += 'Indicare il gMSA da impostare (senza il simbolo $ finale).' }
            else {
                $g = @(Get-GiGmsa $Config $Config.Gmsa)
                if (-not $g.Count) { $e += "gMSA non trovato in Active Directory: $($Config.Gmsa). Crearlo con New-ADServiceAccount." }
            }
        } else {
            if (-not (Test-Path -LiteralPath $Config.BackupDir)) { $e += "Cartella dei backup non trovata: $($Config.BackupDir)" }
        }
        if (-not $Config.BackupDir) { $e += 'Indicare la cartella dei backup.' }
        if (-not $Config.LogDir) { $e += 'Indicare la cartella dei log.' }
        $e
    }

    function Get-GiTaskItems($Config, [string]$Computer, $Cim, $Ctx) {
        $p = Get-GiCimParams $Cim
        $tasks = @(Get-ScheduledTask @p -ErrorAction Stop)
        foreach ($t in $tasks) {
            $acct = [string]$t.Principal.UserId
            $logon = [string]$t.Principal.LogonType
            $skip = $false
            foreach ($x in @($Config.ExcludeTaskPaths)) { if ($x -and $t.TaskPath -like "$x*") { $skip = $true } }
            if ($skip) { continue }
            if (-not (Test-GiUserAccount $Config $acct $Computer)) { continue }
            if ($logon -eq 'Interactive' -and -not $Config.IncludeInteractive) { continue }
            $full = ($t.TaskPath + $t.TaskName)
            $note = @()
            $sel = $true
            if ($logon -eq 'Interactive') { $note += 'task interattivo: con un gMSA girera'' solo in background' }
            $ver = ''
            try {
                $xml = [xml](Export-ScheduledTask @p -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop)
                $ver = [string]$xml.Task.version
                if ($ver -and [version]$ver -lt [version]'1.3') {
                    if ($Config.UpgradeTaskSchema) { $note += "schema $ver da aggiornare a $($Ctx.TaskVersion)" }
                    else { $note += "schema $ver incompatibile con i gMSA: attivare l'aggiornamento dello schema"; $sel = $false }
                }
            } catch { $note += "XML non leggibile: $($_.Exception.Message)" }
            $stato = 'Pronto'
            if ($Ctx.Blocking) { $stato = $Ctx.Blocking; $sel = $false }
            elseif ($note.Count) { $stato = ($note -join '; ') }
            [pscustomobject]@{
                Key        = "$Computer|TASK|$full"
                Utente     = "$Computer / attivita / $full"
                SID        = ''
                Origine    = $acct
                Computer   = $Computer
                Tipo       = 'Attivita'
                Nome       = $full
                Account    = $acct
                Avvio      = ('{0} / {1}' -f $t.State, $logon)
                Diritto    = $Ctx.BatchRight
                Idoneita   = $Ctx.Eligibility
                Stato      = $stato
                Selectable = ($sel -or $Config.Action -eq 'Ripristina account precedente')
                TaskName   = $t.TaskName
                TaskPath   = $t.TaskPath
                TaskXmlVer = $ver
            }
        }
    }

    function Get-GiServiceItems($Config, [string]$Computer, $Cim, $Ctx) {
        $p = Get-GiCimParams $Cim
        foreach ($s in @(Get-CimInstance @p -ClassName Win32_Service -ErrorAction Stop)) {
            $acct = [string]$s.StartName
            if (-not (Test-GiUserAccount $Config $acct $Computer)) { continue }
            $stato = 'Pronto'
            $sel = $true
            if ($Ctx.Blocking) { $stato = $Ctx.Blocking; $sel = $false }
            [pscustomobject]@{
                Key        = "$Computer|SVC|$($s.Name)"
                Utente     = "$Computer / servizio / $($s.Name)"
                SID        = ''
                Origine    = $acct
                Computer   = $Computer
                Tipo       = 'Servizio'
                Nome       = ('{0} ({1})' -f $s.DisplayName, $s.Name)
                Account    = $acct
                Avvio      = ('{0} / {1}' -f $s.State, $s.StartMode)
                Diritto    = $Ctx.ServiceRight
                Idoneita   = $Ctx.Eligibility
                Stato      = $stato
                Selectable = ($sel -or $Config.Action -eq 'Ripristina account precedente')
                SvcName    = $s.Name
            }
        }
    }

    function Get-ToolItems($Config) {
        $gmsa = $null
        $allowed = @()
        if ($Config.Gmsa) {
            $gmsa = @(Get-GiGmsa $Config $Config.Gmsa)[0]
            if ($gmsa) {
                $allowed = @(Get-GiGmsaPrincipals $gmsa)
                Write-ToolLog ("gMSA {0} (SID {1}), principal autorizzati: {2}" -f $gmsa.Sam, $gmsa.Sid, $allowed.Count)
            } else { Write-ToolLog "gMSA non trovato in AD: $($Config.Gmsa)" 'WARN' }
        }
        $computers = @(Get-GiComputers $Config)
        Write-ToolLog ("Analisi di {0} computer: {1}" -f $computers.Count, ($computers -join ', ')) 'STEP'
        foreach ($c in $computers) {
            $cim = $null
            try {
                $cim = New-GiCim $c
                $os = Get-GiOsVersion $cim
                $ctx = @{
                    TaskVersion  = Get-GiTaskVersion $os
                    Eligibility  = 'non verificata'
                    Blocking     = ''
                    ServiceRight = ''
                    BatchRight   = ''
                }
                if ($os -and ($os.Major -lt 6 -or ($os.Major -eq 6 -and $os.Minor -lt 2))) {
                    $ctx.Blocking = "sistema operativo $($os): i gMSA richiedono Windows Server 2012 o successivi"
                }
                if ($gmsa) {
                    $info = Get-GiComputerSids $Config $c
                    if (-not $info) { $ctx.Eligibility = 'computer non trovato in AD' }
                    elseif (@($info.Sids | Where-Object { $allowed -contains $_ }).Count) { $ctx.Eligibility = 'autorizzato' }
                    else {
                        $ctx.Eligibility = 'NON autorizzato'
                        if (-not $ctx.Blocking) { $ctx.Blocking = "il computer non e' fra i principal autorizzati a leggere la password di $($gmsa.Sam): aggiungerlo al gruppo e riavviarlo (oppure klist -li 0x3e7 purge)" }
                    }
                    try {
                        $rights = @(Get-GiAccountRights $c $gmsa.Sid)
                        $ctx.ServiceRight = $(if ($rights -contains 'SeServiceLogonRight') { 'presente' } else { 'da concedere' })
                        $ctx.BatchRight = $(if ($rights -contains 'SeBatchLogonRight') { 'presente' } else { 'da concedere' })
                    } catch {
                        $ctx.ServiceRight = 'non verificabile'
                        $ctx.BatchRight = 'non verificabile'
                        Write-ToolLog "$c`: diritti del gMSA non verificabili - $($_.Exception.Message)" 'WARN'
                    }
                }
                if ($Config.ScanServices) {
                    try { Get-GiServiceItems $Config $c $cim $ctx }
                    catch { Write-ToolLog "$c`: lettura dei servizi non riuscita - $($_.Exception.Message)" 'ERROR' }
                }
                if ($Config.ScanTasks) {
                    try { Get-GiTaskItems $Config $c $cim $ctx }
                    catch { Write-ToolLog "$c`: lettura delle attivita' pianificate non riuscita - $($_.Exception.Message)" 'ERROR' }
                }
            } catch {
                Write-ToolLog "$c`: $($_.Exception.Message)" 'ERROR'
                [pscustomobject]@{
                    Key = "$c|ERR"; Utente = $c; SID = ''; Origine = ''
                    Computer = $c; Tipo = ''; Nome = ''; Account = ''; Avvio = ''; Diritto = ''; Idoneita = ''
                    Stato = "Errore: $($_.Exception.Message)"; Selectable = $false
                }
            } finally { if ($cim) { Remove-CimSession $cim -ErrorAction SilentlyContinue } }
        }
    }

    # ------------------------------------------------------------------ backup
    function Get-GiBackupDir($Config, [string]$Computer) {
        $d = Join-Path $Config.BackupDir $Computer
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
        $d
    }

    # nome file del backup: tipo e nome dell'elemento, senza il computer (gia' nella cartella)
    function Get-GiBackupName($Item) {
        $parts = $Item.Key -split '\|', 2
        $n = $parts[-1]
        ($n -replace '[\\/:*?"<>|]', '_').Trim('_')
    }

    function Save-GiBackup($Config, $Item, $Content, [string]$Extension) {
        $dir = Get-GiBackupDir $Config $Item.Computer
        $path = Join-Path $dir ('{0}_{1}{2}' -f (Get-GiBackupName $Item), (Get-Date -Format 'yyyyMMdd_HHmmss'), $Extension)
        [System.IO.File]::WriteAllText($path, [string]$Content, (New-Object System.Text.UTF8Encoding($true)))
        $path
    }

    function Get-GiLastBackup($Config, $Item, [string]$Extension) {
        $dir = Join-Path $Config.BackupDir $Item.Computer
        if (-not (Test-Path -LiteralPath $dir)) { return $null }
        @(Get-ChildItem -LiteralPath $dir -Filter ((Get-GiBackupName $Item) + '_*' + $Extension) -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1)[0]
    }

    # ------------------------------------------------------------------ applicazione
    function Get-GiServiceChangeError([int]$Code) {
        switch ($Code) {
            0 { '' }
            2 { 'accesso negato' }
            9 { 'percorso del servizio non valido' }
            15 { 'il servizio e'' bloccato' }
            21 { 'parametro non valido' }
            22 { 'account del servizio non valido (verificare che il computer sia autorizzato al gMSA)' }
            24 { 'servizio non installato' }
            default { "codice $Code" }
        }
    }

    function Set-GiServiceAccount($Cim, [string]$Name, [string]$Account, [string]$Password) {
        $p = Get-GiCimParams $Cim
        $svc = Get-CimInstance @p -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Name -replace "'", "''")) -ErrorAction Stop
        if (-not $svc) { throw "Servizio non trovato: $Name" }
        $r = Invoke-CimMethod @p -InputObject $svc -MethodName Change -Arguments @{ StartName = $Account; StartPassword = $Password } -ErrorAction Stop
        $code = [int]$r.ReturnValue
        if ($code -ne 0) { throw ("Cambio account non riuscito: " + (Get-GiServiceChangeError $code)) }
    }

    function Set-GiTaskAccount($Config, $Cim, $Item, [string]$Account, [string]$Password, [string]$TaskVersion) {
        $p = Get-GiCimParams $Cim
        $isGmsa = $Account -match '\$$'
        if ($isGmsa -and (-not $Item.TaskXmlVer -or [version]$Item.TaskXmlVer -ge [version]'1.3')) {
            $pr = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password
            Set-ScheduledTask @p -TaskName $Item.TaskName -TaskPath $Item.TaskPath -Principal $pr -ErrorAction Stop | Out-Null
            return 'principal sostituito'
        }
        # schema vecchio (o ripristino con password): riscrittura dell'XML e registrazione
        $xml = [xml](Export-ScheduledTask @p -TaskName $Item.TaskName -TaskPath $Item.TaskPath -ErrorAction Stop)
        if ($isGmsa -and $TaskVersion) { $xml.Task.SetAttribute('version', $TaskVersion) }
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('t', $xml.DocumentElement.NamespaceURI)
        $principal = $xml.SelectSingleNode('/t:Task/t:Principals/t:Principal', $ns)
        if (-not $principal) { throw "Principal non presente nell'XML dell'attivita'." }
        foreach ($tag in @('UserId', 'GroupId', 'LogonType')) {
            $n = $principal.SelectSingleNode("t:$tag", $ns)
            if ($n) { [void]$principal.RemoveChild($n) }
        }
        # ordine imposto dallo schema: prima UserId, poi LogonType (si prepende al contrario)
        foreach ($kv in @(@{ N = 'LogonType'; V = 'Password' }, @{ N = 'UserId'; V = $Account })) {
            $e = $xml.CreateElement($kv.N, $xml.DocumentElement.NamespaceURI)
            $e.InnerText = $kv.V
            [void]$principal.PrependChild($e)
        }
        $reg = @{ TaskName = $Item.TaskName; TaskPath = $Item.TaskPath; Xml = $xml.OuterXml; User = $Account; Force = $true }
        if ($Password) { $reg['Password'] = $Password }
        Register-ScheduledTask @p @reg -ErrorAction Stop | Out-Null
        if ($isGmsa -and $TaskVersion) { return "XML riscritto, schema $TaskVersion" }
        'XML ripristinato'
    }

    function Invoke-ToolItem($Config, $Item) {
        $res = @{ Esito = 'Fallito'; Messaggio = ''; Destinazione = ''; DimensioneMB = '' }
        if ($Item.Tipo -ne 'Servizio' -and $Item.Tipo -ne 'Attivita') {
            return @{ Esito = 'Saltato'; Messaggio = 'Elemento non elaborabile'; Destinazione = ''; DimensioneMB = '' }
        }
        $restore = ($Config.Action -eq 'Ripristina account precedente')
        $cim = $null
        try {
            $cim = New-GiCim $Item.Computer
            $steps = New-Object System.Collections.Generic.List[string]

            if ($restore) {
                # ---------------------------------------------------- ripristino
                if ($Item.Tipo -eq 'Servizio') {
                    $bk = Get-GiLastBackup $Config $Item '.json'
                    if (-not $bk) { throw 'Nessun backup trovato per questo servizio.' }
                    $old = (Get-Content -LiteralPath $bk.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).Account
                    if (-not $old) { throw "Backup senza account: $($bk.FullName)" }
                    $res.Destinazione = $old
                    if ($Config.DryRun) { return @{ Esito = 'Simulato'; Messaggio = "Ripristinerebbe l'account $old (backup $($bk.Name))"; Destinazione = $old; DimensioneMB = '' } }
                    Set-GiServiceAccount $cim $Item.SvcName $old ([string]$Config.RestorePassword)
                    $steps.Add("account ripristinato a $old")
                } else {
                    $bk = Get-GiLastBackup $Config $Item '.xml'
                    if (-not $bk) { throw "Nessun backup trovato per questa attivita'." }
                    $xml = [xml](Get-Content -LiteralPath $bk.FullName -Raw -Encoding UTF8)
                    $old = [string]$xml.Task.Principals.Principal.UserId
                    if (-not $old) { $old = [string]$xml.Task.Principals.Principal.GroupId }
                    $res.Destinazione = $old
                    if ($Config.DryRun) { return @{ Esito = 'Simulato'; Messaggio = "Ripristinerebbe l'XML originale (account $old, backup $($bk.Name))"; Destinazione = $old; DimensioneMB = '' } }
                    $p = Get-GiCimParams $cim
                    $reg = @{ TaskName = $Item.TaskName; TaskPath = $Item.TaskPath; Xml = $xml.OuterXml; Force = $true }
                    if ($old) { $reg['User'] = $old }
                    if ($Config.RestorePassword) { $reg['Password'] = [string]$Config.RestorePassword }
                    Register-ScheduledTask @p @reg -ErrorAction Stop | Out-Null
                    $steps.Add("XML originale ripristinato (account $old)")
                }
                return @{ Esito = 'OK'; Messaggio = ($steps -join '; '); Destinazione = $res.Destinazione; DimensioneMB = '' }
            }

            # ---------------------------------------------------- impostazione del gMSA
            $gmsa = @(Get-GiGmsa $Config $Config.Gmsa)[0]
            if (-not $gmsa) { throw "gMSA non trovato in AD: $($Config.Gmsa)" }
            $account = Get-GiGmsaAccount $gmsa
            $res.Destinazione = $account
            $right = $(if ($Item.Tipo -eq 'Servizio') { 'SeServiceLogonRight' } else { 'SeBatchLogonRight' })
            $taskVer = Get-GiTaskVersion (Get-GiOsVersion $cim)

            if ($Config.DryRun) {
                $sim = New-Object System.Collections.Generic.List[string]
                $sim.Add("backup di $($Item.Nome)")
                if ($Config.GrantRights -and $Item.Diritto -ne 'presente') { $sim.Add("concessione di $right a $account") }
                if ($Item.Tipo -eq 'Servizio') {
                    $sim.Add("account del servizio -> $account (password vuota)")
                    if ($Config.RestartServices) { $sim.Add('riavvio del servizio') }
                } else {
                    $sim.Add("principal dell'attivita' -> $account")
                    if ($Item.TaskXmlVer -and [version]$Item.TaskXmlVer -lt [version]'1.3') { $sim.Add("schema XML $($Item.TaskXmlVer) -> $taskVer") }
                }
                return @{ Esito = 'Simulato'; Messaggio = ($sim -join '; '); Destinazione = $account; DimensioneMB = '' }
            }

            # 1. backup
            if ($Item.Tipo -eq 'Servizio') {
                $bk = Save-GiBackup $Config $Item (([pscustomobject]@{
                            Computer = $Item.Computer; Servizio = $Item.SvcName; Account = $Item.Account
                            Data     = (Get-Date).ToString('s'); Tool = "$($Tool.Name) $($Tool.Version)"
                        }) | ConvertTo-Json) '.json'
            } else {
                $p = Get-GiCimParams $cim
                $bk = Save-GiBackup $Config $Item (Export-ScheduledTask @p -TaskName $Item.TaskName -TaskPath $Item.TaskPath -ErrorAction Stop) '.xml'
            }
            $steps.Add("backup: $bk")
            Write-ToolLog "Backup: $bk"

            # 2. diritto di accesso
            if ($Config.GrantRights) {
                $has = $false
                try { $has = @(Get-GiAccountRights $Item.Computer $gmsa.Sid) -contains $right } catch { }
                if ($has) { $steps.Add("$right gia' presente") }
                else {
                    Grant-GiAccountRight $Item.Computer $gmsa.Sid $right
                    $steps.Add("$right concesso")
                    Write-ToolLog "$($Item.Computer): $right concesso a $account" 'OK'
                }
            }

            # 3. cambio identita'
            if ($Item.Tipo -eq 'Servizio') {
                Set-GiServiceAccount $cim $Item.SvcName $account ''
                $steps.Add("account del servizio impostato")
                if ($Config.RestartServices) {
                    $p = Get-GiCimParams $cim
                    $svc = Get-CimInstance @p -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Item.SvcName -replace "'", "''"))
                    if ($svc.State -eq 'Running') { [void](Invoke-CimMethod @p -InputObject $svc -MethodName StopService); Start-Sleep -Seconds 3 }
                    $svc = Get-CimInstance @p -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Item.SvcName -replace "'", "''"))
                    $r = Invoke-CimMethod @p -InputObject $svc -MethodName StartService
                    if ([int]$r.ReturnValue -ne 0) { throw "Servizio non riavviato (codice $($r.ReturnValue)): ripristinare l'account precedente o avviarlo a mano." }
                    $steps.Add('servizio riavviato')
                }
            } else {
                $steps.Add((Set-GiTaskAccount $Config $cim $Item $account '' $taskVer))
            }

            # 4. verifica
            if ($Config.VerifyAfter) {
                $p = Get-GiCimParams $cim
                if ($Item.Tipo -eq 'Servizio') {
                    $svc = Get-CimInstance @p -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Item.SvcName -replace "'", "''"))
                    if ([string]$svc.StartName -ne $account) { throw "Verifica fallita: il servizio risulta ancora su $($svc.StartName)" }
                    $steps.Add("verifica: $($svc.StartName), stato $($svc.State)")
                    if ($Config.RestartServices -and $svc.State -ne 'Running') {
                        return @{ Esito = 'Attenzione'; Messaggio = (($steps -join '; ') + '; il servizio non risulta in esecuzione'); Destinazione = $account; DimensioneMB = '' }
                    }
                } else {
                    $t = Get-ScheduledTask @p -TaskName $Item.TaskName -TaskPath $Item.TaskPath -ErrorAction Stop
                    if ([string]$t.Principal.UserId -ne $account) { throw "Verifica fallita: l'attivita' risulta ancora su $($t.Principal.UserId)" }
                    $steps.Add("verifica: $($t.Principal.UserId)")
                }
            }
            @{ Esito = 'OK'; Messaggio = ($steps -join '; '); Destinazione = $account; DimensioneMB = '' }
        } catch {
            @{ Esito = 'Fallito'; Messaggio = $_.Exception.Message; Destinazione = $res.Destinazione; DimensioneMB = '' }
        } finally { if ($cim) { Remove-CimSession $cim -ErrorAction SilentlyContinue } }
    }
    #endregion
