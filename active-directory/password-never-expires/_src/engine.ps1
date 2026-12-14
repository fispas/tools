
    #region SPECIFICO: rimozione di "Password never expires"

    function Get-ToolDefaultConfig {
        [ordered]@{
            Action              = 'Rimuovi il flag'
            RestoreFile         = ''
            DomainController    = ''
            SearchBase          = ''
            ShowAllUsers        = $true
            ExcludeUsers        = @()
            ExcludeBuiltinAdmin = $true
            SkipDisabled        = $false
            SkipServiceAccounts = $false
            BackupDir           = (Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name + '\Backup'))
            LogDir              = (Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name + '\Log'))
            DryRun              = $true
        }
    }

    function Get-ToolPrereqIssues($Config) {
        $w = @()
        if (-not $env:USERDNSDOMAIN) { $w += 'Questa macchina non sembra in dominio o l''utente non e'' di dominio: la lettura di AD potrebbe non funzionare.' }
        $w
    }

    $script:PnFlag = 0x10000
    $script:PnRestore = 'Ripristina il flag dal backup'

    # ------------------------------------------------------------------ LDAP
    function Get-PnPrefix($Config) {
        if ($Config.DomainController) { return "LDAP://$($Config.DomainController)/" }
        'LDAP://'
    }

    function Get-PnEntry($Config, [string]$Dn) {
        # "/" nel DN va protetto nel percorso ADsPath
        if ($Dn -notlike '<*>') { $Dn = $Dn.Replace('/', '\/') }
        New-Object System.DirectoryServices.DirectoryEntry((Get-PnPrefix $Config) + $Dn)
    }

    function Get-PnDefaultNc($Config) {
        $root = [adsi]((Get-PnPrefix $Config) + 'RootDSE')
        [string]$root.Properties['defaultNamingContext'][0]
    }

    # Lettura di un attributo (anche costruito, es. msDS-ResultantPSO) con ricerca Base
    function Get-PnBaseValue($Config, [string]$Dn, [string]$Attr) {
        $s = New-Object System.DirectoryServices.DirectorySearcher((Get-PnEntry $Config $Dn))
        $s.SearchScope = 'Base'
        $s.Filter = '(objectClass=*)'
        [void]$s.PropertiesToLoad.Add($Attr)
        $r = $s.FindOne()
        if ($r -and $r.Properties[$Attr.ToLower()].Count) { return $r.Properties[$Attr.ToLower()][0] }
        $null
    }

    function ConvertTo-PnSid($Value) {
        if ($null -eq $Value) { return '' }
        try { (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$Value, 0)).Value } catch { '' }
    }

    function ConvertFrom-PnFileTime($Collection) {
        if ($null -eq $Collection -or $Collection.Count -eq 0) { return $null }
        $n = [int64]$Collection[0]
        if ($n -le 0 -or $n -ge [int64]::MaxValue) { return $null }
        try { [datetime]::FromFileTime($n) } catch { $null }
    }

    # Intervallo AD (negativo, in 100 ns) -> TimeSpan; $null = la password non scade
    function ConvertTo-PnMaxAge($Value) {
        if ($null -eq $Value) { return $null }
        $n = [int64]$Value
        if ($n -eq 0 -or $n -eq [int64]::MinValue) { return $null }
        $ts = [TimeSpan]::FromTicks([math]::Abs($n))
        if ($ts.TotalDays -gt 36500) { return $null }
        $ts
    }

    function Format-PnDate($Date) {
        if ($Date) { return ([datetime]$Date).ToString('dd/MM/yyyy HH:mm') }
        '-'
    }

    function Test-PnExcluded($Config, [string]$Sam) {
        foreach ($p in @($Config.ExcludeUsers)) {
            if ($p -and $Sam -like $p) { return $p }
        }
        $null
    }

    # ------------------------------------------------------------------ policy password
    function Get-PnPolicy($Config, [string]$Nc) {
        $ctx = @{ DefaultMaxAge = (ConvertTo-PnMaxAge (Get-PnBaseValue $Config $Nc 'maxPwdAge')); HasPso = $false; PsoCache = @{} }
        try {
            $s = New-Object System.DirectoryServices.DirectorySearcher((Get-PnEntry $Config "CN=Password Settings Container,CN=System,$Nc"))
            $s.Filter = '(objectClass=msDS-PasswordSettings)'
            $s.SearchScope = 'OneLevel'
            $ctx.HasPso = @($s.FindAll()).Count -gt 0
        } catch {
            Write-ToolLog 'Password Settings Container non leggibile: uso solo la policy di dominio.' 'WARN'
        }
        $d = if ($ctx.DefaultMaxAge) { '{0:N0} giorni' -f $ctx.DefaultMaxAge.TotalDays } else { 'nessuna scadenza' }
        Write-ToolLog ('Policy di dominio: durata massima password {0}; PSO presenti: {1}' -f $d, $(if ($ctx.HasPso) { 'si' } else { 'no' }))
        $ctx
    }

    function Get-PnUserMaxAge($Config, $Ctx, [string]$Dn) {
        if (-not $Ctx.HasPso) { return $Ctx.DefaultMaxAge }
        try {
            $pso = [string](Get-PnBaseValue $Config $Dn 'msDS-ResultantPSO')
            if (-not $pso) { return $Ctx.DefaultMaxAge }
            if (-not $Ctx.PsoCache.ContainsKey($pso)) {
                $Ctx.PsoCache[$pso] = ConvertTo-PnMaxAge (Get-PnBaseValue $Config $pso 'msDS-MaximumPasswordAge')
            }
            return $Ctx.PsoCache[$pso]
        } catch { return $Ctx.DefaultMaxAge }
    }

    # Scadenza della password una volta tolto il flag
    function Get-PnExpiry($MaxAge, $PwdLastSet, [datetime]$Now) {
        if (-not $MaxAge) { return @{ Text = 'Nessuna (la policy non fa scadere)'; Warn = '' } }
        if (-not $PwdLastSet) { return @{ Text = 'Cambio richiesto al prossimo logon'; Warn = 'dovra'' cambiare la password al prossimo logon' } }
        $exp = ([datetime]$PwdLastSet) + $MaxAge
        if ($exp -le $Now) {
            return @{ Text = ('SCADUTA SUBITO (era il {0})' -f $exp.ToString('dd/MM/yyyy')); Warn = 'password gia'' scaduta dopo la modifica' }
        }
        $days = [math]::Floor(($exp - $Now).TotalDays)
        $warn = ''
        if ($days -le 14) { $warn = "password in scadenza tra $days giorni" }
        @{ Text = ('{0} (tra {1} gg)' -f $exp.ToString('dd/MM/yyyy'), $days); Warn = $warn }
    }

    function Test-ToolConfig($Config, [switch]$Scan) {
        $e = @()
        if ($Config.Action -eq $script:PnRestore) {
            if (-not $Config.RestoreFile) { $e += 'Indicare il file di backup da ripristinare.' }
            elseif (-not (Test-Path -LiteralPath $Config.RestoreFile)) { $e += "File di backup non trovato: $($Config.RestoreFile)" }
        }
        if ($Scan) { return $e }
        if (-not $Config.BackupDir) { $e += 'Indicare la cartella dei backup.' }
        if (-not $Config.LogDir) { $e += 'Indicare la cartella dei log.' }
        $e
    }

    # ------------------------------------------------------------------ elenco utenti
    function Get-PnRestoreItems($Config) {
        $rows = @(Import-Csv -LiteralPath $Config.RestoreFile -Delimiter ';' -Encoding UTF8)
        if (-not $rows.Count -or -not ($rows[0].PSObject.Properties['SID'])) { throw "Il file non e' un backup di questo tool: $($Config.RestoreFile)" }
        Write-ToolLog ('Backup {0}: {1} utenti.' -f $Config.RestoreFile, $rows.Count)
        foreach ($b in $rows) {
            $it = [ordered]@{
                Key = $b.SID; Utente = $b.SamAccountName; SID = $b.SID; Origine = $b.DistinguishedName
                Nome = ''; Abilitato = ''; NeverExpires = ''; UltimoCambio = ''; UltimoLogon = ''; Scadenza = ''
                Stato = 'Pronto'; Selectable = $true; Preselect = $true
            }
            try {
                $de = Get-PnEntry $Config "<SID=$($b.SID)>"
                $de.RefreshCache(@('userAccountControl', 'name'))
                $uac = [int]$de.Properties['userAccountControl'].Value
                $it.Nome = [string]$de.Properties['name'].Value
                $it.Abilitato = $(if ($uac -band 2) { 'No' } else { 'Si' })
                $it.NeverExpires = $(if ($uac -band $script:PnFlag) { 'Si' } else { 'No' })
                if ($uac -band $script:PnFlag) { $it.Stato = 'Flag gia'' presente'; $it.Selectable = $false; $it.Preselect = $false }
            } catch {
                $it.Stato = 'Utente non trovato in AD'; $it.Selectable = $false; $it.Preselect = $false
            }
            [pscustomobject]$it
        }
    }

    function Get-ToolItems($Config) {
        if ($Config.Action -eq $script:PnRestore) { return @(Get-PnRestoreItems $Config) }

        $nc = Get-PnDefaultNc $Config
        $base = $nc
        if ($Config.SearchBase) { $base = $Config.SearchBase }
        $ctx = Get-PnPolicy $Config $nc

        $flagFilter = ''
        if (-not $Config.ShowAllUsers) { $flagFilter = '(userAccountControl:1.2.840.113556.1.4.803:=65536)' }
        $s = New-Object System.DirectoryServices.DirectorySearcher((Get-PnEntry $Config $base))
        $s.Filter = "(&(objectCategory=person)(objectClass=user)$flagFilter)"
        $s.PageSize = 500
        foreach ($p in @('sAMAccountName', 'name', 'distinguishedName', 'userAccountControl', 'pwdLastSet', 'lastLogonTimestamp', 'objectSid', 'servicePrincipalName')) {
            [void]$s.PropertiesToLoad.Add($p)
        }

        $now = Get-Date
        $list = New-Object System.Collections.Generic.List[object]
        $found = $s.FindAll()
        try {
            foreach ($r in $found) {
                $p = $r.Properties
                $sam = [string]$p['samaccountname'][0]
                $dn = [string]$p['distinguishedname'][0]
                $uac = [int]$p['useraccountcontrol'][0]
                $sid = ConvertTo-PnSid $p['objectsid'][0]
                $rid = ($sid -split '-')[-1]
                $flag = ($uac -band $script:PnFlag) -ne 0
                $enabled = ($uac -band 2) -eq 0
                $spn = $p['serviceprincipalname'].Count -gt 0
                $pls = ConvertFrom-PnFileTime $p['pwdlastset']

                $it = [ordered]@{
                    Key = $sid; Utente = $sam; SID = $sid; Origine = $dn
                    Nome = [string]$p['name'][0]
                    Abilitato = $(if ($enabled) { 'Si' } else { 'No' })
                    NeverExpires = $(if ($flag) { 'Si' } else { 'No' })
                    UltimoCambio = (Format-PnDate $pls)
                    UltimoLogon = (Format-PnDate (ConvertFrom-PnFileTime $p['lastlogontimestamp']))
                    Scadenza = '-'; Stato = 'Pronto'; Selectable = $false; Preselect = $false; Ordine = 1
                }

                $excl = Test-PnExcluded $Config $sam
                if ($rid -in @('501', '502', '503')) { $it.Stato = "Account integrato (RID $rid), non modificabile" }
                elseif (-not $flag) { $it.Stato = 'Gia'' senza flag' }
                else {
                    $it.Ordine = 0
                    $exp = Get-PnExpiry (Get-PnUserMaxAge $Config $ctx $dn) $pls $now
                    $it.Scadenza = $exp.Text
                    if ($rid -eq '500' -and $Config.ExcludeBuiltinAdmin) { $it.Stato = 'Escluso: Administrator integrato (RID 500)' }
                    elseif ($excl) { $it.Stato = "Escluso: utenti da non modificare ($excl)" }
                    elseif (-not $enabled -and $Config.SkipDisabled) { $it.Stato = 'Escluso: utente disabilitato' }
                    elseif ($spn -and $Config.SkipServiceAccounts) { $it.Stato = 'Escluso: account di servizio (SPN)' }
                    else {
                        $it.Selectable = $true
                        $it.Preselect = $true
                        $warn = New-Object System.Collections.Generic.List[string]
                        if ($exp.Warn) { $warn.Add($exp.Warn) }
                        if ($spn) { $warn.Add('ha SPN: probabile account di servizio') }
                        if (-not $enabled) { $warn.Add('disabilitato') }
                        if ($warn.Count) { $it.Stato = 'Attenzione: ' + ($warn -join '; ') }
                    }
                }
                $list.Add([pscustomobject]$it)
            }
        } finally { $found.Dispose() }

        $sel = @($list | Where-Object { $_.Selectable }).Count
        Write-ToolLog ('Utenti letti: {0}; con il flag: {1}; selezionabili: {2}.' -f $list.Count, @($list | Where-Object { $_.Ordine -eq 0 }).Count, $sel)
        @($list | Sort-Object Ordine, Utente)
    }

    # ------------------------------------------------------------------ esecuzione
    function Save-PnBackup($Config, $Item) {
        if (-not (Test-Path -LiteralPath $Config.BackupDir)) { New-Item -ItemType Directory -Path $Config.BackupDir -Force | Out-Null }
        $name = 'Backup_{0}.csv' -f (Get-Date -Format 'yyyyMMdd')
        if ($State.LogFile) { $name = '{0}_backup.csv' -f [System.IO.Path]::GetFileNameWithoutExtension($State.LogFile) }
        $file = Join-Path $Config.BackupDir $name
        $line = [pscustomobject]@{ SamAccountName = $Item.Utente; SID = $Item.SID; DistinguishedName = $Item.Origine; Data = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') } |
            ConvertTo-Csv -NoTypeInformation -Delimiter ';'
        if (-not (Test-Path -LiteralPath $file)) { $line | Set-Content -LiteralPath $file -Encoding UTF8 -ErrorAction Stop }
        else { $line | Select-Object -Skip 1 | Add-Content -LiteralPath $file -Encoding UTF8 -ErrorAction Stop }
        $file
    }

    function Invoke-ToolItem($Config, $Item) {
        $restore = ($Config.Action -eq $script:PnRestore)
        $de = Get-PnEntry $Config "<SID=$($Item.SID)>"
        $de.RefreshCache(@('userAccountControl'))
        $uac = [int]$de.Properties['userAccountControl'].Value
        $has = ($uac -band $script:PnFlag) -ne 0

        if ($restore) {
            if ($has) { return @{ Esito = 'Saltato'; Messaggio = 'Flag gia'' presente' } }
            if ($Config.DryRun) { return @{ Esito = 'Simulato'; Messaggio = 'Rimetterebbe "Password never expires"' } }
            $de.Properties['userAccountControl'].Value = ($uac -bor $script:PnFlag)
            $de.CommitChanges()
            $de.RefreshCache(@('userAccountControl'))
            if (([int]$de.Properties['userAccountControl'].Value -band $script:PnFlag) -eq 0) { throw 'Verifica fallita: il flag non risulta impostato.' }
            return @{ Esito = 'OK'; Messaggio = 'Flag ripristinato' }
        }

        if (-not $has) { return @{ Esito = 'Saltato'; Messaggio = 'Flag gia'' assente' } }
        if ($Config.DryRun) { return @{ Esito = 'Simulato'; Messaggio = "Toglierebbe il flag. Scadenza password: $($Item.Scadenza)" } }
        $bk = Save-PnBackup $Config $Item
        $de.Properties['userAccountControl'].Value = ($uac -band (-bnot $script:PnFlag))
        $de.CommitChanges()
        $de.RefreshCache(@('userAccountControl'))
        if (([int]$de.Properties['userAccountControl'].Value -band $script:PnFlag) -ne 0) { throw 'Verifica fallita: il flag risulta ancora impostato.' }
        $esito = 'OK'
        if ($Item.Stato -like 'Attenzione*') { $esito = 'Attenzione' }
        @{ Esito = $esito; Messaggio = "Flag rimosso. Scadenza password: $($Item.Scadenza)"; Destinazione = $bk }
    }
    #endregion
