<#
.SYNOPSIS
    Rimuove il flag "Password never expires" dagli utenti di dominio scelti, con GUI configurabile.

.DESCRIPTION
    Analisi (sola lettura) di tutti gli utenti del dominio o di una OU:
      - flag "Password never expires" (userAccountControl 0x10000), stato, ultimo cambio password, ultimo logon
      - scadenza che avra' la password dopo la modifica, calcolata con la policy di dominio e con le
        Fine-Grained Password Policy (PSO) effettive dell'utente
      - avvisi: password che risultera' gia' scaduta, account con SPN (probabili account di servizio), disabilitati
    Gli utenti con il flag partono spuntati: si tolgono le spunte a quelli da non toccare.
    Non selezionabili: utenti senza flag, Guest/krbtgt/DefaultAccount, Administrator integrato (RID 500,
    anche se rinominato, disattivabile), utenti in "Utenti da non modificare" (jolly * e ? ammessi).
    Applicazione: backup CSV dell'utente, rimozione del flag, verifica rileggendo l'attributo.
    Ripristino: rimette il flag agli utenti di un backup.
    Tutto via LDAP/ADSI: non serve il modulo ActiveDirectory. Simulazione attiva di default.

.PARAMETER ConfigPath
    File di configurazione JSON. Default: %ProgramData%\FispaTools\PasswordNeverExpires\config.json

.PARAMETER NoGui
    Esecuzione senza interfaccia con la configurazione salvata: elabora tutti gli utenti selezionabili.

.PARAMETER User
    Con -NoGui: elabora solo questi utenti (sAMAccountName).

.PARAMETER Simulate
    Con -NoGui: forza la simulazione.

.EXAMPLE
    .\Clear-PasswordNeverExpires.ps1

.EXAMPLE
    .\Clear-PasswordNeverExpires.ps1 -NoGui -ConfigPath D:\Config\contoso.json -Simulate

.EXAMPLE
    .\Clear-PasswordNeverExpires.ps1 -NoGui -User mario.rossi,utente.test

.NOTES
    Versione: 1.0.0
    Repo:     fispas/tools (active-directory/password-never-expires)
    Richiede: macchina in dominio, diritto di modifica di userAccountControl sugli utenti, PowerShell 5.1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$NoGui,
    [string[]]$User,
    [switch]$Simulate
)

$Tool = @{
    Name          = 'PasswordNeverExpires'
    Title         = 'Password never expires'
    Version       = '1.0.0'
    ItemNoun      = 'utenti'
    ItemTab       = 'Utenti'
    StartLabel    = 'Applica agli utenti selezionati'
    RunningLabel  = 'Modifica degli utenti in corso'
    RequiresAdmin = $false
    ConfirmKeys   = @('Action', 'DomainController', 'SearchBase', 'BackupDir')
}
