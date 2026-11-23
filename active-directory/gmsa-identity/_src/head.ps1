<#
.SYNOPSIS
    Trova servizi e attivita' pianificate che girano con un account utente e li sposta su un gMSA, con GUI configurabile.

.DESCRIPTION
    Analisi (sola lettura) di uno o piu' computer del dominio:
      - servizi Windows avviati con un account utente (di dominio o locale), esclusi gli account
        integrati (LocalSystem, LocalService, NetworkService, NT SERVICE\*, account virtuali)
      - attivita' pianificate con lo stesso tipo di account, esclusi i task Microsoft di sistema
        e, salvo richiesta, quelli interattivi per-utente (OneDrive, Explorer)
      - per ogni elemento: idoneita' al gMSA (sistema operativo, computer autorizzato a leggerne
        la password, schema dell'attivita' pianificata) e diritto di accesso gia' presente
    Applicazione, per ogni elemento selezionato:
      1. backup: account attuale del servizio in JSON, XML completo dell'attivita' pianificata
      2. diritto necessario concesso al gMSA sul computer: "Accesso come servizio" (SeServiceLogonRight)
         per i servizi, "Accesso come processo batch" (SeBatchLogonRight) per le attivita'
      3. servizio: cambio account con password vuota; attivita': principal sostituito, con
         aggiornamento dello schema quando il task e' configurato per Vista / Server 2008
      4. verifica: rilettura dell'account impostato e, per i servizi, riavvio facoltativo
    Ripristino dell'account precedente dai backup (serve la password dell'account originale).
    Tutto via CIM (WinRM con fallback DCOM) e LSA remota: nessun modulo ActiveDirectory richiesto.
    Simulazione attiva di default.

.PARAMETER ConfigPath
    File di configurazione JSON. Default: %ProgramData%\FispaTools\GmsaIdentity\config.json

.PARAMETER NoGui
    Esecuzione senza interfaccia con la configurazione salvata.

.PARAMETER User
    Con -NoGui: elabora solo questi elementi (valore della colonna Elemento, es. "SRV01 / servizio / MioServizio").

.PARAMETER Simulate
    Con -NoGui: forza la simulazione.

.EXAMPLE
    .\Set-GmsaIdentity.ps1

.EXAMPLE
    .\Set-GmsaIdentity.ps1 -NoGui -ConfigPath D:\Config\gmsa-srv01.json -Simulate

.NOTES
    Versione: 1.0.0
    Repo:     fispas/tools (active-directory/gmsa-identity)
    Richiede: amministratore sui computer di destinazione, gMSA gia' creato in AD
              (New-ADServiceAccount) con i computer fra i principal autorizzati, PowerShell 5.1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$NoGui,
    [string[]]$User,
    [switch]$Simulate
)

$Tool = @{
    Name         = 'GmsaIdentity'
    Title        = 'gMSA: servizi e attivita'' pianificate'
    Version      = '1.0.0'
    ItemNoun     = 'elementi'
    ItemTab      = 'Servizi e attivita'''
    StartLabel   = 'Applica agli elementi'
    RunningLabel = 'Modifica degli account in corso'
    CloseWarning = ' Un servizio potrebbe restare fermo.'
    ConfirmKeys  = @('Computers', 'Gmsa', 'Action', 'GrantRights', 'UpgradeTaskSchema', 'RestartServices', 'VerifyAfter', 'BackupDir')
}
