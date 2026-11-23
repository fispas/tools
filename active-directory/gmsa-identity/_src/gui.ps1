
#region SPECIFICO: campi della configurazione e colonne
$ToolSchema = @(
    @{ Type = 'Section'; Label = 'Computer da analizzare' }
    @{ Key = 'Computers'; Label = 'Computer'; Type = 'List'; Help = 'Nomi separati da punto e virgola (es. SRV01; SRV02). Vuoto = solo questa macchina. Un singolo * = tutti i server abilitati del dominio. In remoto servono WinRM (o DCOM) e i diritti di amministratore.' }
    @{ Key = 'DomainController'; Label = 'Domain controller'; Type = 'Text'; Help = 'Vuoto = scelto automaticamente. Usato per tutte le ricerche LDAP (gMSA, computer, gruppi).' }
    @{ Type = 'Section'; Label = 'Account gestito (gMSA)' }
    @{ Key = 'Gmsa'; Label = 'gMSA'; Type = 'Text'; Help = 'sAMAccountName del gMSA, con o senza il $ finale (es. gmsaServizi). Deve gia'' esistere in AD: si crea con New-ADServiceAccount indicando in -PrincipalsAllowedToRetrieveManagedPassword il gruppo con i computer autorizzati.' }
    @{ Type = 'Section'; Label = 'Cosa cercare' }
    @{ Key = 'ScanServices'; Label = 'Servizi Windows'; Type = 'Bool'; Help = 'Solo quelli avviati con un account utente: LocalSystem, LocalService, NetworkService, NT SERVICE\* e account virtuali sono esclusi e non vanno mai spostati su un gMSA.' }
    @{ Key = 'ScanTasks'; Label = 'Attivita'' pianificate'; Type = 'Bool' }
    @{ Key = 'ExcludeTaskPaths'; Label = 'Cartelle di attivita'' escluse'; Type = 'List'; Help = 'Percorsi separati da punto e virgola. \Microsoft\ contiene le attivita'' di sistema e va lasciato escluso.' }
    @{ Key = 'IncludeLocal'; Label = 'Includi anche gli account locali del computer'; Type = 'Bool'; Help = 'Di default vengono elencati solo gli account di dominio, gli unici sostituibili con un gMSA senza altre modifiche.' }
    @{ Key = 'IncludeInteractive'; Label = 'Includi le attivita'' interattive (per-utente)'; Type = 'Bool'; Help = 'Attivita'' come OneDrive o Explorer, legate alla sessione di un utente: con un gMSA girerebbero solo in background. Normalmente non vanno toccate.' }
    @{ Key = 'ExcludeAccounts'; Label = 'Account da ignorare'; Type = 'List'; Help = 'Nomi o caratteri jolly separati da punto e virgola (es. CONTOSO\svc-legacy; *\sqlagent).' }
    @{ Type = 'Section'; Label = 'Azione' }
    @{ Key = 'Action'; Label = 'Operazione'; Type = 'Choice'; Choices = @('Imposta il gMSA', 'Ripristina account precedente'); Help = 'Il ripristino rilegge i backup creati da questo tool. Per rimettere un account utente serve la sua password: i gMSA non la richiedono, gli account normali si.' }
    @{ Key = 'GrantRights'; Label = 'Concedi il diritto di accesso necessario'; Type = 'Bool'; Help = '"Accesso come servizio" (SeServiceLogonRight) per i servizi, "Accesso come processo batch" (SeBatchLogonRight) per le attivita'' pianificate. Viene scritto nella policy locale del computer: senza, il servizio non parte e l''attivita'' restituisce 0x80070569.' }
    @{ Key = 'UpgradeTaskSchema'; Label = 'Aggiorna lo schema delle attivita'' troppo vecchie'; Type = 'Bool'; Help = 'Le attivita'' configurate per "Windows Vista / Server 2008" non accettano i gMSA. Con questa opzione l''XML viene riscritto allo schema supportato dal sistema (1.3 o 1.4) mantenendo trigger, azioni e impostazioni.' }
    @{ Key = 'RestartServices'; Label = 'Riavvia i servizi dopo il cambio'; Type = 'Bool'; Help = 'Il nuovo account diventa effettivo solo al riavvio del servizio. Attenzione: comporta un''interruzione.' }
    @{ Key = 'VerifyAfter'; Label = 'Verifica l''account dopo la modifica'; Type = 'Bool'; Help = 'Rilegge servizio e attivita'' dal computer e confronta l''account impostato.' }
    @{ Type = 'Section'; Label = 'Backup, log e simulazione' }
    @{ Key = 'BackupDir'; Label = 'Cartella dei backup'; Type = 'Folder'; Help = 'Prima di ogni modifica: account del servizio in JSON ed export XML completo dell''attivita'' pianificata, in una sottocartella per computer.' }
    @{ Key = 'RestorePassword'; Label = 'Password per il ripristino'; Type = 'Password'; Help = 'Solo per "Ripristina account precedente" verso un account utente normale. Non viene mai salvata nel file di configurazione: va digitata a ogni esecuzione.' }
    @{ Key = 'LogDir'; Label = 'Cartella log e report'; Type = 'Folder' }
    @{ Key = 'DryRun'; Label = 'Simulazione (nessuna modifica)'; Type = 'Bool'; Help = 'Attiva di default: per ogni elemento elenca i passi che verrebbero eseguiti.' }
)

$ToolColumns = @(
    @{ Name = 'Computer'; Header = 'Computer'; Weight = 9 }
    @{ Name = 'Tipo'; Header = 'Tipo'; Weight = 6 }
    @{ Name = 'Nome'; Header = 'Nome'; Weight = 20 }
    @{ Name = 'Account'; Header = 'Account attuale'; Weight = 13 }
    @{ Name = 'Avvio'; Header = 'Stato / avvio'; Weight = 10 }
    @{ Name = 'Diritto'; Header = 'Diritto gMSA'; Weight = 8 }
    @{ Name = 'Idoneita'; Header = 'Computer autorizzato'; Weight = 10 }
    @{ Name = 'Stato'; Header = 'Note'; Weight = 24 }
)
#endregion
