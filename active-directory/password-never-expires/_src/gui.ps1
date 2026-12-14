
#region SPECIFICO: campi della configurazione e colonne
$ToolSchema = @(
    @{ Type = 'Section'; Label = 'Operazione' }
    @{ Key = 'Action'; Label = 'Operazione'; Type = 'Choice'; Choices = @('Rimuovi il flag', 'Ripristina il flag dal backup'); Help = 'Il ripristino rimette "Password never expires" agli utenti di un file di backup creato da questo tool.' }
    @{ Key = 'RestoreFile'; Label = 'File di backup da ripristinare'; Type = 'File'; Filter = 'Backup CSV (*.csv)|*.csv'; Help = 'Solo per il ripristino. I backup sono nella cartella dei backup, uno per esecuzione.' }
    @{ Type = 'Section'; Label = 'Ambito' }
    @{ Key = 'DomainController'; Label = 'Domain controller'; Type = 'Text'; Help = 'Vuoto = scelto automaticamente. Usato per lettura e modifica, cosi'' i dati sono coerenti.' }
    @{ Key = 'SearchBase'; Label = 'OU di partenza'; Type = 'Text'; Help = 'DN della OU (es. OU=Utenti,DC=contoso,DC=local). Vuoto = intero dominio.' }
    @{ Key = 'ShowAllUsers'; Label = 'Mostra anche gli utenti senza il flag'; Type = 'Bool'; Help = 'Compaiono in grigio, non selezionabili: utile per avere il quadro completo del dominio.' }
    @{ Type = 'Section'; Label = 'Esclusioni' }
    @{ Key = 'ExcludeUsers'; Label = 'Utenti da non modificare'; Type = 'List'; Help = 'sAMAccountName separati da punto e virgola, jolly * e ? ammessi (es. utente.test; svc-*). Non sono selezionabili e restano esclusi anche con -NoGui. Per esclusioni occasionali basta togliere la spunta nella scheda Utenti.' }
    @{ Key = 'ExcludeBuiltinAdmin'; Label = 'Escludi l''Administrator integrato (RID 500)'; Type = 'Bool'; Help = 'Riconosciuto dal SID, quindi anche se rinominato. Guest, krbtgt e DefaultAccount sono sempre esclusi.' }
    @{ Key = 'SkipDisabled'; Label = 'Escludi gli utenti disabilitati'; Type = 'Bool' }
    @{ Key = 'SkipServiceAccounts'; Label = 'Escludi gli account con SPN (account di servizio)'; Type = 'Bool'; Help = 'Se non esclusi compaiono comunque con un avviso: una password che scade su un account di servizio ferma il servizio.' }
    @{ Type = 'Section'; Label = 'Backup, log e simulazione' }
    @{ Key = 'BackupDir'; Label = 'Cartella dei backup'; Type = 'Folder'; Help = 'Prima di ogni modifica l''utente viene scritto nel CSV di backup dell''esecuzione, usato per il ripristino.' }
    @{ Key = 'LogDir'; Label = 'Cartella log e report'; Type = 'Folder' }
    @{ Key = 'DryRun'; Label = 'Simulazione (nessuna modifica)'; Type = 'Bool'; Help = 'Attiva di default: per ogni utente indica cosa verrebbe fatto. Toglierla per applicare.' }
)

$ToolColumns = @(
    @{ Name = 'Utente'; Header = 'Utente'; Weight = 12 }
    @{ Name = 'Nome'; Header = 'Nome'; Weight = 15 }
    @{ Name = 'Abilitato'; Header = 'Abilitato'; Weight = 6 }
    @{ Name = 'NeverExpires'; Header = 'Never expires'; Weight = 7 }
    @{ Name = 'UltimoCambio'; Header = 'Ultimo cambio pwd'; Weight = 10 }
    @{ Name = 'UltimoLogon'; Header = 'Ultimo logon'; Weight = 10 }
    @{ Name = 'Scadenza'; Header = 'Scadenza dopo la modifica'; Weight = 14 }
    @{ Name = 'Stato'; Header = 'Note'; Weight = 24 }
)
#endregion
