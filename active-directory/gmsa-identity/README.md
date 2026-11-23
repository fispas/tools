# gmsa-identity — Set-GmsaIdentity.ps1

Trova i **servizi Windows** e le **attività pianificate** che girano con un account utente di dominio e li sposta, uno per uno o in blocco, su un **gMSA** (Group Managed Service Account).

Risolve il problema classico dei domini cresciuti nel tempo: processi automatici che funzionano con l'utenza amministratore e la sua password salvata sul server. La password non può essere cambiata senza fermare i processi, e chi compromette il server ottiene credenziali amministrative sull'intera rete. Un gMSA ha una password generata e ruotata da Active Directory, che nessuno conosce e che non viene mai digitata.

## Cosa fa

**Analisi (sola lettura)** su uno o più computer:

- servizi avviati con un account utente, di dominio o locale. Gli account integrati (`LocalSystem`, `LocalService`, `NetworkService`, `NT SERVICE\*`, account virtuali) sono esclusi: non vanno mai spostati su un gMSA
- attività pianificate con lo stesso tipo di account, escluse quelle di sistema sotto `\Microsoft\` e, salvo richiesta, quelle interattive per-utente (OneDrive, Explorer)
- per ogni computer: sistema operativo compatibile, se il computer è fra i principal autorizzati a leggere la password del gMSA, se il diritto di accesso è già presente
- per ogni attività: versione dello schema XML, perché quelle configurate per *Windows Vista / Server 2008* non accettano un gMSA

**Applicazione**, sugli elementi selezionati:

1. **backup** — account del servizio in JSON, export XML completo dell'attività pianificata, in una sottocartella per computer
2. **diritto di accesso** — `SeServiceLogonRight` ("Accesso come servizio") per i servizi, `SeBatchLogonRight` ("Accesso come processo batch") per le attività, scritti nella policy locale del computer tramite LSA. Senza, il servizio non parte e l'attività restituisce `0x80070569`
3. **cambio identità** — servizio: account con password vuota via `Win32_Service.Change`; attività: principal sostituito, con riscrittura dell'XML e aggiornamento dello schema quando il task è troppo vecchio (trigger, azioni e impostazioni restano invariati)
4. **verifica** — rilettura dell'account effettivamente impostato e, per i servizi, riavvio facoltativo

**Ripristino** dell'account precedente dai backup. Per tornare a un account utente normale serve la sua password, che il tool chiede in un campo mascherato e non salva mai nel file di configurazione.

Simulazione attiva di default: elenca per ogni elemento i passi che verrebbero eseguiti, senza toccare nulla.

## Requisiti

- amministratore sui computer di destinazione; in remoto WinRM (con fallback automatico a DCOM) e l'accesso LSA remota
- il gMSA deve già esistere in AD, creato con `New-ADServiceAccount`, con i computer fra i principal autorizzati
- sui computer di destinazione: Windows Server 2012 o successivi (i gMSA non esistono su 2008 R2 e precedenti)
- PowerShell 5.1 sulla macchina da cui si esegue, con il modulo `ScheduledTasks` per la parte attività
- **non serve** il modulo ActiveDirectory: tutte le interrogazioni di AD usano ADSI

Preparazione del gMSA, se non c'è già (una volta per dominio la KDS Root Key):

```powershell
Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))   # solo in lab o con un solo DC
New-ADGroup -Name "GRP-gMSA-Servizi" -GroupScope Global -GroupCategory Security -Path "OU=Gruppi,DC=contoso,DC=local"
Add-ADGroupMember "GRP-gMSA-Servizi" -Members "SRV01$","SRV02$"
New-ADServiceAccount -Name "gmsaServizi" -DNSHostName "gmsaServizi.contoso.local" `
  -PrincipalsAllowedToRetrieveManagedPassword "GRP-gMSA-Servizi" -KerberosEncryptionType AES128,AES256
```

Un computer aggiunto al gruppo vede la nuova appartenenza solo dopo un riavvio, oppure dopo `klist -li 0x3e7 purge`. Il tool segnala in chiaro, nella colonna *Computer autorizzato*, i computer che non possono ancora leggere la password.

## Parametri

| Parametro | Descrizione |
|---|---|
| `-ConfigPath` | File JSON di configurazione. Default: `%ProgramData%\FispaTools\GmsaIdentity\config.json` |
| `-NoGui` | Esecuzione senza interfaccia, con la configurazione salvata |
| `-User` | Con `-NoGui`: elabora solo questi elementi (valore della colonna *Elemento*) |
| `-Simulate` | Con `-NoGui`: forza la simulazione |

## Configurazione

Tutto si imposta dalla GUI e si salva in JSON (`Salva come` / `Carica` per più ambienti).

| Campo | Note |
|---|---|
| `Computers` | Vuoto = questa macchina. Un singolo `*` = tutti i server abilitati del dominio |
| `DomainController` | Vuoto = scelto automaticamente |
| `Gmsa` | sAMAccountName del gMSA, con o senza `$` finale |
| `ScanServices` / `ScanTasks` | Cosa cercare |
| `ExcludeTaskPaths` | Default `\Microsoft\` |
| `IncludeLocal` | Include anche gli account locali del computer |
| `IncludeInteractive` | Include le attività interattive per-utente |
| `ExcludeAccounts` | Nomi o caratteri jolly, es. `CONTOSO\svc-legacy; *\sqlagent` |
| `Action` | `Imposta il gMSA` oppure `Ripristina account precedente` |
| `GrantRights` | Concede il diritto di accesso necessario |
| `UpgradeTaskSchema` | Aggiorna lo schema delle attività troppo vecchie |
| `RestartServices` | Riavvia i servizi dopo il cambio (comporta un'interruzione) |
| `VerifyAfter` | Rilegge e confronta l'account impostato |
| `BackupDir` / `LogDir` | Cartelle di backup, log e report |
| `RestorePassword` | Solo per il ripristino; mascherata e mai salvata su disco |
| `DryRun` | Simulazione, attiva di default |

## Esempi

```powershell
# Interfaccia grafica
.\Set-GmsaIdentity.ps1

# Simulazione pianificata su una configurazione salvata
.\Set-GmsaIdentity.ps1 -NoGui -ConfigPath D:\Config\gmsa-srv01.json -Simulate

# Solo due elementi, senza interfaccia
.\Set-GmsaIdentity.ps1 -NoGui -ConfigPath D:\Config\gmsa-srv01.json `
  -User 'SRV01 / servizio / MioServizio', 'SRV01 / attivita / \Backup notturno'
```

## Output

- log testuale e report CSV nella cartella dei log
- report HTML con indicatori per esito, ricerca, filtri, ordinamento e stampa/PDF
- backup in `<BackupDir>\<Computer>\`: `SVC_<servizio>_<data>.json`, `TASK_<percorso><nome>_<data>.xml`

Codici di uscita con `-NoGui`: `0` tutto bene, `1` configurazione non valida, `2` almeno un elemento fallito.

## Avvertenze

- un gMSA **non è amministratore**: eredita solo i permessi che gli vengono dati su cartelle, condivisioni e database. Se il processo accede a risorse con permessi espliciti dell'account precedente, vanno concessi anche al gMSA prima del cambio
- funziona solo verso risorse del dominio: un processo che scrive su un dispositivo o un host non aggiunto al dominio non può usare un gMSA
- un servizio prende la nuova identità **solo al riavvio**: finché non si riavvia continua a girare con quella vecchia
- alcuni applicativi verificano la password all'avvio o la chiedono in fase di configurazione: con un gMSA non funzionano. Va provato un elemento per volta, partendo dalla simulazione
- i servizi di sistema di Windows non vanno mai spostati su un gMSA: hanno già account integrati con i privilegi corretti

## Changelog

### 1.0.0
- prima versione: analisi multi-computer di servizi e attività con account utente, verifica di idoneità al gMSA (sistema operativo, principal autorizzati, schema delle attività), concessione dei diritti via LSA anche remota, backup, cambio identità con aggiornamento dello schema XML, verifica, riavvio facoltativo dei servizi e ripristino dai backup
