# password-never-expires — Clear-PasswordNeverExpires.ps1 (v1.0.0)

Toglie il flag **"Password never expires"** agli utenti di dominio scelti in una GUI. L'elenco mostra tutti gli utenti: quelli con il flag partono già spuntati e basta togliere la spunta a quelli da non modificare.

## Cosa fa

**Analisi (sola lettura)** di tutti gli utenti del dominio, oppure di una OU. Per ogni utente mostra:

- se ha il flag "Password never expires" (`userAccountControl` 0x10000), se è abilitato, quando ha cambiato la password l'ultima volta e quando ha fatto l'ultimo logon
- **la scadenza che avrà la password dopo la modifica**, calcolata con la policy di dominio e con la Fine-Grained Password Policy (PSO) che si applica all'utente (`msDS-ResultantPSO`)
- avvisi: password che risulterà già scaduta, account con SPN (probabili account di servizio), utenti disabilitati

Le righe che non si possono spuntare:

- gli utenti senza flag (non c'è niente da cambiare)
- Guest, krbtgt e DefaultAccount (RID 501/502/503)
- l'Administrator integrato (RID 500). Viene riconosciuto dal SID, quindi anche se è stato rinominato. Questa esclusione si può disattivare.
- gli utenti indicati in *Utenti da non modificare*

**Applicazione** agli utenti spuntati:

1. backup dell'utente nel CSV di backup dell'esecuzione
2. rimozione del flag
3. verifica, rileggendo l'attributo

**Ripristino**: rimette il flag agli utenti di un file di backup.

Il tool lavora solo via LDAP/ADSI, quindi non serve il modulo ActiveDirectory. La simulazione è attiva di default.

## Requisiti

- PowerShell 5.1, su una macchina in dominio
- un'utenza con il diritto di modificare `userAccountControl` sugli utenti (es. Domain Admins o una delega sulla OU)

## Parametri

| Parametro | Descrizione |
|---|---|
| `-ConfigPath` | File JSON di configurazione. Default: `%ProgramData%\FispaTools\PasswordNeverExpires\config.json` |
| `-NoGui` | Esecuzione senza interfaccia, con la configurazione salvata: elabora tutti gli utenti selezionabili |
| `-User` | Con `-NoGui`: elabora solo questi utenti (sAMAccountName) |
| `-Simulate` | Con `-NoGui`: forza la simulazione |

Codici di uscita: quelli standard della libreria `_lib/toolkit` (`2` = almeno un utente fallito).

## Configurazione

Tutto si imposta dalla GUI e si salva in JSON. Con *Salva come* / *Carica* si gestiscono più ambienti.

| Campo | Default | Note |
|---|---|---|
| Operazione | Rimuovi il flag | oppure *Ripristina il flag dal backup* |
| File di backup da ripristinare | — | solo per il ripristino |
| Domain controller | automatico | lo stesso DC viene usato per leggere e per scrivere |
| OU di partenza | intero dominio | DN, es. `OU=Utenti,DC=contoso,DC=local` |
| Mostra anche gli utenti senza il flag | sì | compaiono in grigio, non selezionabili |
| Utenti da non modificare | — | esclusioni fisse, separate da `;`, jolly `*` e `?` (es. `utente.test; svc-*`). Valgono anche con `-NoGui` |
| Escludi l'Administrator integrato | sì | RID 500 |
| Escludi gli utenti disabilitati | no | |
| Escludi gli account con SPN | no | se non sono esclusi compaiono comunque con un avviso |
| Cartella dei backup / log e report | `%ProgramData%\FispaTools\PasswordNeverExpires\` | |
| Simulazione | sì | toglierla per applicare |

Per un'esclusione occasionale basta togliere la spunta nella scheda **Utenti**. Per le esclusioni da ricordare sempre, ad esempio gli account tecnici di quel dominio, si usa *Utenti da non modificare*, che resta salvato nel JSON dell'ambiente.

## Esempi

```powershell
.\Clear-PasswordNeverExpires.ps1
.\Clear-PasswordNeverExpires.ps1 -NoGui -ConfigPath D:\Config\contoso.json -Simulate
.\Clear-PasswordNeverExpires.ps1 -NoGui -User mario.rossi,utente.test
```

## Output

- log e report HTML/CSV di ogni esecuzione nella cartella dei log
- un CSV di backup per esecuzione nella cartella dei backup (`SamAccountName;SID;DistinguishedName;Data`), da usare per il ripristino

## Attenzione

- Gli utenti segnalati con **password già scaduta** dovranno cambiarla al prossimo logon. Se sui Terminal Server è attivo l'NLA, finché non la cambiano non riescono ad accedere in RDP: conviene avvisarli prima, oppure cambiare loro la password.
- Una password che scade su un **account di servizio** ferma il servizio. Questi account vanno esclusi, oppure spostati su un gMSA (vedi [gmsa-identity](../gmsa-identity/)).

## Changelog
- **1.0.0** — prima versione: analisi con la scadenza calcolata da policy di dominio e PSO, preselezione degli utenti con il flag, esclusioni (RID 500, elenco con jolly, disabilitati, SPN), backup, verifica, ripristino, `-NoGui`
