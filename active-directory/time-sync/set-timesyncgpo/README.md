# time-sync/set-timesyncgpo — Set-TimeSyncGpo.ps1

Configura la sincronizzazione oraria di un dominio Active Directory tramite GPO, secondo la gerarchia standard:

- **PDC Emulator del dominio radice** → server NTP esterni
- **altri DC e PDC dei domini figli** → gerarchia di dominio (NT5DS)
- **DC virtuali Hyper-V** → `VMICTimeProvider` disattivato, così il DC non prende l'ora dall'host
- **server membri e client** → nessuna modifica (gerarchia di dominio, default)

I filtri WMI si basano sul ruolo (`DomainRole`), quindi se il ruolo PDC viene trasferito la configurazione segue il nuovo PDC senza interventi.

Script singolo, nessun dato cliente nel codice: dominio, PDC, OU dei DC, DC e GPO esistenti sono rilevati in automatico. Nomi, server NTP e opzioni si impostano dalla GUI o da parametro.

## Requisiti

- Windows PowerShell 5.1, shell **elevata**, account **Domain Admin**
- Modulo GroupPolicy (GPMC); il modulo ActiveDirectory non è necessario
- Esecuzione su un DC del dominio, preferibilmente il **PDC Emulator** (così fa anche gpupdate e resync locali)
- UDP 123 in uscita dal PDC verso i server NTP
- Facoltativi: WinRM/DCOM verso i DC (inventario della piattaforma), regole firewall "Gestione remota attività pianificate" (gpupdate remoto)

Si lancia **una volta per dominio**. In una foresta con più domini va lanciato in ogni dominio: nel dominio radice crea anche la GPO NTP esterno, nei domini figli no.

## Uso

Salvare il file ed eseguirlo come file (non incollarlo in console: `#Requires` verrebbe ignorato).

```powershell
.\Set-TimeSyncGpo.ps1                                       # GUI
.\Set-TimeSyncGpo.ps1 -NoGui -Preview                       # solo piano, nessuna modifica
.\Set-TimeSyncGpo.ps1 -NoGui                                # crea/aggiorna le GPO, nessuna pulizia
.\Set-TimeSyncGpo.ps1 -NoGui -CleanupGpo 'GPO-A','GPO-B'    # + elimina/ripulisce queste GPO
.\Set-TimeSyncGpo.ps1 -NoGui -Cleanup                       # + elimina/ripulisce tutte quelle rilevate
.\Set-TimeSyncGpo.ps1 -NoGui -Yes -NtpServers 'ntp1.inrim.it','ntp2.inrim.it'
```

Flusso consigliato in GUI: la finestra analizza DC e GPO all'apertura → leggere il log → spuntare le GPO da eliminare/ripulire (nessuna è preselezionata) → **Anteprima** → **Applica**.

### Parametri

| Parametro | Default | Note |
|---|---|---|
| `-NtpServers` | `ntp1.inrim.it`, `ntp2.inrim.it`, `0.it.pool.ntp.org`, `1.it.pool.ntp.org` | Almeno 2 fonti indipendenti; per il pool usare i nomi numerati |
| `-PeerFlags` | `0x8` | Modalità client |
| `-PdcGpoName` / `-DcGpoName` / `-VmicGpoName` | `GPO-TimeSync-PDC-NTP` / `GPO-TimeSync-DC-DomHier` / `GPO-TimeSync-VirtualDC-NoVMIC` | |
| `-WmiPdcName` / `-WmiDcName` / `-WmiVdcName` | `TimeSync - PDC Emulator` / `TimeSync - DC gerarchia dominio` / `TimeSync - DC virtuali Hyper-V` | |
| `-BackupPath` | `GPO-Backup-TimeSync` accanto allo script | Backup GPO e log |
| `-Cleanup` / `-CleanupGpo` | nessuna pulizia | Solo senza GUI |
| `-NoDcGpo`, `-NoVmicGpo` | | Salta la GPO corrispondente |
| `-NoAnnounceReliable` | | AnnounceFlags 10 invece di 5 sul PDC |
| `-KeepSecureTimeSeeding` | | Non imposta `UtilizeSslTimeData=0` sul PDC |
| `-NoLocalApply`, `-NoRemoteGpupdate` | | Salta verifica locale / gpupdate remoto |
| `-Preview`, `-Yes`, `-NoGui` | | |

## Cosa fa

1. **Analisi**
   - Inventario dei DC (inclusi RODC): OU, ruolo, piattaforma. Avvisa per DC fuori dall'OU dei DC (non riceverebbero le GPO) e per DC su VMware o altri hypervisor (sincronizzazione ora del guest agent da disattivare a mano).
   - Tutte le GPO del dominio con impostazioni Windows Time:
     - `ELIMINA`: contiene solo impostazioni time sync
     - `PULISCI`: contiene anche altro, oppure è una Default Policy; si rimuovono solo le impostazioni W32Time
     - `MANUALE`: `w32tm`/W32Time in script, attività pianificate o servizi; solo segnalata
2. **Filtri WMI**: creati o riusati. Se esiste un filtro con lo stesso nome ma query diversa usato da altre GPO, lo script si ferma.
3. **GPO** collegate all'OU Domain Controllers, con il filtro associato *prima* del link:
   - **PDC** (solo dominio radice): `Type=NTP`, server NTP, client e server NTP abilitati, Global Configuration con `AnnounceFlags=5` e `UtilizeSslTimeData=0`
   - **DC**: `Type=NT5DS` (filtro `DomainRole = 4` nel dominio radice, `>= 4` nei domini figli)
   - **DC virtuali Hyper-V**: preferenza GPP `VMICTimeProvider\Enabled=0`
4. **Backup** (`Backup-GPO`) di ogni GPO toccata, poi eliminazione o pulizia con verifica dei residui. Se la creazione fallisce, la pulizia non parte; se l'associazione di un filtro fallisce, il link viene disattivato.
5. **Verifica**: gpupdate (in finestra nascosta, terminato dopo 150 s se resta su una richiesta di riavvio) e resync sul PDC, configurazione da criterio, peer attivi, gpupdate remoto sugli altri DC e sorgente ora di ogni DC.

## Output

Nella cartella `-BackupPath`:
- `Set-TimeSyncGpo_<dominio>_<data_ora>.log`: piano, azioni eseguite, verifiche
- `<data_ora>\`: backup `Backup-GPO` di ogni GPO toccata, prima della modifica

## Dopo l'esecuzione

- Gli host Hyper-V passano l'ora alle VM non DC: devono essere allineati (gerarchia di dominio o NTP). La correzione dell'ora sull'host è un intervento lato host.
- Controllo generale: `w32tm /monitor` dopo qualche minuto.
- Sui DC VMware: `VMwareToolboxCmd.exe timesync status` (deve risultare disabled).

## Ripristino

Backup nella cartella indicata alla fine del log (`-BackupPath\<data_ora>`).

```powershell
Restore-GPO -Name '<GPO modificata>' -Path '<cartella backup>'
Import-GPO -BackupGpoName '<GPO eliminata>' -TargetName '<GPO eliminata>' -Path '<cartella backup>' -CreateIfNeeded
```

Una GPO eliminata e ripristinata con `Import-GPO` va ricollegata a mano alle OU indicate nel log (`link:`).

Strumenti collegati: [get-timesyncgpoinventory](../get-timesyncgpoinventory/) per l'inventario in sola lettura, [repair-pdctimesync](../repair-pdctimesync/) per una correzione locale d'emergenza sul PDC.

## Limiti noti

- Le voci `MANUALE` (script, attività pianificate, servizi) vanno gestite a mano.
- La sincronizzazione ora di VMware Tools e di altri hypervisor non è gestita via GPO: lo script la segnala soltanto.
- In una foresta con più domini lo script va lanciato in ciascun dominio.
- Non ancora sulla libreria `_lib/toolkit`: GUI propria (WinForms) senza salvataggio della configurazione in JSON; la simulazione e' il pulsante Anteprima / `-Preview`.

## Changelog
- **1.4.1** — gpupdate in finestra nascosta con timeout: non resta piu' bloccato sulla richiesta di riavvio/disconnessione (anche da PowerShell ISE)
- **1.4.0** — inventario DC (OU, RODC, piattaforma) con avvisi per DC fuori dall'OU e su VMware/altri hypervisor; GPO DC con Type=NT5DS per seguire il trasferimento del ruolo PDC; niente configurazione locale sul PDC (solo GPO); dominio figlio: niente GPO NTP esterno; nessuna GPO preselezionata per la pulizia (`-Cleanup`/`-CleanupGpo` senza GUI); voci MANUALE (script, attivita', servizi); stop se un filtro WMI omonimo con query diversa e' usato da altre GPO; controlli `w32tm` compatibili con Windows in italiano; blocco se lo scarto del PDC supera 48 ore; gpupdate remoto e sorgente ora di ogni DC; OU dei DC tramite well-known GUID; finestra ridimensionabile
- **1.3.0** — gpupdate non interattivo (risposta N alla richiesta di riavvio, timeout 120 s)
- **1.2.0** — associazione del filtro WMI tramite API GPMC con verifica; filtro associato prima del link; link disattivato se l'associazione fallisce
- **1.1.0** — finestra in primo piano all'avvio
- **1.0.0** — prima versione: GPO PDC e DC virtuali, pulizia GPO esistenti con backup, verifica sul PDC
