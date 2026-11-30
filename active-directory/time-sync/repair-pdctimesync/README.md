# time-sync/repair-pdctimesync — Repair-PdcTimeSync.ps1

Correzione **locale e immediata** del time sync del PDC Emulator verso server NTP esterni. È uno strumento d'emergenza: la configurazione stabile va fatta via GPO con [set-timesyncgpo](../set-timesyncgpo/). Se una GPO impone `Type=NT5DS` al PDC, questa correzione viene sovrascritta al refresh successivo dei criteri (sui DC ogni 5 minuti circa).

## Cosa fa

Senza `-Apply`, sola lettura:
1. shell elevata e scrittura nel registro `W32Time` (se negata mostra owner e ACL e si ferma; tipico di ACL alterate o EDR)
2. il computer è il PDC FSMO del dominio
3. policy W32Time applicate: se una GPO impone un `Type` diverso da `NTP` si ferma (salvo `-Force`)
4. test UDP 123 verso il primo server NTP

Con `-Apply`, in più:
5. `w32tm /config /manualpeerlist /syncfromflags:manual /reliable:yes`
6. `NtpClient\Enabled=1`, parentesi `MaxPos/MaxNegPhaseCorrection` almeno 1 ora (48 ore se assenti o troppo strette), riavvio del servizio
7. resync, `w32tm /query /status`, configurazione da criterio e locale, `w32tm /monitor` sui DC
8. ricerca in sola lettura delle GPO con impostazioni W32Time collegate a dominio e OU dei DC

## Requisiti
- Windows PowerShell 5.1, shell elevata, eseguito **sul PDC**
- UDP 123 in uscita verso i server NTP
- Facoltativi: moduli ActiveDirectory e GroupPolicy (monitor dei DC e ricerca GPO)

## Parametri
| Parametro | Default | Descrizione |
|---|---|---|
| `-NtpServers` | `0.it.pool.ntp.org` … `3.it.pool.ntp.org` | Server NTP esterni |
| `-PeerFlags` | `0x8` | Flag dei peer (modalità client) |
| `-Apply` | | Applica la configurazione; senza, solo controlli |
| `-SkipGpoScan` | | Salta la ricerca delle GPO |
| `-Force` | | Prosegue anche se una GPO impone un `Type` diverso da NTP |

## Esempi
```powershell
.\Repair-PdcTimeSync.ps1
.\Repair-PdcTimeSync.ps1 -Apply
.\Repair-PdcTimeSync.ps1 -Apply -NtpServers 'ntp1.inrim.it','ntp2.inrim.it'
```

## Output
Solo console.

## Note
- Sui DC virtuali Hyper-V, se il PDC continua a oscillare, controllare `VMICTimeProvider`: se è attivo e l'host prende l'ora dal dominio si crea un loop. Set-TimeSyncGpo lo disattiva via GPO.
- Nessuna GUI: strumento d'emergenza da riga di comando.

## Changelog
- **1.1.0** — simulazione di default (`-Apply` per applicare); nome conforme ai verbi approvati (prima `TimeSync-Fix-PDC.ps1`)
- **1.0.0** — prima versione: verifica elevazione e scrittura nel registro, verifica policy, test NTP, configurazione via `w32tm`
