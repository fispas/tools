# time-sync/get-timesyncgpoinventory — Get-TimeSyncGpoInventory.ps1

Inventario **in sola lettura** di tutte le GPO che agiscono sul servizio Ora di Windows (W32Time). Serve a capire chi sta configurando il time sync prima di intervenire, per esempio quando il PDC continua a tornare su `Local CMOS Clock` o su `NT5DS`.

## Cosa cerca

In tutte le GPO del dominio, anche quelle non collegate:
- modelli amministrativi *Servizio Ora di Windows* e valori `registry.pol` sotto `W32Time`
- preferenze GPP: Registro (`W32Time`, `VMICTimeProvider`), Servizi (`w32time`, `vmictimesync`), attività pianificate che usano `w32tm`
- script di avvio/arresto e file in SYSVOL e NETLOGON che contengono `w32tm`/`W32Time`

Per ogni GPO trovata: link (dominio, OU, siti) con stato e enforced, filtro WMI con la query, filtro di protezione (incluse le DENY), stato della GPO e se è **effettivamente applicata al computer corrente** (da `gpresult`). In coda lo stato W32Time locale, distinguendo i valori da criterio da quelli locali.

## Requisiti
- Windows PowerShell 5.1, shell elevata (per `gpresult`)
- Modulo GroupPolicy (GPMC)
- Esecuzione su un DC o su un computer del dominio con RSAT GPMC; per il dato "applicata qui" va lanciato sul computer da analizzare (di solito il PDC)

## Parametri
| Parametro | Default | Descrizione |
|---|---|---|
| `-Domain` | dominio dell'utente | Dominio da analizzare |
| `-OutputPath` | cartella dello script | Report HTML e CSV |
| `-SkipSysvolScan` | | Non legge il contenuto degli script in SYSVOL/NETLOGON |
| `-SkipRsop` | | Non calcola l'applicazione al computer corrente |

## Esempi
```powershell
.\Get-TimeSyncGpoInventory.ps1
.\Get-TimeSyncGpoInventory.ps1 -Domain contoso.local -OutputPath C:\Temp
.\Get-TimeSyncGpoInventory.ps1 -SkipSysvolScan -SkipRsop
```

## Output
Riepilogo in console e, in `-OutputPath`:
- `TimeSyncGPO_<dominio>_<data_ora>.html`: GPO, impostazioni, riferimenti in NETLOGON, stato locale
- `TimeSyncGPO_<dominio>_<data_ora>.csv`: una riga per impostazione trovata (separatore `;`)

## Note
- Nessuna GUI: è uno strumento di sola lettura con pochi parametri. La configurazione si fa con [set-timesyncgpo](../set-timesyncgpo/), che include la stessa analisi.
- Report HTML non ancora su `_lib/report`.

## Changelog
- **1.0.0** — prima versione
