# active-directory/time-sync

Sincronizzazione oraria di dominio. Indice completo nel [README in root](../../README.md).

| Tool | Uso |
|---|---|
| [set-timesyncgpo](set-timesyncgpo/) | Configurazione stabile via GPO (PDC su NTP esterno, DC su gerarchia di dominio, DC Hyper-V senza VMICTimeProvider) |
| [get-timesyncgpoinventory](get-timesyncgpoinventory/) | Inventario in sola lettura delle GPO che toccano W32Time |
| [repair-pdctimesync](repair-pdctimesync/) | Correzione locale d'emergenza sul PDC |
