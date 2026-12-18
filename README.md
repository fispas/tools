# tools

Tool e script operativi generici, eseguibili su qualunque ambiente. Nessun dato specifico di clienti: tutto è parametrizzato o auto-rilevato.

Regole complete in [CLAUDE.md](CLAUDE.md). Per un nuovo tool si parte da [`_template/`](_template/) (script semplice) oppure dalla libreria [`_lib/toolkit`](_lib/toolkit/) (tool con GUI configurabile, generato con `python _lib/build.py`). Grafica comune: tema moderno della GUI in `_lib/toolkit/core_main.ps1`, report HTML condivisi in [`_lib/report`](_lib/report/) (indicatori, ricerca, filtri per esito, ordinamento, tema chiaro/scuro, stampa/PDF).

## Indice

### Active Directory — [`active-directory/`](active-directory/)
| Tool | Descrizione | Versione |
|---|---|---|
| [gmsa-identity](active-directory/gmsa-identity/) | Trova servizi e attività pianificate con account utente di dominio e li sposta su un gMSA: analisi multi-computer, verifica dei principal autorizzati, diritti via LSA, backup, aggiornamento dello schema delle attività, ripristino | 1.0.0 |
| [password-never-expires](active-directory/password-never-expires/) | Toglie "Password never expires" agli utenti scelti in una GUI (utenti col flag gia' spuntati): scadenza calcolata da policy di dominio e PSO, avvisi per password gia' scaduta e account di servizio, esclusioni, backup, verifica, ripristino. Solo ADSI | 1.0.0 |
| [share-permissions](active-directory/share-permissions/) | Share: migrazione dei permessi da utenti a gruppi AD (RW/RO) e hardening (permessi share, ABE, cifratura), con backup e simulazione | 1.0.0 |
| [time-sync/set-timesyncgpo](active-directory/time-sync/set-timesyncgpo/) | Time sync di dominio via GPO: PDC su NTP esterno, DC sulla gerarchia di dominio, DC Hyper-V senza VMICTimeProvider; filtri WMI per ruolo, inventario DC, pulizia delle GPO esistenti con backup, verifica sui DC | 1.4.1 |
| [time-sync/get-timesyncgpoinventory](active-directory/time-sync/get-timesyncgpoinventory/) | Inventario in sola lettura delle GPO che agiscono su W32Time (modelli amministrativi, GPP, script), con link, filtri e applicazione effettiva: report HTML/CSV | 1.0.0 |
| [time-sync/repair-pdctimesync](active-directory/time-sync/repair-pdctimesync/) | Correzione locale d'emergenza del time sync del PDC verso NTP esterno, con controlli preliminari e simulazione di default | 1.1.0 |

### Remote Desktop / Terminal Server — [`rds/`](rds/)
| Tool | Descrizione | Versione |
|---|---|---|
| [fslogix/compact-vhdx](rds/fslogix/compact-vhdx/) | Compattazione offline pianificata dei VHDX FSLogix sul file server: pannello, report, storico, email; salta sessioni RDS aperte e dischi fissi, gestisce i percorsi non ASCII, una run alla volta | 2.2.1 |
| [fslogix/roaming-to-fslogix](rds/fslogix/roaming-to-fslogix/) | Migra profili Roaming (.V6) in nuovi dischi FSLogix: GUI configurabile, simulazione, -NoGui | 2.0.0 |
| [fslogix/upd-to-fslogix](rds/fslogix/upd-to-fslogix/) | Migra User Profile Disk (UPD) in FSLogix lavorando su copia: GUI configurabile, simulazione, -NoGui | 2.0.0 |
| [fslogix/local-to-fslogix](rds/fslogix/local-to-fslogix/) | Migra profili locali in FSLogix con frx.exe, profili letti da ProfileList: GUI configurabile, simulazione, -NoGui | 2.0.0 |
| [winauditpro](rds/winauditpro/) | Audit Windows Server / RDS con report HTML, ottimizzazioni apply/revert, confronto baseline: pannello, -NoGui | 2.1.1 |

### Backup — [`backup/`](backup/)
| Tool | Descrizione | Versione |
|---|---|---|
| [veeam-hardened-repo](backup/veeam-hardened-repo/) | Prepara il server Ubuntu "vrepo" per un Veeam Hardened Repository: iSCSI, multipath con alias, LUN XFS reflink con fstab e mount protetto, utente con sudo temporaneo e blindatura. Funziona da GUI Windows via SSH (analisi, passi, simulazione) oppure con il wizard `vrepo-setup.sh` direttamente sul server | 1.1.0 |

### Windows — [`windows/`](windows/)
| Tool | Descrizione | Versione |
|---|---|---|
| _nessuno ancora_ | | |

### Utility — [`utility/`](utility/)
| Tool | Descrizione | Versione |
|---|---|---|
| _nessuno ancora_ | | |

## Progetti in definizione
| Progetto | Descrizione | Stato |
|---|---|---|
| [ad-hardening](active-directory/ad-hardening/) | Fotografia della sicurezza e salute di AD (stile PingCastle / Purple Knight), hardening guidato con rollback (gMSA, LAPS, Protected Users, audit policy, Tier model), documentazione | Fotografia (31 controlli, confronto automatico) + hardening (42 azioni con simulazione, backup e verifica) + ripristino dai backup: `Invoke-ADAssessment.ps1` 0.3.1 |
| [sspr](active-directory/sspr/) | Self Service Password Reset on-prem: reset, cambio, sblocco, pannello admin, TOTP/SMS/email, dati in attributi AD confidenziali, installer guidato | 0.5.1 (.NET 10 LTS): servizio, portale multilingua, pannello admin con personalizzazione completa, report, avvisi di scadenza, campagne di registrazione, inoltro SIEM/webhook, installer guidato con gMSA in un solo file con l'applicazione incorporata (release `sspr-latest`); in collaudo |
