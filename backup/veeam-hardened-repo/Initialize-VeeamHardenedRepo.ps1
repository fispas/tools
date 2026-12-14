<#
.SYNOPSIS
    Configura via SSH un server Ubuntu come hardened repository Veeam (iSCSI, multipath, LUN XFS, utente, blindatura), con GUI configurabile.

.DESCRIPTION
    Pannello Windows che guida la configurazione della macchina "vrepo" appena installata.
    Il lavoro sul server lo fa vrepo-setup.sh (incorporato in questo file), eseguito via OpenSSH:
      1. Accesso: chiave SSH dedicata, installazione di vrepo-setup.sh e regola sudo limitata allo script
      2. Pacchetti (open-iscsi, xfsprogs, parted, multipath-tools) e ora di sistema (NTP)
      3. Initiator iSCSI (nome, node.startup automatico)
      4. Target: discovery sui portali indicati, login con avvio automatico, CHAP, record non usati eliminati
      5. Multipath: profilo QNAP o generico, alias multipath con il nome della LUN
      6. LUN: GPT, XFS reflink/crc 4K, fstab per UUID (_netdev,nofail), mount protetto con chattr +i
      7. Utente Veeam: creazione, password generata, sudo temporaneo, permessi 700 sui repository
      8. Blindatura dopo l'aggiunta in VBR: via sudo, password bloccata, chiave e regola del tool rimosse, SSH spento
    Analizza legge lo stato del server e propone i passi e le LUN trovate. Simulazione attiva di default.
    Lo stesso script si usa anche da solo sul server: sudo ./vrepo-setup.sh (wizard a menu).

.PARAMETER ConfigPath
    File di configurazione JSON. Default: %ProgramData%\FispaTools\VeeamHardenedRepo\config.json

.PARAMETER NoGui
    Esecuzione senza interfaccia con la configurazione salvata. Richiede -User con i passi da eseguire.

.PARAMETER User
    Con -NoGui: passi da eseguire, con il nome mostrato nella colonna Passo
    (Accesso, Pacchetti, NTP, Initiator, Target, Multipath, LUN:<nome>, Utente, Blindatura, Disconnessione).

.PARAMETER Simulate
    Con -NoGui: forza la simulazione.

.EXAMPLE
    .\Initialize-VeeamHardenedRepo.ps1

.EXAMPLE
    .\Initialize-VeeamHardenedRepo.ps1 -NoGui -ConfigPath D:\Profili\vrepo01.json -User Pacchetti,NTP,Initiator,Target,Multipath -Simulate

.NOTES
    Versione: 1.1.0
    Repo:     fispas/tools (backup/veeam-hardened-repo)
    Richiede: client OpenSSH di Windows (ssh.exe, ssh-keygen.exe), PowerShell 5.1; sul server Ubuntu 22.04/24.04 con un utente amministratore (sudo)
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$NoGui,
    [string[]]$User,
    [switch]$Simulate
)

$Tool = @{
    Name          = 'VeeamHardenedRepo'
    Title         = 'Veeam Hardened Repository: configurazione vrepo'
    Version       = '1.1.0'
    ItemNoun      = 'passi'
    ItemTab       = 'Passi'
    StartLabel    = 'Esegui i passi'
    RunningLabel  = 'Configurazione del server in corso'
    CloseWarning  = "`nUn comando gia' avviato sul server prosegue fino alla fine."
    RequiresAdmin = $false
    ConfirmKeys   = @('Host', 'SshUser', 'IscsiPortals', 'Multipath', 'MountBase', 'VeeamUser', 'ForceFormat', 'SshDisable')
}

#region AVVIO (libreria _lib/toolkit)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$isSta = [System.Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA'
# $Tool.RequiresAdmin = $false per i tool in sola lettura che funzionano anche da utente standard
$needAdmin = -not ($Tool.ContainsKey('RequiresAdmin') -and -not $Tool.RequiresAdmin)
if (-not $NoGui -and ((-not $isAdmin -and $needAdmin) -or -not $isSta)) {
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($ConfigPath) { $argList += @('-ConfigPath', "`"$ConfigPath`"") }
    try {
        if ($isAdmin -or -not $needAdmin) { Start-Process -FilePath powershell.exe -ArgumentList $argList }
        else { Start-Process -FilePath powershell.exe -ArgumentList $argList -Verb RunAs }
    } catch {
        Write-Error "Avvio come amministratore annullato o non riuscito: $($_.Exception.Message)"
    }
    return
}
if (-not $isAdmin -and $needAdmin) {
    Write-Error 'Servono i privilegi di amministratore: aprire PowerShell come amministratore.'
    exit 1
}

$State = [hashtable]::Synchronized(@{
    Queue      = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    Cancel     = $false
    Headless   = [bool]$NoGui
    LogDir     = $null
    LogFile    = $null
    ReportFile = $null
})
#endregion

# Motore: definito una volta, usato dalla GUI, dal runspace di esecuzione e dalla modalita' -NoGui
$Engine = {
    #region MOTORE BASE (libreria _lib/toolkit, comune a tutti i tool GUI del repo)
#region RPT-ASSETS (generato da _lib/build.py da _lib/report: non modificare qui)
function ConvertTo-RptHtml([object]$Text) { [System.Net.WebUtility]::HtmlEncode([string]$Text) }

# Tono grafico di un esito: ok / warn / err / info / sim / neutral
function Get-RptTone([string]$Status) {
    switch -Regex ($Status) {
        '^(OK|Conforme|Completato|Compattato|Riuscito|Risolto|Migliorato)' { return 'ok' }
        '^(Attenzione|Saltato|Avviso|Da applicare|Warning|Peggiorato|Nuove evidenze)' { return 'warn' }
        '^(Fallito|Critico|Errore|Error|Nuovo rischio)' { return 'err' }
        '^(Simulato|Simulazione)' { return 'sim' }
        '^(Info|Non applicabile|Pronto)' { return 'info' }
        default { return 'neutral' }
    }
}

function New-RptBadge([string]$Status, [string]$Tone) {
    if (-not $Tone) { $Tone = Get-RptTone $Status }
    "<span class=`"badge $Tone`">$(ConvertTo-RptHtml $Status)</span>"
}

function New-RptKpi([object]$Value, [string]$Label, [string]$Tone = '') {
    "<div class=`"kpi $Tone`"><div class=`"v`">$(ConvertTo-RptHtml $Value)</div><div class=`"l`">$(ConvertTo-RptHtml $Label)</div></div>"
}

# Anello percentuale (es. punteggio 0-100)
function New-RptScore([int]$Percent, [string]$Label, [string]$Tone = '') {
    $c = switch ($Tone) { 'ok' { 'var(--ok)' } 'warn' { 'var(--warn)' } 'err' { 'var(--err)' } default { 'var(--accent)' } }
    $p = [math]::Max(0, [math]::Min(100, $Percent))
    "<div class=`"kpi $Tone`"><div class=`"score`"><div class=`"ring`" style=`"--p:$p;--c:$c`"><b>$p</b></div><div><div class=`"v`" style=`"font-size:20px`">$(ConvertTo-RptHtml $Label)</div><div class=`"l`">su 100</div></div></div></div>"
}

function New-RptCard([string]$Title, [string]$BodyHtml, [string]$Note = '') {
    $n = ''
    if ($Note) { $n = "<span class=`"n`">$(ConvertTo-RptHtml $Note)</span>" }
    "<section class=`"card`"><h2>$(ConvertTo-RptHtml $Title) $n</h2><div class=`"body`">$BodyHtml</div></section>"
}

# Tabella con ricerca, filtro per stato e ordinamento.
# Columns: @{ Name; Header; Num = $true; Badge = $true; Mono = $true }
function New-RptTable {
    param([string]$Title, $Rows, $Columns, [string]$StatusColumn = 'Esito', [switch]$HideEmpty)
    $rows = @($Rows)
    $cols = @($Columns)
    if ($HideEmpty) { $cols = @($cols | Where-Object { $c = $_; $c.Badge -or @($rows | Where-Object { [string]$_.($c.Name) -ne '' }).Count }) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<section class=`"card`" data-filter><h2>$(ConvertTo-RptHtml $Title) <span class=`"n`"></span></h2>")
    [void]$sb.Append('<div class="toolbar"><input type="search" placeholder="Cerca...">')
    if ($StatusColumn) {
        foreach ($g in @($rows | Group-Object { [string]$_.$StatusColumn } | Sort-Object Name)) {
            if (-not $g.Name) { continue }
            [void]$sb.Append("<span class=`"chip`" data-v=`"$(ConvertTo-RptHtml $g.Name)`">$(ConvertTo-RptHtml $g.Name)<span class=`"c`">$($g.Count)</span></span>")
        }
    }
    [void]$sb.Append('</div>')
    if (-not $rows.Count) { [void]$sb.Append('<div class="empty">Nessun elemento.</div></section>'); return $sb.ToString() }
    [void]$sb.Append('<div class="tw"><table class="sort"><thead><tr>')
    foreach ($c in $cols) { [void]$sb.Append("<th>$(ConvertTo-RptHtml $c.Header)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $rows) {
        $s = ''
        if ($StatusColumn) { $s = [string]$r.$StatusColumn }
        [void]$sb.Append("<tr data-row data-s=`"$(ConvertTo-RptHtml $s)`">")
        foreach ($c in $cols) {
            $v = $r.($c.Name)
            if ($v -is [array]) { $v = $v -join '; ' }
            if ($c.Badge -and "$v") { [void]$sb.Append("<td data-v=`"$(ConvertTo-RptHtml $v)`">$(New-RptBadge ([string]$v))</td>") }
            elseif ($c.Num) { [void]$sb.Append("<td class=`"num`">$(ConvertTo-RptHtml $v)</td>") }
            elseif ($c.Mono) { [void]$sb.Append("<td class=`"mono`">$(ConvertTo-RptHtml $v)</td>") }
            else { [void]$sb.Append("<td>$(ConvertTo-RptHtml $v)</td>") }
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div></section>')
    $sb.ToString()
}

# Documento completo: barra superiore (tema chiaro/scuro, espandi, stampa), indicatori, contenuto
function New-RptDocument {
    param([string]$Title, [string]$Subtitle, [string]$Badge = 'FT', [string]$HeroHtml = '', [string]$BodyHtml = '', [string]$Footer = '', [string]$ExtraCss = '')
    $ini = ConvertTo-RptHtml $Badge
    $hero = ''
    if ($HeroHtml) { $hero = "<div class=`"hero`">$HeroHtml</div>" }
    if (-not $Footer) { $Footer = "Generato il $((Get-Date).ToString('dd/MM/yyyy HH:mm')) su $env:COMPUTERNAME da $env:USERDOMAIN\$env:USERNAME" }
    @"
<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<title>$(ConvertTo-RptHtml $Title)</title><style>$script:RptCss
$ExtraCss</style><script>$script:RptJs</script></head>
<body><header class="top"><div class="in"><div class="logo">$ini</div><div><h1>$(ConvertTo-RptHtml $Title)</h1><div class="sub">$(ConvertTo-RptHtml $Subtitle)</div></div>
<div class="act"><button class="btn" id="expand" type="button">Espandi tutto</button><button class="btn" id="theme" type="button">Tema</button><button class="btn" id="print" type="button">Stampa / PDF</button></div></div></header>
<main>$hero$BodyHtml</main><footer>$(ConvertTo-RptHtml $Footer)</footer></body></html>
"@
}

# Report standard di un'esecuzione: indicatori per esito e tabella dei risultati
function New-RptRunReport {
    param([string]$Title, [string]$Subtitle, [string]$Badge, $Results, [string]$Path, [string]$ItemHeader = 'Elemento')
    $res = @($Results)
    $kpi = New-Object System.Collections.Generic.List[string]
    $kpi.Add((New-RptKpi $res.Count 'Elementi elaborati'))
    foreach ($e in @('OK', 'Simulato', 'Info', 'Attenzione', 'Critico', 'Non verificato', 'Saltato', 'Fallito', 'Annullato')) {
        $n = @($res | Where-Object { $_.Esito -eq $e }).Count
        if ($n) { $kpi.Add((New-RptKpi $n $e (Get-RptTone $e))) }
    }
    $dur = ($res | Measure-Object -Property DurataSec -Sum).Sum
    if ($dur) { $kpi.Add((New-RptKpi ('{0:N0} s' -f $dur) 'Durata totale' 'neutral')) }
    $cols = @(
        @{ Name = 'Utente'; Header = $ItemHeader }
        @{ Name = 'Esito'; Header = 'Esito'; Badge = $true }
        @{ Name = 'Messaggio'; Header = 'Dettaglio' }
        @{ Name = 'Origine'; Header = 'Origine'; Mono = $true }
        @{ Name = 'Destinazione'; Header = 'Destinazione'; Mono = $true }
        @{ Name = 'DimensioneMB'; Header = 'MB'; Num = $true }
        @{ Name = 'DurataSec'; Header = 'Secondi'; Num = $true }
    )
    $body = New-RptTable -Title 'Risultati' -Rows $res -Columns $cols -HideEmpty
    $html = New-RptDocument -Title $Title -Subtitle $Subtitle -Badge $Badge -HeroHtml ($kpi -join '') -BodyHtml $body
    [System.IO.File]::WriteAllText($Path, $html, (New-Object System.Text.UTF8Encoding($true)))
    $Path
}
$script:RptCss = @'
:root{--bg:#f6f7fb;--surface:#ffffff;--surface2:#f1f4f9;--border:#e3e8f0;--text:#0f172a;--muted:#64748b;--accent:#2563eb;--accent-soft:#dbeafe;--ok:#16a34a;--ok-soft:#dcfce7;--warn:#d97706;--warn-soft:#fef3c7;--err:#dc2626;--err-soft:#fee2e2;--info:#0891b2;--info-soft:#cffafe;--sim:#7c3aed;--sim-soft:#ede9fe;--neutral:#64748b;--neutral-soft:#e2e8f0;--radius:14px;--shadow:0 1px 2px rgba(15,23,42,.05),0 4px 16px rgba(15,23,42,.06)}
[data-theme=dark]{--bg:#0b1020;--surface:#121a2e;--surface2:#18223a;--border:#24304d;--text:#e6ebf5;--muted:#94a3b8;--accent:#60a5fa;--accent-soft:#1e3a8a55;--ok:#4ade80;--ok-soft:#14532d66;--warn:#fbbf24;--warn-soft:#78350f66;--err:#f87171;--err-soft:#7f1d1d66;--info:#22d3ee;--info-soft:#164e6366;--sim:#a78bfa;--sim-soft:#4c1d9566;--neutral:#94a3b8;--neutral-soft:#33415566;--shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.35)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.top{position:sticky;top:0;z-index:20;background:color-mix(in srgb,var(--bg) 82%,transparent);backdrop-filter:saturate(1.4) blur(14px);border-bottom:1px solid var(--border)}
.top .in{max-width:1240px;margin:0 auto;padding:14px 28px;display:flex;align-items:center;gap:16px}
.logo{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,var(--accent),#7c3aed);display:grid;place-items:center;color:#fff;font-weight:700;font-size:15px;flex:none}
.top h1{font-size:17px;margin:0;font-weight:650;letter-spacing:-.01em}
.top .sub{color:var(--muted);font-size:12.5px}
.top .act{margin-left:auto;display:flex;gap:8px}
.btn{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:10px;padding:7px 12px;font:inherit;font-size:13px;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.btn:hover{border-color:var(--accent);color:var(--accent)}
main{max-width:1240px;margin:0 auto;padding:24px 28px 60px}
.hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:22px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden}
.kpi:before{content:"";position:absolute;inset:0 auto 0 0;width:4px;background:var(--tone,var(--accent))}
.kpi .v{font-size:28px;font-weight:700;letter-spacing:-.02em;line-height:1.1}
.kpi .l{color:var(--muted);font-size:12.5px;margin-top:4px}
.kpi.ok{--tone:var(--ok)}.kpi.warn{--tone:var(--warn)}.kpi.err{--tone:var(--err)}.kpi.info{--tone:var(--info)}.kpi.sim{--tone:var(--sim)}.kpi.neutral{--tone:var(--neutral)}
.score{display:flex;align-items:center;gap:18px}
.ring{--p:0;--c:var(--accent);width:64px;height:64px;border-radius:50%;background:conic-gradient(var(--c) calc(var(--p)*1%),var(--surface2) 0);display:grid;place-items:center;flex:none}
.ring b{width:50px;height:50px;border-radius:50%;background:var(--surface);display:grid;place-items:center;font-size:15px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);margin:0 0 18px;overflow:hidden}
.card>h2{font-size:15px;margin:0;padding:14px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:10px;font-weight:650}
.card>h2 .n{color:var(--muted);font-weight:500;font-size:13px}
.card .body{padding:16px 18px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--border);background:var(--surface2)}
.toolbar input{flex:1;min-width:200px;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:10px;padding:8px 12px;font:inherit}
.toolbar input:focus{outline:2px solid var(--accent-soft);border-color:var(--accent)}
.chip{border:1px solid var(--border);background:var(--surface);color:var(--muted);border-radius:999px;padding:5px 11px;font-size:12.5px;cursor:pointer;user-select:none}
.chip.on{background:var(--accent);border-color:var(--accent);color:#fff}
.chip .c{opacity:.75;margin-left:4px}
.tw{overflow:auto;max-height:72vh}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px}
th{position:sticky;top:0;background:var(--surface2);color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em;text-align:left;padding:10px 14px;border-bottom:1px solid var(--border);cursor:pointer;white-space:nowrap;z-index:1}
th:hover{color:var(--text)}
th.asc:after{content:" \2191"}th.desc:after{content:" \2193"}
td{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:top}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:var(--surface2)}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600;white-space:nowrap;background:var(--neutral-soft);color:var(--neutral)}
.badge:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.badge.ok{background:var(--ok-soft);color:var(--ok)}.badge.warn{background:var(--warn-soft);color:var(--warn)}.badge.err{background:var(--err-soft);color:var(--err)}.badge.info{background:var(--info-soft);color:var(--info)}.badge.sim{background:var(--sim-soft);color:var(--sim)}
.muted{color:var(--muted)}
.mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:12.5px}
details.item{border-bottom:1px solid var(--border)}
details.item:last-child{border-bottom:0}
details.item>summary{list-style:none;cursor:pointer;padding:12px 18px;display:flex;gap:12px;align-items:center}
details.item>summary::-webkit-details-marker{display:none}
details.item>summary:before{content:"\203A";color:var(--muted);font-size:18px;transition:transform .15s;width:10px}
details.item[open]>summary:before{transform:rotate(90deg)}
details.item>summary .t{flex:1;font-weight:600}
details.item .det{padding:0 18px 16px 40px}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;font-size:13.5px}
.kv b{color:var(--muted);font-weight:600}
.bar{height:8px;background:var(--surface2);border-radius:99px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--accent);border-radius:99px}
.empty{padding:28px;text-align:center;color:var(--muted)}
footer{max-width:1240px;margin:0 auto;padding:0 28px 40px;color:var(--muted);font-size:12px}
.hidden{display:none!important}
@media (max-width:720px){.top .in,main{padding-left:14px;padding-right:14px}.top .act{display:none}}
@media print{.top{position:static;backdrop-filter:none}.top .act,.toolbar{display:none}.tw{max-height:none;overflow:visible}body{background:#fff}.card,.kpi{box-shadow:none;break-inside:avoid}details.item{break-inside:avoid}details.item>.det{display:block}}
'@
$script:RptJs = @'
(function(){
var root=document.documentElement,key='fispa-report-theme';
try{var t=localStorage.getItem(key);if(t)root.dataset.theme=t;else if(window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)root.dataset.theme='dark';}catch(e){}
function q(s,r){return (r||document).querySelector(s)}function qa(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s))}
document.addEventListener('DOMContentLoaded',function(){
var tb=q('#theme');if(tb)tb.addEventListener('click',function(){var d=root.dataset.theme==='dark'?'light':'dark';root.dataset.theme=d;try{localStorage.setItem(key,d)}catch(e){}});
var pb=q('#print');if(pb)pb.addEventListener('click',function(){qa('details.item').forEach(function(d){d.open=true});window.print()});
var xb=q('#expand');if(xb)xb.addEventListener('click',function(){var all=qa('details.item'),open=all.some(function(d){return !d.open});all.forEach(function(d){d.open=open})});
qa('[data-filter]').forEach(function(card){
 var input=q('input[type=search]',card),chips=qa('.chip',card),rows=qa('[data-row]',card),cnt=q('.n',card);
 function apply(){var term=(input&&input.value||'').toLowerCase().trim(),on=chips.filter(function(c){return c.classList.contains('on')}).map(function(c){return c.dataset.v}),vis=0;
  rows.forEach(function(r){var okT=!term||r.textContent.toLowerCase().indexOf(term)>=0,okC=!on.length||on.indexOf(r.dataset.s)>=0,show=okT&&okC;r.classList.toggle('hidden',!show);if(show)vis++});
  if(cnt)cnt.textContent=vis+' / '+rows.length}
 if(input)input.addEventListener('input',apply);chips.forEach(function(c){c.addEventListener('click',function(){c.classList.toggle('on');apply()})});apply();
});
qa('table.sort').forEach(function(t){qa('th',t).forEach(function(th,i){th.addEventListener('click',function(){
 var body=t.tBodies[0],rows=Array.prototype.slice.call(body.rows),asc=!th.classList.contains('asc');qa('th',t).forEach(function(h){h.classList.remove('asc','desc')});th.classList.add(asc?'asc':'desc');
 rows.sort(function(a,b){var x=a.cells[i].dataset.v||a.cells[i].textContent,y=b.cells[i].dataset.v||b.cells[i].textContent,nx=parseFloat(x),ny=parseFloat(y);
  var r=(!isNaN(nx)&&!isNaN(ny)&&/^-?[\d.,]+$/.test(x.trim())&&/^-?[\d.,]+$/.test(y.trim()))?nx-ny:x.localeCompare(y,'it',{numeric:true,sensitivity:'base'});return asc?r:-r});
 rows.forEach(function(r){body.appendChild(r)})})})});
});
})();
'@
#endregion RPT-ASSETS

    function Write-ToolLog {
        param(
            [string]$Message,
            [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP')][string]$Level = 'INFO'
        )
        $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.PadRight(5), $Message
        if ($State.LogFile) {
            try { Add-Content -LiteralPath $State.LogFile -Value $line -Encoding UTF8 -ErrorAction Stop } catch { }
        }
        if ($State.Headless) {
            $color = switch ($Level) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'STEP' { 'Cyan' } default { 'Gray' } }
            Write-Host $line -ForegroundColor $color
        } elseif ($State.Queue) {
            $State.Queue.Enqueue(@{ T = 'log'; L = $Level; M = $line })
        }
    }

    function Send-ToolMessage([hashtable]$Message) {
        if (-not $State.Headless -and $State.Queue) { $State.Queue.Enqueue($Message) }
    }

    # SID -> account (DOMINIO\utente) senza modulo ActiveDirectory; nome visualizzato via ADSI se disponibile
    function Resolve-SidAccount([string]$Sid) {
        try {
            $nt = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
        } catch { return $null }
        $parts = $nt.Split('\', 2)
        $domain = ''; $sam = $nt
        if ($parts.Count -eq 2) { $domain = $parts[0]; $sam = $parts[1] }
        $display = ''
        if ($domain -and $domain -ne $env:COMPUTERNAME) {
            try {
                $de = [adsi]"LDAP://<SID=$Sid>"
                if ($de.Properties['displayName'].Count -gt 0) { $display = [string]$de.Properties['displayName'][0] }
            } catch { }
        }
        [pscustomobject]@{ Account = $nt; Domain = $domain; Sam = $sam; DisplayName = $display }
    }

    function Resolve-AccountSid([string]$Domain, [string]$Sam) {
        try {
            if ($Domain) { $nt = New-Object System.Security.Principal.NTAccount($Domain, $Sam) }
            else { $nt = New-Object System.Security.Principal.NTAccount($Sam) }
            $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch { $null }
    }

    function Test-ExcludedUser($Config, [string]$Sam) {
        @($Config.ExcludeUsers) -contains $Sam
    }

    function Test-FileExclusive([string]$Path) {
        try {
            $fs = [System.IO.File]::Open($Path, 'Open', 'ReadWrite', 'None')
            $fs.Close()
            $true
        } catch { $false }
    }

    function Get-FreeBytes([string]$Path) {
        if (-not ('FispaTools.NativeDisk' -as [type])) {
            Add-Type -Namespace FispaTools -Name NativeDisk -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool GetDiskFreeSpaceEx(string lpDirectoryName, out ulong lpFreeBytesAvailable, out ulong lpTotalNumberOfBytes, out ulong lpTotalNumberOfFreeBytes);
'@
        }
        $p = $Path
        while ($p -and -not (Test-Path -LiteralPath $p)) { $p = Split-Path -Parent $p }
        if (-not $p) { return $null }
        if (-not $p.EndsWith('\')) { $p += '\' }
        $free = [uint64]0; $total = [uint64]0; $totalFree = [uint64]0
        if ([FispaTools.NativeDisk]::GetDiskFreeSpaceEx($p, [ref]$free, [ref]$total, [ref]$totalFree)) { return [double]$free }
        $null
    }

    function Assert-FreeSpace([string]$Path, [double]$Bytes) {
        if ($Bytes -le 0) { return }
        $free = Get-FreeBytes $Path
        if ($null -eq $free) { Write-ToolLog "Spazio libero non verificabile su $Path" 'WARN'; return }
        if ($free -lt $Bytes) {
            throw ('Spazio insufficiente su {0}: liberi {1:N1} GB, necessari {2:N1} GB' -f $Path, ($free / 1GB), ($Bytes / 1GB))
        }
    }

    # Avvio processo con lettura asincrona di stdout/stderr (niente deadlock su output lunghi)
    function Invoke-ProcessCapture([string]$FilePath, [string]$Arguments) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = $Arguments
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        $p.WaitForExit()
        [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $out.Result; StdErr = $err.Result }
    }

    function Invoke-ToolRun($Config, $Items) {
        $list = @($Items)
        $n = $list.Count
        $results = New-Object System.Collections.Generic.List[object]
        $mode = 'ESECUZIONE REALE'
        if ($Config.DryRun) { $mode = 'SIMULAZIONE (nessuna modifica)' }
        if ($Tool.ReadOnly) { $mode = 'SOLA LETTURA' }
        Write-ToolLog ('=== {0} {1} - {2} {3} - {4}' -f $Tool.Title, $Tool.Version, $n, $Tool.ItemNoun, $mode) 'STEP'
        # configurazione nel log, senza i valori segreti (password, token, chiavi)
        foreach ($k in @($Config.Keys)) {
            $v = if ($k -match 'Password|Secret|Token|ApiKey|Credential') { '(nascosto)' } else { (@($Config[$k]) -join '; ') }
            Write-ToolLog ('  {0} = {1}' -f $k, $v)
        }
        for ($i = 0; $i -lt $n; $i++) {
            $item = $list[$i]
            if ($State.Cancel) {
                for ($j = $i; $j -lt $n; $j++) {
                    $results.Add([pscustomobject]@{ Utente = $list[$j].Utente; SID = $list[$j].SID; Origine = $list[$j].Origine; Destinazione = ''; Esito = 'Annullato'; Messaggio = "Annullato dall'operatore"; DurataSec = 0; DimensioneMB = '' })
                    Send-ToolMessage @{ T = 'row'; K = $list[$j].Key; E = 'Annullato' }
                }
                Write-ToolLog "Annullato dall'operatore: $($n - $i) $($Tool.ItemNoun) non elaborati." 'WARN'
                break
            }
            Send-ToolMessage @{ T = 'prog'; C = $i; N = $n; M = ('{0}/{1} {2}' -f ($i + 1), $n, $item.Utente) }
            Write-ToolLog ('--- [{0}/{1}] {2} ({3})' -f ($i + 1), $n, $item.Utente, $item.SID) 'STEP'
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $r = @{ Esito = 'Fallito'; Messaggio = ''; Destinazione = ''; DimensioneMB = '' }
            try {
                $o = Invoke-ToolItem -Config $Config -Item $item
                foreach ($k in @($o.Keys)) { $r[$k] = $o[$k] }
            } catch {
                $r.Esito = 'Fallito'
                $r.Messaggio = $_.Exception.Message
                Write-ToolLog "Errore: $($r.Messaggio)" 'ERROR'
            }
            $sw.Stop()
            $lvl = switch ($r.Esito) { 'OK' { 'OK' } 'Fallito' { 'ERROR' } 'Critico' { 'ERROR' } 'Saltato' { 'WARN' } 'Attenzione' { 'WARN' } default { 'INFO' } }
            $txt = $r.Esito
            if ($r.Messaggio) { $txt += " - $($r.Messaggio)" }
            Write-ToolLog ('{0}: {1} ({2:N0} s)' -f $item.Utente, $txt, $sw.Elapsed.TotalSeconds) $lvl
            Send-ToolMessage @{ T = 'row'; K = $item.Key; E = $r.Esito }
            $results.Add([pscustomobject]@{
                Utente = $item.Utente; SID = $item.SID; Origine = $item.Origine; Destinazione = $r.Destinazione
                Esito = $r.Esito; Messaggio = $r.Messaggio; DurataSec = [math]::Round($sw.Elapsed.TotalSeconds, 0); DimensioneMB = $r.DimensioneMB
                Dati = $r['Dati']
            })
        }
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $State.ReportFile = Join-Path $State.LogDir ('{0}_Report_{1}.csv' -f $Tool.Name, $stamp)
        try { $results | Select-Object -Property * -ExcludeProperty Dati | Export-Csv -LiteralPath $State.ReportFile -NoTypeInformation -Delimiter ';' -Encoding UTF8 -ErrorAction Stop }
        catch { Write-ToolLog "Report CSV non scritto: $($_.Exception.Message)" 'ERROR'; $State.ReportFile = $null }
        # report HTML standard (stile comune _lib/report), sostituito da quello del tool se definito
        try {
            $badge = (($Tool.Name -creplace '[^A-Z]', '') + 'FT').Substring(0, 2)
            $sub = '{0} {1} - {2} - {3} - {4}' -f $Tool.Title, $Tool.Version, $env:COMPUTERNAME, (Get-Date).ToString('dd/MM/yyyy HH:mm'), $mode
            $State.ReportFile = New-RptRunReport -Title "$($Tool.Title): risultati" -Subtitle $sub -Badge $badge -Results $results.ToArray() -Path (Join-Path $State.LogDir ('{0}_Report_{1}.html' -f $Tool.Name, $stamp))
        } catch { Write-ToolLog "Report HTML non scritto: $($_.Exception.Message)" 'WARN' }
        # report aggiuntivo del tool (es. HTML), se il tool definisce Complete-ToolRun
        if (Get-Command Complete-ToolRun -CommandType Function -ErrorAction SilentlyContinue) {
            try {
                $extra = Complete-ToolRun -Config $Config -Results $results.ToArray()
                if ($extra) { $State.ReportFile = [string]@($extra)[-1] }
            } catch { Write-ToolLog "Report finale non generato: $($_.Exception.Message)" 'ERROR' }
        }
        $count = @{}
        foreach ($g in @($results | Group-Object Esito)) { $count[$g.Name] = $g.Count }
        $parts = @("Totale $n")
        foreach ($e in @('OK', 'Simulato', 'Info', 'Attenzione', 'Critico', 'Non verificato', 'Saltato', 'Fallito', 'Annullato')) { if ($count[$e]) { $parts += "$e $($count[$e])" } }
        $summary = $parts -join ' | '
        if (-not $count['Fallito']) { $count['Fallito'] = 0 }
        $lvl = 'OK'
        if ($count['Fallito'] -gt 0 -or $count['Critico'] -gt 0) { $lvl = 'ERROR' } elseif ($count['Saltato'] -or $count['Annullato'] -or $count['Attenzione']) { $lvl = 'WARN' }
        Write-ToolLog "=== Fine. $summary" $lvl
        if ($State.ReportFile) { Write-ToolLog "Report: $($State.ReportFile)" }
        Send-ToolMessage @{ T = 'done'; S = $summary; F = $count['Fallito']; R = $State.ReportFile }
        , $results.ToArray()
    }
    #endregion

    #region SPECIFICO: hardened repository Veeam su Ubuntu via OpenSSH

    # vrepo-setup.sh incorporato da _lib/build.py (base64, fine riga LF)
    $script:VrepoB64 = 'IyEvdXNyL2Jpbi9lbnYgYmFzaAojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CiMgdnJlcG8tc2V0dXAuc2ggLSBjb25maWd1cmF6aW9uZSBndWlkYXRhIGRpIHVuIGhhcmRlbmVkIHJlcG9zaXRvcnkgVmVlYW0gc3UgVWJ1bnR1CiMKIyBpU0NTSSAoaW5pdGlhdG9yLCBkaXNjb3ZlcnksIGxvZ2luIGF1dG9tYXRpY28sIENIQVApLCBtdWx0aXBhdGggKHByb2ZpbG8gUU5BUAojIG8gZ2VuZXJpY28sIGFsaWFzIHBlciBMVU4pLCBMVU4gKEdQVCwgWEZTIHJlZmxpbmssIGZzdGFiIHBlciBVVUlELCBtb3VudAojIHByb3RldHRvKSwgdXRlbnRlIFZlZWFtIGNvbiBzdWRvIHRlbXBvcmFuZW8sIGJsaW5kYXR1cmEgZG9wbyBsJ2FnZ2l1bnRhIGluIFZCUiwKIyByaWFwZXJ0dXJhIHRlbXBvcmFuZWEgcGVyIGdsaSBhZ2dpb3JuYW1lbnRpIFZlZWFtLCBkaXNjb25uZXNzaW9uZSBkZWkgdGFyZ2V0LgojCiMgVXNvOiAgc3VkbyAuL3ZyZXBvLXNldHVwLnNoICAgICAgICAgICAgICAgICAgd2l6YXJkIGludGVyYXR0aXZvIChtZW51KQojICAgICAgIHN1ZG8gLi92cmVwby1zZXR1cC5zaCAtLWhlbHAgICAgICAgICAgIHR1dHRpIGkgY29tYW5kaSBlIGxlIG9wemlvbmkKIwojIFJlcG86IGZpc3Bhcy90b29scyAoYmFja3VwL3ZlZWFtLWhhcmRlbmVkLXJlcG8pCiMgPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0Kc2V0IC1vIHBpcGVmYWlsCnVtYXNrIDAyMgpleHBvcnQgTENfQUxMPUMuVVRGLTggMj4vZGV2L251bGwgfHwgZXhwb3J0IExDX0FMTD1DCgpWRVJTSU9OPSIxLjEuMCIKU1RBVEVfRElSPS9ldGMvdnJlcG8tc2V0dXAKU1RBVEVfUkVQT1M9JFNUQVRFX0RJUi9yZXBvcyAgICAgICAgICAjIG5vbWV8d3dpZHx1dWlkfG1vdW50ClNUQVRFX0FMSUFTRVM9JFNUQVRFX0RJUi9hbGlhc2VzICAgICAgIyB3d2lkfGFsaWFzIG11bHRpcGF0aApTVEFURV9NUFBST0ZJTEU9JFNUQVRFX0RJUi9tdWx0aXBhdGgtcHJvZmlsZQpTQVZFRF9DT05GPSRTVEFURV9ESVIvdnJlcG8uY29uZgpMT0dfRklMRT0vdmFyL2xvZy92cmVwby1zZXR1cC5sb2cKSU5TVEFMTF9QQVRIPS91c3IvbG9jYWwvc2Jpbi92cmVwby1zZXR1cC5zaApTVURPRVJTX0ZJTEU9L2V0Yy9zdWRvZXJzLmQvOTAtdnJlcG8tc2V0dXAKS0VZX0NPTU1FTlQ9dnJlcG8tc2V0dXAKTVBfTUFSSz0iIyB2cmVwby1zZXR1cDogZmlsZSBnZW5lcmF0byIKCkRSWV9SVU49MApHVUk9MApJTlRFUkFDVElWRT0wCkFTU1VNRV9ZRVM9MApDT05GSUdfRklMRT0iIgpPUFRfREVWPSIiCk9QVF9XV0lEPSIiCk9QVF9OQU1FPSIiCk9QVF9NT1VOVD0iIgpPUFRfVEFSR0VUPSIiCldBUk5JTkdTPTAKRVJST1JTPTAKR0VOX1BBU1NXT1JEPSIiCldaPSIiClNFTEY9JChyZWFkbGluayAtZiAiJDAiIDI+L2Rldi9udWxsIHx8IHByaW50ZiAnJXMnICIkMCIpCgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gY29uZmlndXJhemlvbmUKQ09ORklHX0tFWVM9IklOSVRJQVRPUl9OQU1FIElTQ1NJX1BPUlRBTFMgSVNDU0lfUE9SVCBJU0NTSV9UQVJHRVRTIE9OTFlfTElTVEVEX1BPUlRBTFMgQ0hBUF9VU0VSIENIQVBfUEFTU1dPUkQKTVVMVElQQVRIIE1VTFRJUEFUSF9QUk9GSUxFIE1VTFRJUEFUSF9BTElBUyBMVU5fUFJFRklYIExVTl9OQU1FUyBNT1VOVF9CQVNFIFBBUlRJVElPTiBGT1JDRV9GT1JNQVQKVkVFQU1fVVNFUiBWRUVBTV9QQVNTV09SRCBOVFBfU0VSVkVSUyBUSU1FWk9ORSBTU0hfRElTQUJMRSBMT0NLX1ZFRUFNX1BBU1NXT1JEIExPQ0tET1dOX0ZPUkNFClJFTU9WRV9UQVJHRVRTIFJFTU9WRV9ESVNDT1ZFUlkgQURNSU5fVVNFUiIKU0VDUkVUX0tFWVM9IiBDSEFQX1BBU1NXT1JEIFZFRUFNX1BBU1NXT1JEICIKCkNGR19JTklUSUFUT1JfTkFNRT0iIiAgICAgICAgIyB2dW90byA9IG1hbnRpZW5lIHF1ZWxsbyBhdHR1YWxlCkNGR19JU0NTSV9QT1JUQUxTPSIiICAgICAgICAgIyBJUCBkZWwgdGFyZ2V0LCBzZXBhcmF0aSBkYSBzcGF6aW8vdmlyZ29sYSAodW5vIHBlciBwZXJjb3JzbykKQ0ZHX0lTQ1NJX1BPUlQ9IjMyNjAiCkNGR19JU0NTSV9UQVJHRVRTPSIiICAgICAgICAgIyBJUU4gbyBjYXJhdHRlcmkgam9sbHk7IHZ1b3RvID0gdHV0dGkgcXVlbGxpIHNjb3BlcnRpCkNGR19PTkxZX0xJU1RFRF9QT1JUQUxTPSJ5ZXMiICMgbG9naW4gc29sbyBzdWkgcG9ydGFsaSBpbmRpY2F0aSAobm9uIHN1Z2xpIGFsdHJpIElQIGRlbCBOQVMpCkNGR19DSEFQX1VTRVI9IiIKQ0ZHX0NIQVBfUEFTU1dPUkQ9IiIKQ0ZHX01VTFRJUEFUSD0iYXV0byIgICAgICAgICAjIGF1dG8gfCB5ZXMgfCBubwpDRkdfTVVMVElQQVRIX1BST0ZJTEU9InFuYXAiICMgcW5hcCB8IGdlbmVyaWMKQ0ZHX01VTFRJUEFUSF9BTElBUz0ieWVzIiAgICAjIGFsaWFzIG11bHRpcGF0aCA9IG5vbWUgZGVsbGEgTFVOCkNGR19MVU5fUFJFRklYPSJ2ZWVhbS1yZXBvIgpDRkdfTFVOX05BTUVTPSIiICAgICAgICAgICAgICMgd3dpZD1ub21lO3NkYj1ub21lOy4uLgpDRkdfTU9VTlRfQkFTRT0iL21udCIKQ0ZHX1BBUlRJVElPTj0ieWVzIgpDRkdfRk9SQ0VfRk9STUFUPSJubyIKQ0ZHX1ZFRUFNX1VTRVI9InZlZWFtYmNrIgpDRkdfVkVFQU1fUEFTU1dPUkQ9IiIgICAgICAgICMgdnVvdG8gPSBnZW5lcmF0YQpDRkdfTlRQX1NFUlZFUlM9IiIKQ0ZHX1RJTUVaT05FPSIiCkNGR19TU0hfRElTQUJMRT0ieWVzIgpDRkdfTE9DS19WRUVBTV9QQVNTV09SRD0ieWVzIgpDRkdfTE9DS0RPV05fRk9SQ0U9Im5vIgpDRkdfUkVNT1ZFX1RBUkdFVFM9IiIKQ0ZHX1JFTU9WRV9ESVNDT1ZFUlk9Im5vIgpDRkdfQURNSU5fVVNFUj0iIgoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGxvZwpfbG9nKCkgewogICAgbG9jYWwgbHZsPSQxOyBzaGlmdAogICAgbG9jYWwgbXNnPSIkKiIgYwogICAgcHJpbnRmICclcyBbJXNdICVzXG4nICIkKGRhdGUgJyslRiAlVCcpIiAiJGx2bCIgIiRtc2ciID4+IiRMT0dfRklMRSIgMj4vZGV2L251bGwKICAgIGNhc2UgJGx2bCBpbiBXQVJOKSBXQVJOSU5HUz0kKChXQVJOSU5HUyArIDEpKSA7OyBFUlIpIEVSUk9SUz0kKChFUlJPUlMgKyAxKSkgOzsgZXNhYwogICAgaWYgKCggR1VJICkpIHx8IFtbICEgLXQgMSBdXTsgdGhlbgogICAgICAgIHByaW50ZiAnWyVzXSAlc1xuJyAiJGx2bCIgIiRtc2ciCiAgICBlbHNlCiAgICAgICAgY2FzZSAkbHZsIGluIE9LKSBjPTMyIDs7IFdBUk4pIGM9MzMgOzsgRVJSKSBjPTMxIDs7IFNURVApIGM9MzYgOzsgU0lNKSBjPTM1IDs7ICopIGM9MCA7OyBlc2FjCiAgICAgICAgcHJpbnRmICdcZVslc21bJXNdXGVbMG0gJXNcbicgIiRjIiAiJGx2bCIgIiRtc2ciCiAgICBmaQp9CmluZm8oKSB7IF9sb2cgSU5GTyAiJCoiOyB9Cm9rKCkgICB7IF9sb2cgT0sgIiQqIjsgfQp3YXJuKCkgeyBfbG9nIFdBUk4gIiQqIjsgfQplcnIoKSAgeyBfbG9nIEVSUiAiJCoiOyB9CnN0ZXAoKSB7IF9sb2cgU1RFUCAiJCoiOyB9CnNpbSgpICB7IF9sb2cgU0lNICIkKiI7IH0KZGllKCkgIHsgZXJyICIkKiI7IGV4aXQgMTsgfQpkb25lX29rKCkgeyAoKCBEUllfUlVOICkpIHx8IG9rICIkKiI7IH0gICAjIGNvbmZlcm1hIHNvbG8gc2UgbCdhemlvbmUgZScgYXZ2ZW51dGEgZGF2dmVybwoKIyBjb21hbmRvIGNoZSBtb2RpZmljYSBpbCBzaXN0ZW1hOiBzaW11bGF0byBjb24gLS1kcnktcnVuLCBvdXRwdXQgbmVsIGxvZwpydW4oKSB7CiAgICBpZiAoKCBEUllfUlVOICkpOyB0aGVuIHNpbSAiJChwcmludGYgJyVxICcgIiRAIikiOyByZXR1cm4gMDsgZmkKICAgIGxvY2FsIG91dCByYwogICAgb3V0PSQoIiRAIiAyPiYxKTsgcmM9JD8KICAgIFtbIC1uICRvdXQgXV0gJiYgcHJpbnRmICclc1xuJyAiJG91dCIgPj4iJExPR19GSUxFIiAyPi9kZXYvbnVsbAogICAgaWYgKCggcmMgIT0gMCApKTsgdGhlbgogICAgICAgIGVyciAiQ29tYW5kbyBmYWxsaXRvIChjb2RpY2UgJHJjKTogJChwcmludGYgJyVxICcgIiRAIikiCiAgICAgICAgW1sgLW4gJG91dCBdXSAmJiBwcmludGYgJyVzXG4nICIkb3V0IiB8IGhlYWQgLW4gNCB8IHdoaWxlIElGUz0gcmVhZCAtciBsOyBkbyBfbG9nIEVSUiAiICAkbCI7IGRvbmUKICAgIGZpCiAgICByZXR1cm4gJHJjCn0KCiMgY29tZSBydW4sIG1hIHVuIGZhbGxpbWVudG8gZScgc29sbyBpbmZvcm1hdGl2byAodW5pdGEnIGFzc2VudGksIHJlY29yZCBnaWEnIHJpbW9zc2kuLi4pCnJ1bl9xdWlldCgpIHsKICAgIGlmICgoIERSWV9SVU4gKSk7IHRoZW4gc2ltICIkKHByaW50ZiAnJXEgJyAiJEAiKSI7IHJldHVybiAwOyBmaQogICAgbG9jYWwgb3V0IHJjCiAgICBvdXQ9JCgiJEAiIDI+JjEpOyByYz0kPwogICAgW1sgLW4gJG91dCBdXSAmJiBwcmludGYgJyVzXG4nICIkb3V0IiA+PiIkTE9HX0ZJTEUiIDI+L2Rldi9udWxsCiAgICByZXR1cm4gJHJjCn0KCiMgY29tZSBydW4sIG1hIG5lbCBsb2cgaWwgY29tYW5kbyBlJyBtYXNjaGVyYXRvIChjb250aWVuZSBzZWdyZXRpKQpydW5fc2VjcmV0KCkgewogICAgbG9jYWwgbGFiZWw9JDE7IHNoaWZ0CiAgICBpZiAoKCBEUllfUlVOICkpOyB0aGVuIHNpbSAiJGxhYmVsIjsgcmV0dXJuIDA7IGZpCiAgICBsb2NhbCBvdXQgcmMKICAgIG91dD0kKCIkQCIgMj4mMSk7IHJjPSQ/CiAgICAoKCByYyAhPSAwICkpICYmIGVyciAiQ29tYW5kbyBmYWxsaXRvIChjb2RpY2UgJHJjKTogJGxhYmVsIgogICAgcmV0dXJuICRyYwp9CgojIG1vc3RyYSBsJ291dHB1dCBkaSB1biBjb21hbmRvIGRpIHNvbGEgbGV0dHVyYQpzaG93KCkgewogICAgbG9jYWwgbAogICAgIiRAIiAyPiYxIHwgd2hpbGUgSUZTPSByZWFkIC1yIGw7IGRvIF9sb2cgSU5GTyAiICAkbCI7IGRvbmUKfQoKIyBzY2FydGEgaSB0YXN0aSBwcmVtdXRpIG1lbnRyZSB1biBwYXNzbyBlcmEgaW4gY29yc28gKG5vbiBkZXZvbm8gY29uZmVybWFyZSBsYSBzY2hlcm1hdGEgZG9wbykKZmx1c2hfaW5wdXQoKSB7IGxvY2FsIF9rOyB3aGlsZSByZWFkIC1yIC10IDAuMDUgLW4gMjU2IF9rIDI+L2Rldi9udWxsOyBkbyA6OyBkb25lOyByZXR1cm4gMDsgfQpwYXVzZSgpIHsgKCggSU5URVJBQ1RJVkUgKSkgJiYgeyBmbHVzaF9pbnB1dDsgZWNobzsgcmVhZCAtciAtcCAiICBQcmVtaSBJbnZpbyBwZXIgY29udGludWFyZS4uLiAiIF87IH07IHJldHVybiAwOyB9CgojIGNvbWFuZG8gZGEgc3VnZ2VyaXJlIGFsbCdvcGVyYXRvcmUgKGluc3RhbGxhdG8gbyBwZXJjb3JzbyBhdHR1YWxlKQpjbWRfbmFtZSgpIHsgaWYgW1sgLXggJElOU1RBTExfUEFUSCBdXTsgdGhlbiBwcmludGYgJ3N1ZG8gdnJlcG8tc2V0dXAuc2gnOyBlbHNlIHByaW50ZiAnc3VkbyBiYXNoICVzJyAiJFNFTEYiOyBmaTsgfQoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHV0aWxpdGEnCmlzX3llcygpIHsgW1sgJHsxLCx9ID1+IF4oeWVzfHl8c2l8c3x0cnVlfDF8b24pJCBdXTsgfQppc19ubygpICB7IFtbICR7MSwsfSA9fiBeKG5vfG58ZmFsc2V8MHxvZmYpJCBdXTsgfQp0cmltKCkgICB7IGxvY2FsIHM9JDE7IHM9JHtzIyIke3MlJVshWzpzcGFjZTpdXSp9In07IHM9JHtzJSIke3MjIypbIVs6c3BhY2U6XV19In07IHByaW50ZiAnJXMnICIkcyI7IH0Kbm9ybV9saXN0KCkgeyBsb2NhbCBzPSR7MS8vWyw7XS8gfTsgcz0kKHRyaW0gIiRzIik7IHByaW50ZiAnJXMnICIkcyIgfCB0ciAtcyAnICc7IH0KaHNpemUoKSB7IFtbICQxID1+IF5bMC05XSskIF1dICYmIG51bWZtdCAtLXRvPWllYyAtLXN1ZmZpeD1CICIkMSIgMj4vZGV2L251bGwgfHwgcHJpbnRmICclcycgIiR7MTotLX0iOyB9Cgp2YWxpZF9uYW1lKCkgeyBbWyAkMSA9fiBeW0EtWmEtejAtOV1bQS1aYS16MC05Ll8tXXswLDMxfSQgXV07IH0KdmFsaWRfdXNlcigpIHsgW1sgJDEgPX4gXlthLXpfXVthLXowLTlfLV17MCwzMX0kIF1dOyB9CnZhbGlkX3BhdGgoKSB7IFtbICQxID1+IF4vW0EtWmEtejAtOS8uXy1dKyQgJiYgJDEgIT0gKi4uKiAmJiAkMSAhPSAvICYmICQxICE9ICovIF1dOyB9CnZhbGlkX2hvc3QoKSB7IFtbICQxID1+IF5bQS1aYS16MC05LjpfLV0rJCBdXTsgfQp2YWxpZF9pcW4oKSAgeyBbWyAkMSA9fiBeKGlxblwuWzAtOV17NH0tWzAtOV17Mn1cLnxldWlcLnxuYWFcLilbWzpncmFwaDpdXSskICYmICQxICE9ICpcfCogXV07IH0KCmdlbl9wYXNzd29yZCgpIHsgbG9jYWwgcDsgcD0kKExDX0FMTD1DIHRyIC1kYyAnQS1aYS16MC05JyA8L2Rldi91cmFuZG9tIDI+L2Rldi9udWxsIHwgaGVhZCAtYyAyMCk7IHByaW50ZiAnJXMnICIkcCI7IH0KCmJhY2t1cF9maWxlKCkgewogICAgW1sgLWYgJDEgXV0gfHwgcmV0dXJuIDAKICAgICgoIERSWV9SVU4gKSkgJiYgcmV0dXJuIDAKICAgIGxvY2FsIGI7IGI9IiQxLmJhay0kKGRhdGUgKyVZJW0lZC0lSCVNJVMpIgogICAgY3AgLWEgIiQxIiAiJGIiICYmIGluZm8gIkJhY2t1cDogJGIiCn0KCiMgd3JpdGVfZmlsZSA8cGVyY29yc28+IDxtb2RvIHNlIG51b3ZvPiA8Y29udGVudXRvPjogaWRlbXBvdGVudGUsIGJhY2t1cCwgc2NyaXR0dXJhIGF0b21pY2EKd3JpdGVfZmlsZSgpIHsKICAgIGxvY2FsIHBhdGg9JDEgbW9kZT0kMiBjb250ZW50PSQzIGN1ciB0bXAKICAgIGlmIFtbIC1mICRwYXRoIF1dOyB0aGVuCiAgICAgICAgY3VyPSQoY2F0ICIkcGF0aCIgMj4vZGV2L251bGwpCiAgICAgICAgW1sgJGN1ciA9PSAiJGNvbnRlbnQiIF1dICYmIHsgaW5mbyAiJHBhdGggZ2lhJyBjb3JyZXR0byI7IHJldHVybiAwOyB9CiAgICAgICAgbW9kZT0kKHN0YXQgLWMgJWEgIiRwYXRoIiAyPi9kZXYvbnVsbCB8fCBlY2hvICIkbW9kZSIpCiAgICBmaQogICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbgogICAgICAgIHNpbSAiU2NyaXZlcmVpICRwYXRoOiIKICAgICAgICBwcmludGYgJyVzXG4nICIkY29udGVudCIgfCB3aGlsZSBJRlM9IHJlYWQgLXIgbDsgZG8gX2xvZyBTSU0gIiAgICAkbCI7IGRvbmUKICAgICAgICByZXR1cm4gMAogICAgZmkKICAgIG1rZGlyIC1wICIkKGRpcm5hbWUgIiRwYXRoIikiIHx8IHJldHVybiAxCiAgICBiYWNrdXBfZmlsZSAiJHBhdGgiCiAgICB0bXA9JChta3RlbXAgIiRwYXRoLlhYWFhYWCIpIHx8IHJldHVybiAxCiAgICBpZiBwcmludGYgJyVzXG4nICIkY29udGVudCIgPiIkdG1wIiAmJiBjaG1vZCAiJG1vZGUiICIkdG1wIiAmJiBtdiAtZiAiJHRtcCIgIiRwYXRoIjsgdGhlbgogICAgICAgIG9rICJTY3JpdHRvICRwYXRoIgogICAgZWxzZQogICAgICAgIHJtIC1mICIkdG1wIjsgZXJyICJTY3JpdHR1cmEgZGkgJHBhdGggbm9uIHJpdXNjaXRhIjsgcmV0dXJuIDEKICAgIGZpCn0KCmxvYWRfY29uZmlnKCkgewogICAgbG9jYWwgZj0kMSBsaW5lIGtleSB2YWwgbj0wCiAgICBbWyAkZiA9PSAtIF1dICYmIGY9L2Rldi9zdGRpbgogICAgW1sgLXIgJGYgXV0gfHwgZGllICJGaWxlIGRpIGNvbmZpZ3VyYXppb25lIG5vbiBsZWdnaWJpbGU6ICQxIgogICAgd2hpbGUgSUZTPSByZWFkIC1yIGxpbmUgfHwgW1sgLW4gJGxpbmUgXV07IGRvCiAgICAgICAgbGluZT0ke2xpbmUlJCdccid9CiAgICAgICAgW1sgJGxpbmUgPX4gXltbOnNwYWNlOl1dKigjfCQpIF1dICYmIGNvbnRpbnVlCiAgICAgICAgaWYgW1sgJGxpbmUgPX4gXltbOnNwYWNlOl1dKihbQS1aX10rKVtbOnNwYWNlOl1dKj0oLiopJCBdXTsgdGhlbgogICAgICAgICAgICBrZXk9JHtCQVNIX1JFTUFUQ0hbMV19CiAgICAgICAgICAgIHZhbD0kKHRyaW0gIiR7QkFTSF9SRU1BVENIWzJdfSIpCiAgICAgICAgICAgIGlmIFtbICR2YWwgPX4gXlwiKC4qKVwiJCB8fCAkdmFsID1+IF5cJyguKilcJyQgXV07IHRoZW4gdmFsPSR7QkFTSF9SRU1BVENIWzFdfTsgZmkKICAgICAgICAgICAgaWYgW1sgIiAke0NPTkZJR19LRVlTLy8kJ1xuJy8gfSAiID09ICoiICRrZXkgIiogXV07IHRoZW4KICAgICAgICAgICAgICAgIHByaW50ZiAtdiAiQ0ZHXyRrZXkiICclcycgIiR2YWwiOyBuPSQoKG4gKyAxKSkKICAgICAgICAgICAgZWxzZQogICAgICAgICAgICAgICAgd2FybiAiQ2hpYXZlIGRpIGNvbmZpZ3VyYXppb25lIHNjb25vc2NpdXRhIGlnbm9yYXRhOiAka2V5IgogICAgICAgICAgICBmaQogICAgICAgIGVsc2UKICAgICAgICAgICAgd2FybiAiUmlnYSBkaSBjb25maWd1cmF6aW9uZSBpZ25vcmF0YTogJGxpbmUiCiAgICAgICAgZmkKICAgIGRvbmUgPCIkZiIKICAgIGluZm8gIkNvbmZpZ3VyYXppb25lIGNhcmljYXRhICgkbiB2YWxvcmkpIgp9CgpzYXZlX2NvbmZpZygpIHsKICAgICgoIERSWV9SVU4gKSkgJiYgcmV0dXJuIDAKICAgIGxvY2FsIGsgdiBvdXQKICAgIG91dD0iIyB2cmVwby1zZXR1cCAkVkVSU0lPTiAtIGNvbmZpZ3VyYXppb25lIHNhbHZhdGEgaWwgJChkYXRlICcrJUYgJVQnKSAoc2VuemEgcGFzc3dvcmQpIgogICAgZm9yIGsgaW4gJENPTkZJR19LRVlTOyBkbwogICAgICAgIFtbICRTRUNSRVRfS0VZUyA9PSAqIiAkayAiKiBdXSAmJiBjb250aW51ZQogICAgICAgIHY9IkNGR18kayI7IG91dCs9JCdcbiciJGs9XCIkeyF2fVwiIgogICAgZG9uZQogICAgbWtkaXIgLXAgIiRTVEFURV9ESVIiICYmIHByaW50ZiAnJXNcbicgIiRvdXQiID4iJFNBVkVEX0NPTkYiICYmIGNobW9kIDYwMCAiJFNBVkVEX0NPTkYiICYmIGluZm8gIkNvbmZpZ3VyYXppb25lIHNhbHZhdGEgaW4gJFNBVkVEX0NPTkYiCn0KCnZhbGlkYXRlX2NvbmZpZygpIHsKICAgIGxvY2FsIGJhZD0wIHAKICAgIFtbIC16ICRDRkdfSU5JVElBVE9SX05BTUUgXV0gfHwgdmFsaWRfaXFuICIkQ0ZHX0lOSVRJQVRPUl9OQU1FIiB8fCB7IGVyciAiSU5JVElBVE9SX05BTUUgbm9uIHZhbGlkbzogJENGR19JTklUSUFUT1JfTkFNRSI7IGJhZD0xOyB9CiAgICBmb3IgcCBpbiAkKG5vcm1fbGlzdCAiJENGR19JU0NTSV9QT1JUQUxTIik7IGRvIHZhbGlkX2hvc3QgIiRwIiB8fCB7IGVyciAiUG9ydGFsZSBpU0NTSSBub24gdmFsaWRvOiAkcCI7IGJhZD0xOyB9OyBkb25lCiAgICBbWyAkQ0ZHX0lTQ1NJX1BPUlQgPX4gXlswLTldezEsNX0kIF1dIHx8IHsgZXJyICJJU0NTSV9QT1JUIG5vbiB2YWxpZG8iOyBiYWQ9MTsgfQogICAgdmFsaWRfdXNlciAiJENGR19WRUVBTV9VU0VSIiB8fCB7IGVyciAiVkVFQU1fVVNFUiBub24gdmFsaWRvOiAkQ0ZHX1ZFRUFNX1VTRVIiOyBiYWQ9MTsgfQogICAgdmFsaWRfcGF0aCAiJENGR19NT1VOVF9CQVNFIiB8fCB7IGVyciAiTU9VTlRfQkFTRSBub24gdmFsaWRvOiAkQ0ZHX01PVU5UX0JBU0UiOyBiYWQ9MTsgfQogICAgW1sgJENGR19MVU5fUFJFRklYID1+IF5bQS1aYS16MC05XVtBLVphLXowLTkuXy1dezAsMjh9JCBdXSB8fCB7IGVyciAiTFVOX1BSRUZJWCBub24gdmFsaWRvIjsgYmFkPTE7IH0KICAgIFtbICRDRkdfTVVMVElQQVRIID1+IF4oYXV0b3x5ZXN8bm98c2kpJCBdXSB8fCB7IGVyciAiTVVMVElQQVRIIGRldmUgZXNzZXJlIGF1dG8sIHllcyBvIG5vIjsgYmFkPTE7IH0KICAgIFtbICRDRkdfTVVMVElQQVRIX1BST0ZJTEUgPX4gXihxbmFwfGdlbmVyaWMpJCBdXSB8fCB7IGVyciAiTVVMVElQQVRIX1BST0ZJTEUgZGV2ZSBlc3NlcmUgcW5hcCBvIGdlbmVyaWMiOyBiYWQ9MTsgfQogICAgW1sgLXogJENGR19USU1FWk9ORSB8fCAkQ0ZHX1RJTUVaT05FID1+IF5bQS1aYS16MC05L18rLV0rJCBdXSB8fCB7IGVyciAiVElNRVpPTkUgbm9uIHZhbGlkbyI7IGJhZD0xOyB9CiAgICBmb3IgcCBpbiAkKG5vcm1fbGlzdCAiJENGR19OVFBfU0VSVkVSUyIpOyBkbyB2YWxpZF9ob3N0ICIkcCIgfHwgeyBlcnIgIlNlcnZlciBOVFAgbm9uIHZhbGlkbzogJHAiOyBiYWQ9MTsgfTsgZG9uZQogICAgW1sgLXogJENGR19BRE1JTl9VU0VSIF1dIHx8IHZhbGlkX3VzZXIgIiRDRkdfQURNSU5fVVNFUiIgfHwgeyBlcnIgIkFETUlOX1VTRVIgbm9uIHZhbGlkbyI7IGJhZD0xOyB9CiAgICBbWyAkQ0ZHX0NIQVBfVVNFUiRDRkdfQ0hBUF9QQVNTV09SRCAhPSAqJCdcbicqIF1dIHx8IGJhZD0xCiAgICByZXR1cm4gJGJhZAp9CgpyZXF1aXJlX3Jvb3QoKSB7IFtbICRFVUlEIC1lcSAwIF1dIHx8IGRpZSAiU2Vydm9ubyBpIHByaXZpbGVnaSBkaSByb290OiBzdWRvICQwICQqIjsgfQoKb3NfaW5mbygpIHsgKC4gL2V0Yy9vcy1yZWxlYXNlIDI+L2Rldi9udWxsOyBwcmludGYgJyVzfCVzfCVzJyAiJHtJRDotP30iICIke1ZFUlNJT05fSUQ6LT99IiAiJHtQUkVUVFlfTkFNRTotP30iKTsgfQoKY2hlY2tfb3MoKSB7CiAgICBsb2NhbCBpZCB2ZXIgcHJldHR5CiAgICBJRlM9J3wnIHJlYWQgLXIgaWQgdmVyIHByZXR0eSA8PDwiJChvc19pbmZvKSIKICAgIGlmIFtbICRpZCAhPSB1YnVudHUgXV07IHRoZW4gd2FybiAiU2lzdGVtYSAkcHJldHR5OiBsbyBzY3JpcHQgZScgcGVuc2F0byBwZXIgVWJ1bnR1IgogICAgZWxzZSBjYXNlICR2ZXIgaW4gMjAuMDR8MjIuMDR8MjQuMDR8MjYuMDQpIGluZm8gIlNpc3RlbWE6ICRwcmV0dHkiIDs7ICopIHdhcm4gIlNpc3RlbWEgJHByZXR0eTogdmVyc2lvbmUgbm9uIHZlcmlmaWNhdGEsIGNvbnRyb2xsYXJlIGxhIGNvbXBhdGliaWxpdGEnIFZlZWFtIiA7OyBlc2FjCiAgICBmaQp9Cgpwa2dfaW5zdGFsbGVkKCkgeyBkcGtnLXF1ZXJ5IC1XIC1mPScke1N0YXR1c30nICIkMSIgMj4vZGV2L251bGwgfCBncmVwIC1xICdpbnN0YWxsIG9rIGluc3RhbGxlZCc7IH0KCmVuc3VyZV9wa2dzKCkgewogICAgbG9jYWwgbWlzc2luZz0oKSBwCiAgICBmb3IgcCBpbiAiJEAiOyBkbyBwa2dfaW5zdGFsbGVkICIkcCIgfHwgbWlzc2luZys9KCIkcCIpOyBkb25lCiAgICBpZiAoKCAkeyNtaXNzaW5nW0BdfSA9PSAwICkpOyB0aGVuIGluZm8gIlBhY2NoZXR0aSBwcmVzZW50aTogJCoiOyByZXR1cm4gMDsgZmkKICAgIGluZm8gIkluc3RhbGxvOiAke21pc3NpbmdbKl19IgogICAgcnVuIGVudiBERUJJQU5fRlJPTlRFTkQ9bm9uaW50ZXJhY3RpdmUgYXB0LWdldCB1cGRhdGUgLXEgfHwgd2FybiAiYXB0LWdldCB1cGRhdGUgbm9uIHJpdXNjaXRvOiBwcm92byBjb211bnF1ZSBsJ2luc3RhbGxhemlvbmUiCiAgICBydW4gZW52IERFQklBTl9GUk9OVEVORD1ub25pbnRlcmFjdGl2ZSBhcHQtZ2V0IGluc3RhbGwgLXkgLXEgIiR7bWlzc2luZ1tAXX0iIHx8IHsgZXJyICJJbnN0YWxsYXppb25lIGRpICR7bWlzc2luZ1sqXX0gbm9uIHJpdXNjaXRhIjsgcmV0dXJuIDE7IH0KICAgIGRvbmVfb2sgIkluc3RhbGxhdGk6ICR7bWlzc2luZ1sqXX0iCn0KCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBpbnRlcmZhY2NpYQojIHRlbWEgd2hpcHRhaWwgKG5ld3QpOiBmaW5lc3RyZSBjaGlhcmUgc3Ugc2ZvbmRvIGJsdSwgc2VsZXppb25lIGV2aWRlbnppYXRhCldUX1RIRU1FPSdyb290PXdoaXRlLGJsdWUgYm9yZGVyPWJsdWUsbGlnaHRncmF5IHdpbmRvdz1ibGFjayxsaWdodGdyYXkgc2hhZG93PWJsYWNrLGJsYWNrCnRpdGxlPWJsdWUsbGlnaHRncmF5IGJ1dHRvbj13aGl0ZSxibHVlIGFjdGJ1dHRvbj13aGl0ZSxyZWQgY29tcGFjdGJ1dHRvbj1ibGFjayxsaWdodGdyYXkKY2hlY2tib3g9YmxhY2ssbGlnaHRncmF5IGFjdGNoZWNrYm94PXdoaXRlLGJsdWUgZW50cnk9YmxhY2ssd2hpdGUgZGlzZW50cnk9Z3JheSxsaWdodGdyYXkKbGFiZWw9YmxhY2ssbGlnaHRncmF5IGxpc3Rib3g9YmxhY2ssbGlnaHRncmF5IGFjdGxpc3Rib3g9d2hpdGUsYmx1ZSBzZWxsaXN0Ym94PWJsYWNrLGxpZ2h0Z3JheQphY3RzZWxsaXN0Ym94PXdoaXRlLGJsdWUgdGV4dGJveD1ibGFjayxsaWdodGdyYXkgYWN0dGV4dGJveD1ibGFjayxsaWdodGdyYXkKZW1wdHlzY2FsZT0sZ3JheSBmdWxsc2NhbGU9LGJsdWUgaGVscGxpbmU9d2hpdGUsYmx1ZSByb290dGV4dD13aGl0ZSxibHVlJwpLRVlTPSJTcGF6aW89c3B1bnRhICBUYWI9cHVsc2FudGkgIEludmlvPWNvbmZlcm1hICBFc2M9YW5udWxsYSIKCnd0X3NpemUoKSB7CiAgICBsb2NhbCBsIGMKICAgIGw9JCh0cHV0IGxpbmVzIDI+L2Rldi9udWxsIHx8IGVjaG8gMjQpOyBjPSQodHB1dCBjb2xzIDI+L2Rldi9udWxsIHx8IGVjaG8gODApCiAgICBXVF9IPSQoKGwgLSA0KSk7IFdUX1c9JCgoYyAtIDYpKQogICAgKCggV1RfVyA+IDEwMCApKSAmJiBXVF9XPTEwMDsgKCggV1RfVyA8IDYwICkpICYmIFdUX1c9NjAKICAgICgoIFdUX0ggPiAzMiApKSAmJiBXVF9IPTMyOyAoKCBXVF9IIDwgMTYgKSkgJiYgV1RfSD0xNgp9Cnd0X2J0KCkgeyBwcmludGYgJ3ZyZXBvLXNldHVwICVzJXMgIHwgICVzJyAiJFZFUlNJT04iICIkKCAoKERSWV9SVU4pKSAmJiBlY2hvICcgW1NJTVVMQVpJT05FXScpIiAiJEtFWVMiOyB9Cnd0KCkgICAgeyB3dF9zaXplOyBmbHVzaF9pbnB1dDsgd2hpcHRhaWwgLS1iYWNrdGl0bGUgIiQod3RfYnQpIiAtLW9rLWJ1dHRvbiAiQXZhbnRpIiAtLWNhbmNlbC1idXR0b24gIkFubnVsbGEiICIkQCIgMz4mMSAxPiYyIDI+JjM7IH0KIyBjYW1wbyBkaSB0ZXN0byB2dW90bzogSW52aW8gc2VuemEgc2NyaXZlcmUgPSB2YWxvcmUgcHJvcG9zdG87IGNvbiAidnVvdG9fb2siIGlsIHRyYXR0aW5vIHN2dW90YQphc2soKSB7CiAgICBsb2NhbCB0PSQyIHYKICAgIGlmIFtbIC1uICR7MzotfSBdXTsgdGhlbgogICAgICAgIHQrPSJcblxuSW52aW8gc2VuemEgc2NyaXZlcmUgPSAkMyIKICAgICAgICBbWyAkezQ6LX0gPT0gdnVvdG9fb2sgXV0gJiYgdCs9IiAgIChzY3JpdmkgLSBwZXIgbGFzY2lhcmxvIHZ1b3RvKSIKICAgIGZpCiAgICB2PSQod3QgLS10aXRsZSAiJDEiIC0taW5wdXRib3ggIiR0IiAxNiAiJFdUX1ciICIiKSB8fCByZXR1cm4gMQogICAgW1sgLXogJHYgXV0gJiYgdj0kezM6LX0KICAgIFtbICR2ID09IC0gJiYgJHs0Oi19ID09IHZ1b3RvX29rIF1dICYmIHY9IiIKICAgIHByaW50ZiAnJXMnICIkKHRyaW0gIiR2IikiCn0KYXNrcHcoKSB7IHd0IC0tdGl0bGUgIiQxIiAtLXBhc3N3b3JkYm94ICIkMiIgMTIgIiRXVF9XIjsgfQpib3hfaCgpIHsgbG9jYWwgbjsgbj0kKHByaW50ZiAnJWJcbicgIiQxIiB8IGZvbGQgLXMgLXcgJCgoV1RfVyAtIDYpKSB8IHdjIC1sKTsgbj0kKChuICsgNykpOyAoKCBuIDwgOSApKSAmJiBuPTk7ICgoIG4gPiBXVF9IICkpICYmIG49JFdUX0g7IHByaW50ZiAnJXMnICIkbiI7IH0KeWVzbm8oKSB7IHd0X3NpemU7IGZsdXNoX2lucHV0OyB3aGlwdGFpbCAtLWJhY2t0aXRsZSAiJCh3dF9idCkiIC0tdGl0bGUgIiQxIiAtLXllcy1idXR0b24gIlNpIiAtLW5vLWJ1dHRvbiAiTm8iIC0teWVzbm8gIiQyIiAiJChib3hfaCAiJDIiKSIgIiRXVF9XIjsgfQpub3llcygpIHsgd3Rfc2l6ZTsgZmx1c2hfaW5wdXQ7IHdoaXB0YWlsIC0tYmFja3RpdGxlICIkKHd0X2J0KSIgLS10aXRsZSAiJDEiIC0teWVzLWJ1dHRvbiAiU2kiIC0tbm8tYnV0dG9uICJObyIgLS1kZWZhdWx0bm8gLS15ZXNubyAiJDIiICIkKGJveF9oICIkMiIpIiAiJFdUX1ciOyB9CiMgZmluZXN0cmEgaW5mb3JtYXRpdmE6IGFsdGEgcXVhbnRvIGlsIHRlc3RvLCBzY29ycmV2b2xlIHNvbG8gc2Ugbm9uIGNpIHN0YQptc2coKSB7CiAgICB3dF9zaXplOyBmbHVzaF9pbnB1dAogICAgbG9jYWwgbiBoCiAgICBuPSQocHJpbnRmICclYlxuJyAiJDIiIHwgZm9sZCAtcyAtdyAkKChXVF9XIC0gNikpIHwgd2MgLWwpCiAgICBoPSQoKG4gKyA3KSk7ICgoIGggPCA5ICkpICYmIGg9OQogICAgaWYgKCggaCA+IFdUX0ggKSk7IHRoZW4gd2hpcHRhaWwgLS1iYWNrdGl0bGUgIiQod3RfYnQpIiAtLXRpdGxlICIkMSAoZnJlY2NlIHBlciBzY29ycmVyZSwgVGFiIGUgSW52aW8gcGVyIGNoaXVkZXJlKSIgLS1vay1idXR0b24gIk9LIiAtLXNjcm9sbHRleHQgLS1tc2dib3ggIiQyIiAiJFdUX0giICIkV1RfVyIKICAgIGVsc2Ugd2hpcHRhaWwgLS1iYWNrdGl0bGUgIiQod3RfYnQpIiAtLXRpdGxlICIkMSIgLS1vay1idXR0b24gIk9LIiAtLW1zZ2JveCAiJDIiICIkaCIgIiRXVF9XIjsgZmkKfQoKIyBiYXJyYSBkaSB0aXRvbG8gbmVsIHRlcm1pbmFsZQpiYW5uZXIoKSB7CiAgICBsb2NhbCBjIHcKICAgIGM9JCh0cHV0IGNvbHMgMj4vZGV2L251bGwgfHwgZWNobyA4MCk7IHc9JCgoYyA+IDEwMCA/IDEwMCA6IGMpKQogICAgaWYgW1sgLXQgMSBdXSAmJiAoKCAhIEdVSSApKTsgdGhlbgogICAgICAgIHByaW50ZiAnXG5cZVsxOzk3OzQ0bSUtKnNcZVswbVxuJyAiJHciICIgICQxJCggKChEUllfUlVOKSkgJiYgZWNobyAnICAgW1NJTVVMQVpJT05FXScpIgogICAgICAgIFtbIC1uICR7MjotfSBdXSAmJiBwcmludGYgJ1xlWzJtICAlc1xlWzBtXG4nICIkMiIKICAgICAgICBlY2hvCiAgICBlbHNlCiAgICAgICAgcHJpbnRmICdcbj09ICVzID09XG5cbicgIiQxIgogICAgZmkKfQojIHJpZ2EgZGkgZXNpdG8gY29sb3JhdGEgYSB0dXR0YSBsYXJnaGV6emEKb3V0Y29tZSgpIHsKICAgIGxvY2FsIGx2bD0kMSBjIHcKICAgIHNoaWZ0CiAgICBjPSQodHB1dCBjb2xzIDI+L2Rldi9udWxsIHx8IGVjaG8gODApOyB3PSQoKGMgPiAxMDAgPyAxMDAgOiBjKSkKICAgIGlmIFtbIC10IDEgXV0gJiYgKCggISBHVUkgKSk7IHRoZW4KICAgICAgICBjYXNlICRsdmwgaW4gT0spIHByaW50ZiAnXGVbMTs5Nzs0Mm0nIDs7IFdBUk4pIHByaW50ZiAnXGVbMTszMDs0M20nIDs7IEVSUikgcHJpbnRmICdcZVsxOzk3OzQxbScgOzsgKikgcHJpbnRmICdcZVsxOzk3OzQ1bScgOzsgZXNhYwogICAgICAgIHByaW50ZiAnJS0qc1xlWzBtXG4nICIkdyIgIiAgJCoiCiAgICBlbHNlIHByaW50ZiAnPj4gJXNcbicgIiQqIjsgZmkKfQojIGVzZWd1ZSB1biBwYXNzbyBjb24gdGl0b2xvLCBjb250YXRvcmkgZSByaWdhIGRpIGVzaXRvOyBuZWwgd2l6YXJkIGFzcGV0dGEgSW52aW8KcnVuX3N0ZXAoKSB7CiAgICBsb2NhbCB0aXRsZT0kMSB3MD0kV0FSTklOR1MgZTA9JEVSUk9SUyByYyB3IGUKICAgIHNoaWZ0CiAgICAoKCBJTlRFUkFDVElWRSApKSAmJiBjbGVhcgogICAgYmFubmVyICIkdGl0bGUiICIke1NURVBfREVTQzotfSIKICAgIFNURVBfREVTQz0iIgogICAgIiRAIjsgcmM9JD8KICAgIHc9JCgoV0FSTklOR1MgLSB3MCkpOyBlPSQoKEVSUk9SUyAtIGUwKSkKICAgICgoIGUgPiAwICkpICYmIHJjPTEKICAgIGVjaG8KICAgIGlmICgoIHJjID09IDAgKSk7IHRoZW4KICAgICAgICBpZiAoKCB3ID4gMCApKTsgdGhlbiBvdXRjb21lIFdBUk4gIiR0aXRsZTogY29tcGxldGF0byBjb24gJHcgYXZ2aXNpIChyaWdoZSBnaWFsbGUpIjsgTEFTVF9SRVNVTFQ9ImF2dmlzaSIKICAgICAgICBlbHNlIG91dGNvbWUgT0sgIiR0aXRsZTogY29tcGxldGF0byI7IExBU1RfUkVTVUxUPSJvayI7IGZpCiAgICBlbHNlCiAgICAgICAgb3V0Y29tZSBFUlIgIiR0aXRsZTogTk9OIGNvbXBsZXRhdG8gKCRlIGVycm9yaSwgcmlnaGUgcm9zc2UpIjsgTEFTVF9SRVNVTFQ9ImVycm9yZSIKICAgIGZpCiAgICAoKCBEUllfUlVOICkpICYmIG91dGNvbWUgU0lNICJTaW11bGF6aW9uZTogbmVzc3VuYSBtb2RpZmljYSBlc2VndWl0YSIKICAgIHBhdXNlCiAgICByZXR1cm4gJHJjCn0KCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBzdGF0bwpzdGF0ZV9sb29rdXAoKSAgICAgIHsgW1sgLWYgJFNUQVRFX1JFUE9TIF1dICYmIGF3ayAtRid8JyAtdiBjPSIkMSIgLXYgdj0iJDIiICckYz09dntwcmludDsgZXhpdH0nICIkU1RBVEVfUkVQT1MiOyByZXR1cm4gMDsgfQpzdGF0ZV9hZGRfcmVwbygpIHsKICAgIG1rZGlyIC1wICIkU1RBVEVfRElSIgogICAgbG9jYWwgdG1wOyB0bXA9JChta3RlbXApCiAgICBbWyAtZiAkU1RBVEVfUkVQT1MgXV0gJiYgYXdrIC1GJ3wnIC12IG49IiQxIiAnJDEhPW4nICIkU1RBVEVfUkVQT1MiID4iJHRtcCIKICAgIHByaW50ZiAnJXN8JXN8JXN8JXNcbicgIiQxIiAiJDIiICIkMyIgIiQ0IiA+PiIkdG1wIgogICAgbXYgLWYgIiR0bXAiICIkU1RBVEVfUkVQT1MiICYmIGNobW9kIDY0NCAiJFNUQVRFX1JFUE9TIgp9CnJlcG9fbW91bnRzKCkgeyBbWyAtZiAkU1RBVEVfUkVQT1MgXV0gJiYgYXdrIC1GJ3wnICd7cHJpbnQgJDR9JyAiJFNUQVRFX1JFUE9TIjsgcmV0dXJuIDA7IH0KCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBkaXNjaGkKIyBkaXNjaGkgY2hlIG9zcGl0YW5vIC8sIC9ib290LCAvYm9vdC9lZmkgZSBsbyBzd2FwOiBtYWkgcHJvcG9zdGkKc3lzdGVtX2Rpc2tzKCkgewogICAgbG9jYWwgc3JjIG0KICAgIHsKICAgICAgICBmb3IgbSBpbiAvIC9ib290IC9ib290L2VmaTsgZG8gZmluZG1udCAtbm8gU09VUkNFICIkbSIgMj4vZGV2L251bGw7IGRvbmUKICAgICAgICBzd2Fwb24gLS1ub2hlYWRpbmdzIC0tc2hvdz1OQU1FIDI+L2Rldi9udWxsCiAgICB9IHwgc2VkICdzL1xbLiovLycgfCBzb3J0IC11IHwgd2hpbGUgcmVhZCAtciBzcmM7IGRvCiAgICAgICAgW1sgLWIgJHNyYyBdXSB8fCBjb250aW51ZQogICAgICAgIGxzYmxrIC1uc2xwbyBOQU1FLFRZUEUgIiRzcmMiIDI+L2Rldi9udWxsIHwgYXdrICckMj09ImRpc2sifHwkMj09Im1wYXRoIntwcmludCAkMX0nCiAgICBkb25lIHwgc29ydCAtdQp9CgpkZXZfd3dpZCgpIHsKICAgIGxvY2FsIGQ9JDEgayB1CiAgICBrPSQoYmFzZW5hbWUgIiQocmVhZGxpbmsgLWYgIiRkIikiKQogICAgaWYgW1sgLXIgL3N5cy9ibG9jay8kay9kbS91dWlkIF1dOyB0aGVuCiAgICAgICAgdT0kKDwiL3N5cy9ibG9jay8kay9kbS91dWlkIikKICAgICAgICBbWyAkdSA9PSBtcGF0aC0qIF1dICYmIHsgcHJpbnRmICclcycgIiR7dSNtcGF0aC19IjsgcmV0dXJuOyB9CiAgICBmaQogICAgdWRldmFkbSBpbmZvIC0tcXVlcnk9cHJvcGVydHkgLS1uYW1lPSIkZCIgMj4vZGV2L251bGwgfCBzZWQgLW4gJ3MvXklEX1NFUklBTD0vL3AnIHwgaGVhZCAtbiAxCn0KCiMgbnVtZXJvIGRpIExVTiB2aXN0ZSBzdSBwaXUnIHBlcmNvcnNpIChzdGVzc28gV1dJRCBzdSBwaXUnIGRpc2NoaSBzZCkKZGV0ZWN0X211bHRpX3BhdGhzKCkgewogICAgbG9jYWwgZAogICAgbHNibGsgLWRucG8gTkFNRSxUWVBFIDI+L2Rldi9udWxsIHwgYXdrICckMj09ImRpc2sie3ByaW50ICQxfScgfCB3aGlsZSByZWFkIC1yIGQ7IGRvIGRldl93d2lkICIkZCI7IGVjaG87IGRvbmUgXAogICAgICAgIHwgYXdrICdORicgfCBzb3J0IHwgdW5pcSAtZCB8IHdjIC1sCn0KCiMgTFVOU1tdOiBkZXZ8a25hbWV8d3dpZHxieXRlfG1vZGVsbG98cGVyY29yc2l8dHJhc3BvcnRvfHN0YXRvfGZzdHlwZXxtb3VudHxub21lCmFkZF9sdW4oKSB7CiAgICBsb2NhbCBkZXY9JDEgaz0kMiB3d2lkPSQzIHBhdGhzPSQ0IHRyYW49JDUgbW9kZWw9JDYKICAgIGxvY2FsIHNpemUgZnN0eXBlIG1udCBjaGlsZHJlbiBzdGF0ZT0ibGliZXJvIiBuYW1lPSItIiByZWMKICAgIHNpemU9JChsc2JsayAtZG5ibyBTSVpFICIkZGV2IiAyPi9kZXYvbnVsbCB8IHhhcmdzKQogICAgW1sgLXogJG1vZGVsIF1dICYmIG1vZGVsPSQobHNibGsgLWRubyBWRU5ET1IsTU9ERUwgIiRkZXYiIDI+L2Rldi9udWxsIHwgeGFyZ3MpCiAgICBmc3R5cGU9JChsc2JsayAtZG5vIEZTVFlQRSAiJGRldiIgMj4vZGV2L251bGwgfCB4YXJncykKICAgIFtbIC16ICRmc3R5cGUgXV0gJiYgZnN0eXBlPSQoYmxraWQgLXAgLXMgVFlQRSAtbyB2YWx1ZSAiJGRldiIgMj4vZGV2L251bGwgfHwgYmxraWQgLXAgLXMgUFRUWVBFIC1vIHZhbHVlICIkZGV2IiAyPi9kZXYvbnVsbCkKICAgIGNoaWxkcmVuPSQobHNibGsgLW5scG8gTkFNRSAiJGRldiIgMj4vZGV2L251bGwgfCB0YWlsIC1uICsyIHwgd2MgLWwpCiAgICBtbnQ9JChsc2JsayAtbmxwbyBNT1VOVFBPSU5UICIkZGV2IiAyPi9kZXYvbnVsbCB8IGF3ayAnTkYnIHwgaGVhZCAtbiAxKQogICAgcmVjPSIiCiAgICBbWyAtbiAkd3dpZCBdXSAmJiByZWM9JChzdGF0ZV9sb29rdXAgMiAiJHd3aWQiKQogICAgaWYgW1sgLXogJHJlYyBdXTsgdGhlbiAjIGFuY2hlIHBlciBVVUlEIGRlbCBmaWxlc3lzdGVtIChXV0lEIGNhbWJpYXRvIG8gYXNzZW50ZSkKICAgICAgICBsb2NhbCBmdSBwZAogICAgICAgIGZvciBwZCBpbiAkKGxzYmxrIC1ubHBvIE5BTUUgIiRkZXYiIDI+L2Rldi9udWxsKTsgZG8KICAgICAgICAgICAgZnU9JChibGtpZCAtcyBVVUlEIC1vIHZhbHVlICIkcGQiIDI+L2Rldi9udWxsKQogICAgICAgICAgICBbWyAtbiAkZnUgXV0gJiYgcmVjPSQoc3RhdGVfbG9va3VwIDMgIiRmdSIpICYmIFtbIC1uICRyZWMgXV0gJiYgYnJlYWsKICAgICAgICBkb25lCiAgICBmaQogICAgaWYgW1sgLW4gJHJlYyBdXTsgdGhlbgogICAgICAgIHN0YXRlPSJjb25maWd1cmF0byI7IG5hbWU9JHtyZWMlJXwqfQogICAgZWxpZiBbWyAtbiAkZnN0eXBlIHx8ICRjaGlsZHJlbiAtZ3QgMCB8fCAtbiAkbW50IF1dOyB0aGVuCiAgICAgICAgc3RhdGU9ImluX3VzbyIKICAgIGVsaWYgY29tcGdlbiAtRyAiL3N5cy9ibG9jay8kay9ob2xkZXJzLyoiID4vZGV2L251bGw7IHRoZW4KICAgICAgICBzdGF0ZT0iaW5fdXNvIgogICAgZWxpZiBbWyAtbiAkKGJsa2lkIC1wIC1vIGV4cG9ydCAiJGRldiIgMj4vZGV2L251bGwpIF1dOyB0aGVuCiAgICAgICAgc3RhdGU9ImluX3VzbyIKICAgIGZpCiAgICBbWyAteiAkZnN0eXBlICYmICRjaGlsZHJlbiAtZ3QgMCBdXSAmJiBmc3R5cGU9JChsc2JsayAtbmxwbyBGU1RZUEUgIiRkZXYiIDI+L2Rldi9udWxsIHwgYXdrICdORicgfCBoZWFkIC1uIDEpCiAgICBtb2RlbD0ke21vZGVsLy98LyB9CiAgICBMVU5TKz0oIiRkZXZ8JGt8JHt3d2lkOi0tfXwke3NpemU6LTB9fCR7bW9kZWw6LS19fCRwYXRoc3wke3RyYW46LS19fCRzdGF0ZXwke2ZzdHlwZTotLX18JHttbnQ6LS19fCRuYW1lIikKfQoKc2Nhbl9sdW5zKCkgewogICAgTFVOUz0oKQogICAgbG9jYWwgc3lzZCBkIGsgdSBuYW1lIGRldiBzIG4gdHJhbiBtb2RlbAogICAgc3lzZD0iICQoc3lzdGVtX2Rpc2tzIHwgdHIgJ1xuJyAnICcpICIKICAgIGRlY2xhcmUgLUEgc2xhdmU9KCkKICAgIGZvciBkIGluIC9zeXMvYmxvY2svZG0tKjsgZG8KICAgICAgICBbWyAtciAkZC9kbS91dWlkIF1dIHx8IGNvbnRpbnVlCiAgICAgICAgdT0kKDwiJGQvZG0vdXVpZCIpOyBbWyAkdSA9PSBtcGF0aC0qIF1dIHx8IGNvbnRpbnVlCiAgICAgICAgaz0ke2QjIyovfTsgbmFtZT0kKDwiJGQvZG0vbmFtZSIpOyBkZXY9L2Rldi9tYXBwZXIvJG5hbWUKICAgICAgICBuPTA7IHRyYW49IiI7IG1vZGVsPSIiCiAgICAgICAgZm9yIHMgaW4gIiRkIi9zbGF2ZXMvKjsgZG8KICAgICAgICAgICAgW1sgLWUgJHMgXV0gfHwgY29udGludWUKICAgICAgICAgICAgc2xhdmVbJHtzIyMqL31dPTE7IG49JCgobiArIDEpKQogICAgICAgICAgICBbWyAteiAkdHJhbiBdXSAmJiB0cmFuPSQobHNibGsgLWRubyBUUkFOICIvZGV2LyR7cyMjKi99IiAyPi9kZXYvbnVsbCB8IHhhcmdzKQogICAgICAgICAgICBbWyAteiAkbW9kZWwgXV0gJiYgbW9kZWw9JChsc2JsayAtZG5vIFZFTkRPUixNT0RFTCAiL2Rldi8ke3MjIyovfSIgMj4vZGV2L251bGwgfCB4YXJncykKICAgICAgICBkb25lCiAgICAgICAgW1sgJHN5c2QgPT0gKiIgJGRldiAiKiB8fCAkc3lzZCA9PSAqIiAvZGV2LyRrICIqIF1dICYmIGNvbnRpbnVlCiAgICAgICAgYWRkX2x1biAiJGRldiIgIiRrIiAiJHt1I21wYXRoLX0iICIkbiIgIiR7dHJhbjotbXBhdGh9IiAiJG1vZGVsIgogICAgZG9uZQogICAgd2hpbGUgcmVhZCAtciBkZXYgdHlwZSB0cmFuOyBkbwogICAgICAgICMgVlJFUE9fVEVTVF9MT09QPTE6IGluY2x1ZGUgaSBsb29wIGRldmljZSAoc29sbyBwZXIgaSB0ZXN0KQogICAgICAgIFtbICR0eXBlID09IGRpc2sgfHwgKCAkdHlwZSA9PSBsb29wICYmICR7VlJFUE9fVEVTVF9MT09QOi19ID09IDEgKSBdXSB8fCBjb250aW51ZQogICAgICAgIGs9JHtkZXYjIyovfQogICAgICAgIFtbIC1uICR7c2xhdmVbJGtdOi19IF1dICYmIGNvbnRpbnVlCiAgICAgICAgW1sgJHN5c2QgPT0gKiIgJGRldiAiKiBdXSAmJiBjb250aW51ZQogICAgICAgIGNhc2UgJGsgaW4gc3IqfGZkKnx6cmFtKnxyYW0qfG5iZCopIGNvbnRpbnVlIDs7IGVzYWMKICAgICAgICBhZGRfbHVuICIkZGV2IiAiJGsiICIkKGRldl93d2lkICIkZGV2IikiIDEgIiR0cmFuIiAiIgogICAgZG9uZSA8IDwobHNibGsgLWRucG8gTkFNRSxUWVBFLFRSQU4gMj4vZGV2L251bGwpCn0KCmZpbmRfbHVuKCkgeyAjIHBlciBkaXNwb3NpdGl2bywga25hbWUgbyB3d2lkCiAgICBsb2NhbCBxPSQxIHIKICAgIGZvciByIGluICIke0xVTlNbQF19IjsgZG8KICAgICAgICBJRlM9J3wnIHJlYWQgLXIgZCBrIHcgXyA8PDwiJHIiCiAgICAgICAgW1sgJHEgPT0gIiRkIiB8fCAkcSA9PSAiJGsiIHx8ICRxID09ICIvZGV2LyRrIiB8fCAkcSA9PSAiJHciIF1dICYmIHsgcHJpbnRmICclcycgIiRyIjsgcmV0dXJuIDA7IH0KICAgIGRvbmUKICAgIHJldHVybiAxCn0KCmx1bl9sYWJlbCgpIHsgIyB0ZXN0byBsZWdnaWJpbGUgcGVyIGVsZW5jaGkgZSBjaGVja2xpc3QKICAgIGxvY2FsIGQgayB3IHN6IG1vIHAgdCBzdCBmcyBtbnQgbm0KICAgIElGUz0nfCcgcmVhZCAtciBkIGsgdyBzeiBtbyBwIHQgc3QgZnMgbW50IG5tIDw8PCIkMSIKICAgIHByaW50ZiAnJS0yMnMgJThzICAlcyBwZXJjLiAgJS02cyAlcycgIiRkIiAiJChoc2l6ZSAiJHN6IikiICIkcCIgIiR0IiAiJHttbzowOjIwfSIKICAgIGNhc2UgJHN0IGluIGluX3VzbykgaWYgW1sgJG1udCAhPSAtIF1dOyB0aGVuIHByaW50ZiAnICBbSU4gVVNPOiBtb250YXRvIHN1ICVzXScgIiRtbnQiOyBlbHNlIHByaW50ZiAnICBbSU4gVVNPOiAlc10nICIkZnMiOyBmaSA7OyBjb25maWd1cmF0bykgcHJpbnRmICcgIFtyZXBvICVzXScgIiRubSIgOzsgZXNhYwp9CgpsdW5fc2hvcnQoKSB7ICMgcmlnYSBjb21wYXR0YSBwZXIgbGUgY2hlY2tsaXN0OiBkaW1lbnNpb25lLCBwZXJjb3JzaSwgbW9kZWxsbywgc3RhdG8KICAgIGxvY2FsIGQgayB3IHN6IG1vIHAgdCBzdCBmcyBtbnQgbm0gb3V0CiAgICBJRlM9J3wnIHJlYWQgLXIgZCBrIHcgc3ogbW8gcCB0IHN0IGZzIG1udCBubSA8PDwiJDEiCiAgICBvdXQ9JChwcmludGYgJyU3cyAgJXMgcGVyYy4gICVzJyAiJChoc2l6ZSAiJHN6IikiICIkcCIgIiR7bW86MDoxOH0iKQogICAgY2FzZSAkc3QgaW4gaW5fdXNvKSBvdXQrPSIgIFtJTiBVU09dIiA7OyBjb25maWd1cmF0bykgb3V0Kz0iICBbcmVwbyAkbm1dIiA7OyBlc2FjCiAgICBwcmludGYgJyVzJyAiJHtvdXQ6MDokMn0iCn0KCmNvbmZpZ3VyZWRfbmFtZV9mb3IoKSB7ICMgbm9tZSBkYWxsYSBtYXBwYSBMVU5fTkFNRVMgKHd3aWQ9bm9tZSBvIGtuYW1lPW5vbWUpCiAgICBsb2NhbCB3PSQxIGs9JDIgZQogICAgZm9yIGUgaW4gJChub3JtX2xpc3QgIiRDRkdfTFVOX05BTUVTIik7IGRvCiAgICAgICAgW1sgJGUgPT0gKj0qIF1dIHx8IGNvbnRpbnVlCiAgICAgICAgW1sgJHtlJSU9Kn0gPT0gIiR3IiB8fCAke2UlJT0qfSA9PSAiJGsiIHx8ICR7ZSUlPSp9ID09ICIvZGV2LyRrIiBdXSAmJiB7IHByaW50ZiAnJXMnICIke2UjKj19IjsgcmV0dXJuIDA7IH0KICAgIGRvbmUKICAgIHJldHVybiAxCn0KCnN1Z2dlc3RfbmFtZSgpIHsgIyBub21lIGxpYmVybyA8cHJlZmlzc28+Tk4KICAgIGxvY2FsIGk9MSBuCiAgICB3aGlsZSA6OyBkbwogICAgICAgIHByaW50ZiAtdiBuICclcyUwMmQnICIkQ0ZHX0xVTl9QUkVGSVgiICIkaSIKICAgICAgICBpZiBbWyAteiAkKHN0YXRlX2xvb2t1cCAxICIkbiIpICYmICEgLWUgJENGR19NT1VOVF9CQVNFLyRuICYmICIgJHtSRVNFUlZFRF9OQU1FUzotfSAiICE9ICoiICRuICIqIF1dOyB0aGVuIHByaW50ZiAnJXMnICIkbiI7IHJldHVybjsgZmkKICAgICAgICBpPSQoKGkgKyAxKSkKICAgIGRvbmUKfQoKZmluZF9wYXJ0aXRpb24oKSB7CiAgICBsb2NhbCB0PSQxIHAgaQogICAgZm9yIGkgaW4gMSAyIDMgNCA1IDY7IGRvCiAgICAgICAgcD0kKGxzYmxrIC1sbnBvIE5BTUUsVFlQRSAiJHQiIDI+L2Rldi9udWxsIHwgYXdrICckMj09InBhcnQie3ByaW50ICQxOyBleGl0fScpCiAgICAgICAgW1sgLW4gJHAgJiYgLWIgJHAgXV0gJiYgeyBwcmludGYgJyVzJyAiJHAiOyByZXR1cm4gMDsgfQogICAgICAgIGZvciBwIGluICIkdC1wYXJ0MSIgIiR7dH1wMSIgIiR7dH0xIjsgZG8gW1sgLWIgJHAgXV0gJiYgeyBwcmludGYgJyVzJyAiJHAiOyByZXR1cm4gMDsgfTsgZG9uZQogICAgICAgIHNsZWVwIDE7IHVkZXZhZG0gc2V0dGxlIDI+L2Rldi9udWxsCiAgICBkb25lCiAgICByZXR1cm4gMQp9CgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gaVNDU0kKaXNjc2lfc2Vzc2lvbnMoKSB7ICMgcG9ydGFsZSBpcW4gcGVyIG9nbmkgc2Vzc2lvbmUgYXR0aXZhCiAgICBpc2NzaWFkbSAtbSBzZXNzaW9uIDI+L2Rldi9udWxsIHwgYXdrICd7cD0kMzsgc3ViKC8sLiovLCIiLHApOyBwcmludCBwLCAkNH0nCn0Kc2Vzc2lvbl9jb3VudCgpIHsgaXNjc2lfc2Vzc2lvbnMgfCBhd2sgJ05GJyB8IHdjIC1sOyB9Cgpwb3J0YWxfaXAoKSB7IGxvY2FsIHA9JHsxJToqfTsgcD0ke3AjW307IHA9JHtwJV19OyBwcmludGYgJyVzJyAiJHAiOyB9Cgp0YXJnZXRfd2FudGVkKCkgewogICAgbG9jYWwgaXFuPSQxIHBhdCBsaXN0CiAgICBsaXN0PSQobm9ybV9saXN0ICIkQ0ZHX0lTQ1NJX1RBUkdFVFMiKQogICAgW1sgLXogJGxpc3QgXV0gJiYgcmV0dXJuIDAKICAgIGZvciBwYXQgaW4gJGxpc3Q7IGRvCiAgICAgICAgIyBzaGVsbGNoZWNrIGRpc2FibGU9U0MyMDUzCiAgICAgICAgW1sgJGlxbiA9PSAkcGF0IF1dICYmIHJldHVybiAwCiAgICBkb25lCiAgICByZXR1cm4gMQp9CnBvcnRhbF93YW50ZWQoKSB7CiAgICBsb2NhbCBpcCBwCiAgICBpc195ZXMgIiRDRkdfT05MWV9MSVNURURfUE9SVEFMUyIgfHwgcmV0dXJuIDAKICAgIGlwPSQocG9ydGFsX2lwICIkMSIpCiAgICBmb3IgcCBpbiAkKG5vcm1fbGlzdCAiJENGR19JU0NTSV9QT1JUQUxTIik7IGRvIFtbICRwID09ICIkaXAiIF1dICYmIHJldHVybiAwOyBkb25lCiAgICByZXR1cm4gMQp9CgojIERJU0NbXTogInBvcnRhbGUgaXFuIiBkYWxsYSBkaXNjb3Zlcnkgc3VpIHBvcnRhbGkgaW5kaWNhdGkKZGlzY292ZXJfdGFyZ2V0cygpIHsKICAgIGxvY2FsIG5vbnBlcnNpc3Q9JDEgcCBvdXQgcmMgbGluZSBwb3J0YWwgaXFuCiAgICBESVNDPSgpCiAgICBmb3IgcCBpbiAkKG5vcm1fbGlzdCAiJENGR19JU0NTSV9QT1JUQUxTIik7IGRvCiAgICAgICAgaWYgW1sgJG5vbnBlcnNpc3QgPT0gMSBdXTsgdGhlbiBvdXQ9JChpc2NzaWFkbSAtbSBkaXNjb3ZlcnkgLXQgc3QgLXAgIiRwOiRDRkdfSVNDU0lfUE9SVCIgLW8gbm9ucGVyc2lzdGVudCAyPiYxKTsgcmM9JD8KICAgICAgICBlbHNlIG91dD0kKGlzY3NpYWRtIC1tIGRpc2NvdmVyeSAtdCBzdCAtcCAiJHA6JENGR19JU0NTSV9QT1JUIiAyPiYxKTsgcmM9JD87IGZpCiAgICAgICAgaWYgKCggcmMgIT0gMCApKTsgdGhlbiB3YXJuICJEaXNjb3Zlcnkgc3UgJHA6JENGR19JU0NTSV9QT1JUIG5vbiByaXVzY2l0YTogJCh0YWlsIC1uIDEgPDw8IiRvdXQiKSI7IGNvbnRpbnVlOyBmaQogICAgICAgIHdoaWxlIHJlYWQgLXIgcG9ydGFsIGlxbjsgZG8KICAgICAgICAgICAgW1sgLW4gJGlxbiBdXSB8fCBjb250aW51ZQogICAgICAgICAgICBwb3J0YWw9JHtwb3J0YWwlJSwqfQogICAgICAgICAgICBbWyAiICR7RElTQ1sqXX0gIiA9PSAqIiAkcG9ydGFsICRpcW4gIiogXV0gfHwgRElTQys9KCIkcG9ydGFsICRpcW4iKQogICAgICAgIGRvbmUgPDw8IiRvdXQiCiAgICBkb25lCn0KCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBtdWx0aXBhdGgKbXBfcHJvZmlsZSgpIHsgW1sgLXMgJFNUQVRFX01QUFJPRklMRSBdXSAmJiBjYXQgIiRTVEFURV9NUFBST0ZJTEUiIHx8IHByaW50ZiAnJXMnICIkQ0ZHX01VTFRJUEFUSF9QUk9GSUxFIjsgfQoKbXVsdGlwYXRoX2NvbmZfY29udGVudCgpIHsKICAgIGxvY2FsIHByb2Y9JHsxOi0kKG1wX3Byb2ZpbGUpfSB3IGEKICAgIHByaW50ZiAnJXMgKHByb2ZpbG8gJXMpOiBsZSBtb2RpZmljaGUgbWFudWFsaSB2ZW5nb25vIHNvdnJhc2NyaXR0ZVxuJyAiJE1QX01BUksiICIkcHJvZiIKICAgIGlmIFtbICRwcm9mID09IHFuYXAgXV07IHRoZW4KICAgICAgICBjYXQgPDwnRU9GJwpkZWZhdWx0cyB7CiAgICB1c2VyX2ZyaWVuZGx5X25hbWVzIHllcwogICAgZmluZF9tdWx0aXBhdGhzIHllcwogICAgcG9sbGluZ19pbnRlcnZhbCAxMAogICAgcGF0aF9zZWxlY3RvciAicm91bmQtcm9iaW4gMCIKICAgIHBhdGhfZ3JvdXBpbmdfcG9saWN5IG11bHRpYnVzCiAgICB1aWRfYXR0cmlidXRlIElEX1NFUklBTAogICAgcHJpbyBhbHVhCiAgICBwYXRoX2NoZWNrZXIgcmVhZHNlY3RvcjAKICAgIHJyX21pbl9pbyAxMDAKICAgIG1heF9mZHMgODE5MgogICAgcnJfd2VpZ2h0IHByaW9yaXRpZXMKICAgIGZhaWxiYWNrIGltbWVkaWF0ZQogICAgbm9fcGF0aF9yZXRyeSBmYWlsCn0KRU9GCiAgICBlbHNlCiAgICAgICAgY2F0IDw8J0VPRicKZGVmYXVsdHMgewogICAgdXNlcl9mcmllbmRseV9uYW1lcyB5ZXMKICAgIGZpbmRfbXVsdGlwYXRocyB5ZXMKfQpFT0YKICAgIGZpCiAgICBpZiBbWyAtcyAkU1RBVEVfQUxJQVNFUyBdXTsgdGhlbgogICAgICAgIGVjaG8gIm11bHRpcGF0aHMgeyIKICAgICAgICB3aGlsZSBJRlM9J3wnIHJlYWQgLXIgdyBhOyBkbwogICAgICAgICAgICBbWyAtbiAkdyAmJiAtbiAkYSBdXSAmJiBwcmludGYgJyAgICBtdWx0aXBhdGgge1xuICAgICAgICB3d2lkICVzXG4gICAgICAgIGFsaWFzICVzXG4gICAgfVxuJyAiJHciICIkYSIKICAgICAgICBkb25lIDwiJFNUQVRFX0FMSUFTRVMiCiAgICAgICAgZWNobyAifSIKICAgIGZpCn0KCm11bHRpcGF0aF9jaGVja19jb25mKCkgewogICAgKCggRFJZX1JVTiApKSAmJiByZXR1cm4gMAogICAgbG9jYWwgdwogICAgdz0kKG11bHRpcGF0aCAtdCAyPiYxID4vZGV2L251bGwgfCBncmVwIC1pRSAnaW52YWxpZHx1bmtub3dufGRlcHJlY2F0fGlnbm9yfGVycm9yJyB8IHNvcnQgLXUpCiAgICBpZiBbWyAtbiAkdyBdXTsgdGhlbgogICAgICAgIHdhcm4gIm11bHRpcGF0aCBzZWduYWxhIHByb2JsZW1pIG5lbGxhIGNvbmZpZ3VyYXppb25lOiIKICAgICAgICB3aGlsZSBJRlM9IHJlYWQgLXIgbDsgZG8gd2FybiAiICAkbCI7IGRvbmUgPDw8IiR3IgogICAgZmkKfQoKc2V0X21wYXRoX2FsaWFzKCkgewogICAgbG9jYWwgd3dpZD0kMSBhbGlhcz0kMiBpIHRtcAogICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbiBzaW0gIkFsaWFzIG11bHRpcGF0aCAkYWxpYXMgcGVyIFdXSUQgJHd3aWQgKG11bHRpcGF0aHMgaW4gL2V0Yy9tdWx0aXBhdGguY29uZikiOyByZXR1cm4gMDsgZmkKICAgIG1rZGlyIC1wICIkU1RBVEVfRElSIjsgdG1wPSQobWt0ZW1wKQogICAgW1sgLWYgJFNUQVRFX0FMSUFTRVMgXV0gJiYgYXdrIC1GJ3wnIC12IHc9IiR3d2lkIiAtdiBhPSIkYWxpYXMiICckMSE9dyAmJiAkMiE9YScgIiRTVEFURV9BTElBU0VTIiA+IiR0bXAiCiAgICBwcmludGYgJyVzfCVzXG4nICIkd3dpZCIgIiRhbGlhcyIgPj4iJHRtcCI7IG12IC1mICIkdG1wIiAiJFNUQVRFX0FMSUFTRVMiCiAgICB3cml0ZV9maWxlIC9ldGMvbXVsdGlwYXRoLmNvbmYgMDY0NCAiJChtdWx0aXBhdGhfY29uZl9jb250ZW50KSIgfHwgcmV0dXJuIDEKICAgIHJ1bl9xdWlldCBtdWx0aXBhdGhkIHJlY29uZmlndXJlIHx8IHJ1biBzeXN0ZW1jdGwgcmVsb2FkIG11bHRpcGF0aGQgfHwgcmV0dXJuIDEKICAgIGZvciBpIGluICQoc2VxIDEgMTUpOyBkbyBbWyAtYiAvZGV2L21hcHBlci8kYWxpYXMgXV0gJiYgeyBvayAiQWxpYXMgbXVsdGlwYXRoIGF0dGl2bzogL2Rldi9tYXBwZXIvJGFsaWFzIjsgcmV0dXJuIDA7IH07IHNsZWVwIDE7IGRvbmUKICAgIGVyciAiQWxpYXMgL2Rldi9tYXBwZXIvJGFsaWFzIG5vbiBjb21wYXJzbyI7IHJldHVybiAxCn0KCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSB1dGVudGUgZSBwZXJtZXNzaQp1c2VyX2hhc19wYXNzd29yZCgpIHsgW1sgJChwYXNzd2QgLVMgIiQxIiAyPi9kZXYvbnVsbCB8IGF3ayAne3ByaW50ICQyfScpID09IFAgXV07IH0KdXNlcl9pbl9zdWRvKCkgeyBpZCAtbkcgIiQxIiAyPi9kZXYvbnVsbCB8IHRyICcgJyAnXG4nIHwgZ3JlcCAtcXggc3VkbzsgfQoKYXBwbHlfcmVwb19wZXJtcygpIHsKICAgIGxvY2FsIG1wPSQxIHU9JENGR19WRUVBTV9VU0VSCiAgICBpZiAhIGlkICIkdSIgPi9kZXYvbnVsbCAyPiYxOyB0aGVuCiAgICAgICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbiBzaW0gImNob3duICR1OiR1ICRtcDsgY2htb2QgNzAwICRtcCI7IGVsc2UgaW5mbyAiVXRlbnRlICR1IG5vbiBhbmNvcmEgY3JlYXRvOiBpIHBlcm1lc3NpIHN1ICRtcCB2ZW5nb25vIGFwcGxpY2F0aSBuZWwgcGFzc28gVXRlbnRlIjsgZmkKICAgICAgICByZXR1cm4gMAogICAgZmkKICAgIHJ1biBjaG93biAiJHU6JHUiICIkbXAiICYmIHJ1biBjaG1vZCA3MDAgIiRtcCIgJiYgZG9uZV9vayAiUGVybWVzc2kgc3UgJG1wOiAkdSwgNzAwIgp9Cgpwcm90ZWN0X21vdW50cG9pbnQoKSB7CiAgICBsb2NhbCBtcD0kMQogICAgbW91bnRwb2ludCAtcSAiJG1wIiAyPi9kZXYvbnVsbCAmJiByZXR1cm4gMAogICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbiBzaW0gImNobW9kIDAwMCArIGNoYXR0ciAraSAkbXAgKHNlIGxhIExVTiBub24gZScgbW9udGF0YSBuZXNzdW5vIHNjcml2ZSBzdWwgZGlzY28gZGkgc2lzdGVtYSkiOyByZXR1cm4gMDsgZmkKICAgIGNob3duIHJvb3Q6cm9vdCAiJG1wIiAmJiBjaG1vZCAwMDAgIiRtcCIKICAgIGlmIGNoYXR0ciAraSAiJG1wIiAyPi9kZXYvbnVsbDsgdGhlbiBvayAiUHVudG8gZGkgbW91bnQgcHJvdGV0dG8gKGltbXV0YWJpbGUgcXVhbmRvIGxhIExVTiBub24gZScgbW9udGF0YSk6ICRtcCIKICAgIGVsc2Ugd2FybiAiY2hhdHRyIG5vbiBzdXBwb3J0YXRvIHN1bCBmaWxlc3lzdGVtIGRpIHNpc3RlbWE6ICRtcCBub24gcHJvdGV0dG8iOyBmaQp9Cgp2ZWVhbV9oaW50KCkgewogICAgbG9jYWwgbXBzIGlwcwogICAgbXBzPSQocmVwb19tb3VudHMgfCB0ciAnXG4nICcgJykKICAgIGlwcz0kKGhvc3RuYW1lIC1JIDI+L2Rldi9udWxsIHwgeGFyZ3MpCiAgICBjYXQgPDxFT0YKSW4gVmVlYW0gQmFja3VwICYgUmVwbGljYXRpb246CiAxLiBCYWNrdXAgSW5mcmFzdHJ1Y3R1cmUgPiBNYW5hZ2VkIFNlcnZlcnMgPiBBZGQgU2VydmVyID4gTGludXgKICAgIGhvc3Q6ICR7aXBzOi1JUCBkZWwgc2VydmVyfQogICAgZnJlY2NpYSBhY2NhbnRvIGFkIEFkZCA+ICJTaW5nbGUtdXNlIGNyZWRlbnRpYWxzIGZvciBoYXJkZW5lZCByZXBvc2l0b3J5IgogICAgdXRlbnRlICRDRkdfVkVFQU1fVVNFUiBlIGxhIHN1YSBwYXNzd29yZCwgIkVsZXZhdGUgYWNjb3VudCBwcml2aWxlZ2VzCiAgICBhdXRvbWF0aWNhbGx5IiBhdHRpdm8sICJBZGQgYWNjb3VudCB0byB0aGUgc3Vkb2VycyBmaWxlIiBkaXNhdHRpdm8KIDIuIEJhY2t1cCBSZXBvc2l0b3JpZXMgPiBBZGQgPiBEaXJlY3QgYXR0YWNoZWQgc3RvcmFnZSA+IExpbnV4IChIYXJkZW5lZCBSZXBvc2l0b3J5KQogICAgc2VydmVyICQoaG9zdG5hbWUpLCBQb3B1bGF0ZSwgcGVyY29yc286ICR7bXBzOi08cHVudG8gZGkgbW91bnQgZGVsbGEgTFVOPn0KICAgICJVc2UgZmFzdCBjbG9uaW5nIG9uIFhGUyB2b2x1bWVzIiBlIGdpb3JuaSBkaSBpbW11dGFiaWxpdGEnCiAzLiBEb3BvIGwnYWdnaXVudGEsIGRhbGxhIENPTlNPTEUgZGVsIHNlcnZlciAoU1NIIHZlcnJhJyBzcGVudG8pOgogICAgJChjbWRfbmFtZSkgbG9ja2Rvd24KRU9GCn0KCiMgPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PSBQQVNTSQpzdGVwX3BhY2thZ2VzKCkgewogICAgc3RlcCAiUHJlcmVxdWlzaXRpIGUgcGFjY2hldHRpIgogICAgY2hlY2tfb3MKICAgIGxvY2FsIHBrPShvcGVuLWlzY3NpIHhmc3Byb2dzIHBhcnRlZCkKICAgIGlzX25vICIkQ0ZHX01VTFRJUEFUSCIgfHwgcGsrPShtdWx0aXBhdGgtdG9vbHMpCiAgICBlbnN1cmVfcGtncyAiJHtwa1tAXX0iCn0KCnN0ZXBfbnRwKCkgewogICAgc3RlcCAiT3JhIGRpIHNpc3RlbWEgKGwnaW1tdXRhYmlsaXRhJyBkaXBlbmRlIGRhIHVuIG9yb2xvZ2lvIGNvcnJldHRvKSIKICAgIGxvY2FsIHNlcnZlcnMgc3luY2VkCiAgICBzZXJ2ZXJzPSQobm9ybV9saXN0ICIkQ0ZHX05UUF9TRVJWRVJTIikKICAgIGlmIFtbIC1uICRDRkdfVElNRVpPTkUgXV07IHRoZW4gcnVuIHRpbWVkYXRlY3RsIHNldC10aW1lem9uZSAiJENGR19USU1FWk9ORSIgJiYgZG9uZV9vayAiRnVzbyBvcmFyaW86ICRDRkdfVElNRVpPTkUiOyBmaQogICAgaWYgW1sgLW4gJHNlcnZlcnMgXV07IHRoZW4KICAgICAgICBpZiBzeXN0ZW1jdGwgaXMtYWN0aXZlIC1xIGNocm9ueSAyPi9kZXYvbnVsbDsgdGhlbgogICAgICAgICAgICB3YXJuICJjaHJvbnkgYXR0aXZvOiBpIHNlcnZlciBOVFAgdmFubm8gY29uZmlndXJhdGkgaW4gL2V0Yy9jaHJvbnkvY2hyb255LmNvbmYgKG5vbiBtb2RpZmljbykiCiAgICAgICAgZWxzZQogICAgICAgICAgICB3cml0ZV9maWxlIC9ldGMvc3lzdGVtZC90aW1lc3luY2QuY29uZi5kL3ZyZXBvLXNldHVwLmNvbmYgMDY0NCAiW1RpbWVdCk5UUD0kc2VydmVycyIgJiYgcnVuIHN5c3RlbWN0bCByZXN0YXJ0IHN5c3RlbWQtdGltZXN5bmNkCiAgICAgICAgZmkKICAgIGZpCiAgICBydW4gdGltZWRhdGVjdGwgc2V0LW50cCB0cnVlCiAgICAoKCBEUllfUlVOICkpICYmIHJldHVybiAwCiAgICBsb2NhbCBpCiAgICBpbmZvICJBdHRlbmRvIGxhIHNpbmNyb25penphemlvbmUgKG1heCAyMCBzZWNvbmRpKS4uLiIKICAgIGZvciBpIGluICQoc2VxIDEgMTApOyBkbwogICAgICAgIHN5bmNlZD0kKHRpbWVkYXRlY3RsIHNob3cgLXAgTlRQU3luY2hyb25pemVkIC0tdmFsdWUgMj4vZGV2L251bGwpCiAgICAgICAgW1sgJHN5bmNlZCA9PSB5ZXMgXV0gJiYgYnJlYWsKICAgICAgICBzbGVlcCAyCiAgICBkb25lCiAgICBpZiBbWyAkc3luY2VkID09IHllcyBdXTsgdGhlbiBvayAiT3JvbG9naW8gc2luY3Jvbml6emF0bzogJChkYXRlICcrJUYgJVQgJVonKSIKICAgIGVsc2UKICAgICAgICB3YXJuICJPcm9sb2dpbyBOT04gc2luY3Jvbml6emF0byAoJChkYXRlICcrJUYgJVQgJVonKSk6IGwnaW1tdXRhYmlsaXRhJyBkaXBlbmRlIGRhbGwnb3JhIGNvcnJldHRhIgogICAgICAgIGluZm8gIlNlbnphIEludGVybmV0IGluZGljYXJlIHVuIE5UUCBpbnRlcm5vIHJhZ2dpdW5naWJpbGUsIGFkIGVzZW1waW8gaWwgc2VydmVyIFZlZWFtLiIKICAgICAgICBpbmZvICJQZXIgYWJpbGl0YXJsbyBjb21lIHNlcnZlciBOVFAsIHN1bCBzZXJ2ZXIgV2luZG93cyAocHJvbXB0IGFtbWluaXN0cmF0b3JlKToiCiAgICAgICAgaW5mbyAiICByZWcgYWRkIEhLTE1cXFNZU1RFTVxcQ3VycmVudENvbnRyb2xTZXRcXFNlcnZpY2VzXFxXMzJUaW1lXFxUaW1lUHJvdmlkZXJzXFxOdHBTZXJ2ZXIgL3YgRW5hYmxlZCAvdCBSRUdfRFdPUkQgL2QgMSAvZiIKICAgICAgICBpbmZvICIgIHczMnRtIC9jb25maWcgL3JlbGlhYmxlOnllcyAvdXBkYXRlICBlICBuZXQgc3RvcCB3MzJ0aW1lICYmIG5ldCBzdGFydCB3MzJ0aW1lIgogICAgICAgIGluZm8gIiAgZmlyZXdhbGw6IGNvbnNlbnRpcmUgVURQIDEyMyBpbiBpbmdyZXNzby4gUG9pIHJpZXNlZ3VpcmUgcXVlc3RvIHBhc3NvLiIKICAgIGZpCn0KCnN0ZXBfaW5pdGlhdG9yKCkgewogICAgc3RlcCAiSW5pdGlhdG9yIGlTQ1NJIGUgYXZ2aW8gYXV0b21hdGljbyIKICAgIGVuc3VyZV9wa2dzIG9wZW4taXNjc2kgfHwgcmV0dXJuIDEKICAgIGxvY2FsIGY9L2V0Yy9pc2NzaS9pbml0aWF0b3JuYW1lLmlzY3NpIGM9L2V0Yy9pc2NzaS9pc2NzaWQuY29uZiBjdXIgbmV3IGNoYW5nZWQ9MAogICAgY3VyPSQoc2VkIC1uICdzL15Jbml0aWF0b3JOYW1lPS8vcCcgIiRmIiAyPi9kZXYvbnVsbCB8IGhlYWQgLW4gMSkKICAgIGlmIFtbIC1uICRDRkdfSU5JVElBVE9SX05BTUUgJiYgJENGR19JTklUSUFUT1JfTkFNRSAhPSAiJGN1ciIgXV07IHRoZW4KICAgICAgICB2YWxpZF9pcW4gIiRDRkdfSU5JVElBVE9SX05BTUUiIHx8IHsgZXJyICJJbml0aWF0b3JOYW1lIG5vbiB2YWxpZG86ICRDRkdfSU5JVElBVE9SX05BTUUiOyByZXR1cm4gMTsgfQogICAgICAgICgoICQoc2Vzc2lvbl9jb3VudCkgPiAwICkpICYmIHdhcm4gIkNpIHNvbm8gc2Vzc2lvbmkgaVNDU0kgYXR0aXZlOiBpbCBudW92byBJbml0aWF0b3JOYW1lIHZhbGUgZGFsIHByb3NzaW1vIGxvZ2luIgogICAgICAgIHdyaXRlX2ZpbGUgIiRmIiAwNjAwICJJbml0aWF0b3JOYW1lPSRDRkdfSU5JVElBVE9SX05BTUUiIHx8IHJldHVybiAxCiAgICAgICAgY3VyPSRDRkdfSU5JVElBVE9SX05BTUU7IGNoYW5nZWQ9MQogICAgZmkKICAgIG9rICJJbml0aWF0b3JOYW1lOiAkY3VyICAoZGEgYXV0b3JpenphcmUgc3VsIHRhcmdldCwgZXMuIFFOQVAgPiBpU0NTSSA+IGNyaXRlcmkgZGkgYWNjZXNzbykiCiAgICBpZiBbWyAtZiAkYyBdXTsgdGhlbgogICAgICAgIGlmIGdyZXAgLXFFICdeW1s6c3BhY2U6XV0qbm9kZVwuc3RhcnR1cFtbOnNwYWNlOl1dKj1bWzpzcGFjZTpdXSphdXRvbWF0aWMnICIkYyIgJiYgISBncmVwIC1xRSAnXltbOnNwYWNlOl1dKm5vZGVcLnN0YXJ0dXBbWzpzcGFjZTpdXSo9W1s6c3BhY2U6XV0qbWFudWFsJyAiJGMiOyB0aGVuCiAgICAgICAgICAgIGluZm8gIm5vZGUuc3RhcnR1cCA9IGF1dG9tYXRpYyBnaWEnIGltcG9zdGF0byIKICAgICAgICBlbHNlCiAgICAgICAgICAgIG5ldz0kKHNlZCAtRSAncy9eW1s6c3BhY2U6XV0qIz9bWzpzcGFjZTpdXSpub2RlXC5zdGFydHVwW1s6c3BhY2U6XV0qPS4qL25vZGUuc3RhcnR1cCA9IGF1dG9tYXRpYy8nICIkYyIpCiAgICAgICAgICAgIG5ldz0kKGF3ayAnL15ub2RlXC5zdGFydHVwID0gYXV0b21hdGljJC97aWYoc2VlbisrKW5leHR9MScgPDw8IiRuZXciKQogICAgICAgICAgICB3cml0ZV9maWxlICIkYyIgMDYwMCAiJG5ldyIgfHwgcmV0dXJuIDEKICAgICAgICAgICAgY2hhbmdlZD0xCiAgICAgICAgZmkKICAgIGVsc2UKICAgICAgICBlcnIgIiRjIG5vbiB0cm92YXRvOiBvcGVuLWlzY3NpIGluc3RhbGxhdG8gY29ycmV0dGFtZW50ZT8iOyByZXR1cm4gMQogICAgZmkKICAgIHJ1bl9xdWlldCBzeXN0ZW1jdGwgZW5hYmxlIGlzY3NpZC5zZXJ2aWNlIG9wZW4taXNjc2kuc2VydmljZSB8fCBydW4gc3lzdGVtY3RsIGVuYWJsZSBvcGVuLWlzY3NpLnNlcnZpY2UKICAgIGlmICgoIGNoYW5nZWQgKSk7IHRoZW4KICAgICAgICBydW4gc3lzdGVtY3RsIHJlc3RhcnQgaXNjc2lkCiAgICAgICAgaWYgKCggJChzZXNzaW9uX2NvdW50KSA9PSAwICkpOyB0aGVuIHJ1biBzeXN0ZW1jdGwgcmVzdGFydCBvcGVuLWlzY3NpOyBlbHNlIGluZm8gIm9wZW4taXNjc2kgbm9uIHJpYXZ2aWF0bzogc2Vzc2lvbmkgYXR0aXZlIjsgZmkKICAgIGZpCiAgICBvayAiSW5pdGlhdG9yIHByb250byIKfQoKc3RlcF90YXJnZXRzKCkgewogICAgc3RlcCAiQ29ubmVzc2lvbmUgYWkgdGFyZ2V0IGlTQ1NJIgogICAgZW5zdXJlX3BrZ3Mgb3Blbi1pc2NzaSB8fCByZXR1cm4gMQogICAgW1sgLW4gJChub3JtX2xpc3QgIiRDRkdfSVNDU0lfUE9SVEFMUyIpIF1dIHx8IHsgZXJyICJOZXNzdW4gcG9ydGFsZSBpU0NTSSBpbmRpY2F0byAoSVNDU0lfUE9SVEFMUykiOyByZXR1cm4gMTsgfQogICAgZGlzY292ZXJfdGFyZ2V0cyAiJERSWV9SVU4iCiAgICBpZiAoKCAkeyNESVNDW0BdfSA9PSAwICkpOyB0aGVuIGVyciAiTmVzc3VuIHRhcmdldCBzY29wZXJ0bzogY29udHJvbGxhcmUgSVAsIHJldGUgaVNDU0kgZSBjcml0ZXJpIGRpIGFjY2Vzc28gc3VsIE5BUyAoSW5pdGlhdG9yTmFtZSkiOyByZXR1cm4gMTsgZmkKICAgIGxvY2FsIGUgcG9ydGFsIGlxbiBzZWw9KCkgaXRlbXM9KCkgY2hvc2VuIGFjdGl2ZQogICAgYWN0aXZlPSQoaXNjc2lfc2Vzc2lvbnMpCiAgICBmb3IgZSBpbiAiJHtESVNDW0BdfSI7IGRvCiAgICAgICAgcmVhZCAtciBwb3J0YWwgaXFuIDw8PCIkZSIKICAgICAgICBpZiB0YXJnZXRfd2FudGVkICIkaXFuIiAmJiBwb3J0YWxfd2FudGVkICIkcG9ydGFsIjsgdGhlbiBpdGVtcys9KCIkZSIgIk9OIik7IGVsc2UgaXRlbXMrPSgiJGUiICJPRkYiKTsgZmkKICAgIGRvbmUKICAgIGlmICgoIElOVEVSQUNUSVZFICkpOyB0aGVuCiAgICAgICAgbG9jYWwgYXJncz0oKSBpCiAgICAgICAgZm9yICgoaSA9IDA7IGkgPCAkeyNpdGVtc1tAXX07IGkgKz0gMikpOyBkbyBhcmdzKz0oIiR7aXRlbXNbaV19IiAiIiAiJHtpdGVtc1tpKzFdfSIpOyBkb25lCiAgICAgICAgY2hvc2VuPSQod3QgLS10aXRsZSAiVGFyZ2V0IHNjb3BlcnRpIiAtLXNlcGFyYXRlLW91dHB1dCAtLWNoZWNrbGlzdCBcCiAgICAgICAgICAgICJTcHVudGEgcG9ydGFsZSBlIHRhcmdldCBzdSBjdWkgZmFyZSBsb2dpbiAodW5vIHBlciBwZXJjb3JzbykuXG5JIHJlY29yZCBub24gc2NlbHRpIHZlbmdvbm8gZWxpbWluYXRpLCBjb3NpJyBhbCByaWF2dmlvIG5vbiBzaSBjb2xsZWdhIGFsdHJvLiIgXAogICAgICAgICAgICAyMiAxMDAgMTIgIiR7YXJnc1tAXX0iKSB8fCByZXR1cm4gMQogICAgICAgIHdoaWxlIElGUz0gcmVhZCAtciBlOyBkbyBbWyAtbiAkZSBdXSAmJiBzZWwrPSgiJGUiKTsgZG9uZSA8PDwiJGNob3NlbiIKICAgIGVsc2UKICAgICAgICBmb3IgKChpID0gMDsgaSA8ICR7I2l0ZW1zW0BdfTsgaSArPSAyKSk7IGRvIFtbICR7aXRlbXNbaSsxXX0gPT0gT04gXV0gJiYgc2VsKz0oIiR7aXRlbXNbaV19Iik7IGRvbmUKICAgIGZpCiAgICAoKCAkeyNzZWxbQF19ICkpIHx8IHsgZXJyICJOZXNzdW4gdGFyZ2V0IHNlbGV6aW9uYXRvIChJU0NTSV9UQVJHRVRTIC8gT05MWV9MSVNURURfUE9SVEFMUykiOyByZXR1cm4gMTsgfQogICAgbG9jYWwgbl9vaz0wCiAgICBmb3IgZSBpbiAiJHtESVNDW0BdfSI7IGRvCiAgICAgICAgcmVhZCAtciBwb3J0YWwgaXFuIDw8PCIkZSIKICAgICAgICBpZiBbWyAiICR7c2VsWypdfSAiICE9ICoiICRlICIqIF1dOyB0aGVuCiAgICAgICAgICAgIGlmIGdyZXAgLXF4RiAiJHBvcnRhbCAkaXFuIiA8PDwiJGFjdGl2ZSI7IHRoZW4gaW5mbyAiTm9uIHNlbGV6aW9uYXRvIG1hIGNvbm5lc3NvLCBsbyBsYXNjaW86ICRpcW4gQCAkcG9ydGFsIgogICAgICAgICAgICBlbHNlIHJ1bl9xdWlldCBpc2NzaWFkbSAtbSBub2RlIC1UICIkaXFuIiAtcCAiJHBvcnRhbCIgLW8gZGVsZXRlICYmIGluZm8gIlJlY29yZCBub24gdXNhdG8gZWxpbWluYXRvOiAkaXFuIEAgJHBvcnRhbCI7IGZpCiAgICAgICAgICAgIGNvbnRpbnVlCiAgICAgICAgZmkKICAgICAgICBpbmZvICJUYXJnZXQgJGlxbiBAICRwb3J0YWwiCiAgICAgICAgcnVuIGlzY3NpYWRtIC1tIG5vZGUgLVQgIiRpcW4iIC1wICIkcG9ydGFsIiAtbyB1cGRhdGUgLW4gbm9kZS5zdGFydHVwIC12IGF1dG9tYXRpYyB8fCBjb250aW51ZQogICAgICAgIHJ1biBpc2NzaWFkbSAtbSBub2RlIC1UICIkaXFuIiAtcCAiJHBvcnRhbCIgLW8gdXBkYXRlIC1uICdub2RlLmNvbm5bMF0uc3RhcnR1cCcgLXYgYXV0b21hdGljCiAgICAgICAgaWYgW1sgLW4gJENGR19DSEFQX1VTRVIgXV07IHRoZW4KICAgICAgICAgICAgcnVuIGlzY3NpYWRtIC1tIG5vZGUgLVQgIiRpcW4iIC1wICIkcG9ydGFsIiAtbyB1cGRhdGUgLW4gbm9kZS5zZXNzaW9uLmF1dGguYXV0aG1ldGhvZCAtdiBDSEFQCiAgICAgICAgICAgIHJ1biBpc2NzaWFkbSAtbSBub2RlIC1UICIkaXFuIiAtcCAiJHBvcnRhbCIgLW8gdXBkYXRlIC1uIG5vZGUuc2Vzc2lvbi5hdXRoLnVzZXJuYW1lIC12ICIkQ0ZHX0NIQVBfVVNFUiIKICAgICAgICAgICAgcnVuX3NlY3JldCAiaXNjc2lhZG0gLi4uIG5vZGUuc2Vzc2lvbi5hdXRoLnBhc3N3b3JkID0gKG5hc2Nvc3RhKSIgaXNjc2lhZG0gLW0gbm9kZSAtVCAiJGlxbiIgLXAgIiRwb3J0YWwiIC1vIHVwZGF0ZSAtbiBub2RlLnNlc3Npb24uYXV0aC5wYXNzd29yZCAtdiAiJENGR19DSEFQX1BBU1NXT1JEIgogICAgICAgIGZpCiAgICAgICAgaWYgZ3JlcCAtcXhGICIkcG9ydGFsICRpcW4iIDw8PCIkYWN0aXZlIjsgdGhlbiBvayAiR2lhJyBjb25uZXNzbzogJGlxbiBAICRwb3J0YWwiOyBuX29rPSQoKG5fb2sgKyAxKSk7IGNvbnRpbnVlOyBmaQogICAgICAgIGlmICgoIERSWV9SVU4gKSk7IHRoZW4gc2ltICJpc2NzaWFkbSAtbSBub2RlIC1UICRpcW4gLXAgJHBvcnRhbCAtLWxvZ2luIjsgbl9vaz0kKChuX29rICsgMSkpOyBjb250aW51ZTsgZmkKICAgICAgICBsb2NhbCBvdXQgcmMKICAgICAgICBvdXQ9JChpc2NzaWFkbSAtbSBub2RlIC1UICIkaXFuIiAtcCAiJHBvcnRhbCIgLS1sb2dpbiAyPiYxKTsgcmM9JD8KICAgICAgICBpZiAoKCByYyA9PSAwIHx8IHJjID09IDE1ICkpOyB0aGVuIG9rICJMb2dpbjogJGlxbiBAICRwb3J0YWwiOyBuX29rPSQoKG5fb2sgKyAxKSkKICAgICAgICBlbHNlIGVyciAiTG9naW4gbm9uIHJpdXNjaXRvIHN1ICRpcW4gQCAkcG9ydGFsOiAkKHRhaWwgLW4gMSA8PDwiJG91dCIpIjsgZmkKICAgIGRvbmUKICAgIHJ1bl9xdWlldCBpc2NzaWFkbSAtbSBzZXNzaW9uIC0tcmVzY2FuCiAgICAoKCBEUllfUlVOICkpIHx8IHsgdWRldmFkbSBzZXR0bGUgMj4vZGV2L251bGw7IHNsZWVwIDI7IH0KICAgICgoIG5fb2sgKSkgfHwgeyBlcnIgIk5lc3N1biBsb2dpbiByaXVzY2l0byI7IHJldHVybiAxOyB9CiAgICBvayAiU2Vzc2lvbmkgYXR0aXZlOiAkKHNlc3Npb25fY291bnQpIgogICAgKCggRFJZX1JVTiApKSB8fCBzaG93IGlzY3NpYWRtIC1tIHNlc3Npb24KICAgIGxvY2FsIG1wZDsgbXBkPSQoZGV0ZWN0X211bHRpX3BhdGhzKQogICAgKCggbXBkID4gMCApKSAmJiBpbmZvICJSaWxldmF0ZSAkbXBkIExVTiB2aXNpYmlsaSBzdSBwaXUnIHBlcmNvcnNpOiBzZXJ2ZSBpbCBtdWx0aXBhdGgiCiAgICByZXR1cm4gMAp9CgpzdGVwX211bHRpcGF0aCgpIHsKICAgIHN0ZXAgIk11bHRpcGF0aCIKICAgIGxvY2FsIHdhbnQ9JENGR19NVUxUSVBBVEggbnBhdGhzCiAgICBpZiBbWyAkd2FudCA9PSBhdXRvIF1dOyB0aGVuCiAgICAgICAgbnBhdGhzPSQoZGV0ZWN0X211bHRpX3BhdGhzKQogICAgICAgIGlmICgoIG5wYXRocyA+IDAgKSkgfHwgW1sgJCh3YyAtdyA8PDwiJChub3JtX2xpc3QgIiRDRkdfSVNDU0lfUE9SVEFMUyIpIikgLWd0IDEgXV07IHRoZW4gd2FudD15ZXM7IGVsc2Ugd2FudD1ubzsgZmkKICAgICAgICBpbmZvICJNdWx0aXBhdGggYXV0b21hdGljbzogJHdhbnQgKExVTiBjb24gcGl1JyBwZXJjb3JzaTogJG5wYXRocykiCiAgICBmaQogICAgaWYgISBpc195ZXMgIiR3YW50IjsgdGhlbiBpbmZvICJNdWx0aXBhdGggbm9uIHJpY2hpZXN0bzogc2FsdG8iOyByZXR1cm4gMDsgZmkKICAgIGVuc3VyZV9wa2dzIG11bHRpcGF0aC10b29scyB8fCByZXR1cm4gMQogICAgaWYgKCggISBEUllfUlVOICkpOyB0aGVuIG1rZGlyIC1wICIkU1RBVEVfRElSIjsgcHJpbnRmICclcycgIiRDRkdfTVVMVElQQVRIX1BST0ZJTEUiID4iJFNUQVRFX01QUFJPRklMRSI7IGZpCiAgICBpZiBbWyAtZiAvZXRjL211bHRpcGF0aC5jb25mIF1dICYmICEgZ3JlcCAtcUYgIiRNUF9NQVJLIiAvZXRjL211bHRpcGF0aC5jb25mOyB0aGVuIGluZm8gIi9ldGMvbXVsdGlwYXRoLmNvbmYgZXNpc3RlbnRlIG5vbiBnZW5lcmF0byBkYWwgdG9vbDogdmllbmUgc2FsdmF0byB1biBiYWNrdXAiOyBmaQogICAgd3JpdGVfZmlsZSAvZXRjL211bHRpcGF0aC5jb25mIDA2NDQgIiQobXVsdGlwYXRoX2NvbmZfY29udGVudCAiJENGR19NVUxUSVBBVEhfUFJPRklMRSIpIiB8fCByZXR1cm4gMQogICAgcnVuX3F1aWV0IHN5c3RlbWN0bCBlbmFibGUgbXVsdGlwYXRoZC5zZXJ2aWNlCiAgICBydW4gc3lzdGVtY3RsIHJlc3RhcnQgbXVsdGlwYXRoZCB8fCByZXR1cm4gMQogICAgKCggRFJZX1JVTiApKSAmJiByZXR1cm4gMAogICAgc2xlZXAgMzsgbXVsdGlwYXRoIC1yID4vZGV2L251bGwgMj4mMTsgdWRldmFkbSBzZXR0bGUgMj4vZGV2L251bGwKICAgIG11bHRpcGF0aF9jaGVja19jb25mCiAgICBsb2NhbCBtYXBzOyBtYXBzPSQobXVsdGlwYXRoIC1sIDI+L2Rldi9udWxsIHwgZ3JlcCAtYyAnZG0tJykKICAgIGlmICgoIG1hcHMgPiAwICkpOyB0aGVuIG9rICJEaXNwb3NpdGl2aSBtdWx0aXBhdGg6ICRtYXBzIjsgc2hvdyBtdWx0aXBhdGggLWxsCiAgICBlbHNlIHdhcm4gIk5lc3N1biBkaXNwb3NpdGl2byBtdWx0aXBhdGggY3JlYXRvOiBsZSBMVU4gaGFubm8gdW4gc29sbyBwZXJjb3JzbyBvIGlsIFdXSUQgbm9uIGNvaW5jaWRlIjsgZmkKfQoKIyBjb25maWd1cmVfbHVuIDxkaXNwb3NpdGl2b3x3d2lkPiA8bm9tZT4gPG1vdW50Pgpjb25maWd1cmVfbHVuKCkgewogICAgbG9jYWwgcT0kMSBuYW1lPSQyIG1wPSQzIHJlYyBkZXYgayB3d2lkIHNpemUgbW9kZWwgcGF0aHMgdHJhbiBzdGF0ZSBmc3R5cGUgbW50IGN1cgogICAgdmFsaWRfbmFtZSAiJG5hbWUiIHx8IHsgZXJyICJOb21lIExVTiBub24gdmFsaWRvOiAnJG5hbWUnIChsZXR0ZXJlLCBudW1lcmksIC4gXyAtLCBtYXggMzIpIjsgcmV0dXJuIDE7IH0KICAgIFtbIC1uICRtcCBdXSB8fCBtcD0kQ0ZHX01PVU5UX0JBU0UvJG5hbWUKICAgIHZhbGlkX3BhdGggIiRtcCIgfHwgeyBlcnIgIlB1bnRvIGRpIG1vdW50IG5vbiB2YWxpZG86ICRtcCI7IHJldHVybiAxOyB9CiAgICBzY2FuX2x1bnMKICAgIHJlYz0kKGZpbmRfbHVuICIkcSIpIHx8IHsgZXJyICIkcSBub24gdHJvdmF0byB0cmEgaSBkaXNjaGkgdXRpbGl6emFiaWxpIChpIGRpc2NoaSBkaSBzaXN0ZW1hIHNvbm8gZXNjbHVzaSkiOyByZXR1cm4gMTsgfQogICAgSUZTPSd8JyByZWFkIC1yIGRldiBrIHd3aWQgc2l6ZSBtb2RlbCBwYXRocyB0cmFuIHN0YXRlIGZzdHlwZSBtbnQgY3VyIDw8PCIkcmVjIgogICAgY2FzZSAkc3RhdGUgaW4KICAgICAgICBjb25maWd1cmF0bykKICAgICAgICAgICAgaWYgW1sgJGN1ciA9PSAiJG5hbWUiIF1dOyB0aGVuIG9rICJMVU4gJG5hbWUgZ2lhJyBjb25maWd1cmF0YSAoJGRldikiOyBhcHBseV9yZXBvX3Blcm1zICIkKHN0YXRlX2xvb2t1cCAxICIkbmFtZSIgfCBjdXQgLWQnfCcgLWY0KSI7IHJldHVybiAwOyBmaQogICAgICAgICAgICBlcnIgIiRkZXYgZScgZ2lhJyBpbCByZXBvc2l0b3J5ICRjdXIiOyByZXR1cm4gMSA7OwogICAgICAgIGluX3VzbykKICAgICAgICAgICAgW1sgJG1udCAhPSAtIF1dICYmIHsgZXJyICIkZGV2IGUnIG1vbnRhdG8gc3UgJG1udDogbm9uIGxvIHRvY2NvIjsgcmV0dXJuIDE7IH0KICAgICAgICAgICAgY29tcGdlbiAtRyAiL3N5cy9ibG9jay8kay9ob2xkZXJzLyoiID4vZGV2L251bGwgJiYgW1sgJGsgIT0gZG0tKiBdXSAmJiB7IGVyciAiJGRldiBlJyBpbiB1c28gKExWTS9SQUlEL211bHRpcGF0aCk6IG5vbiBsbyB0b2NjbyI7IHJldHVybiAxOyB9CiAgICAgICAgICAgIGlzX3llcyAiJENGR19GT1JDRV9GT1JNQVQiIHx8IHsgZXJyICIkZGV2IGNvbnRpZW5lIGRhdGkgbyBwYXJ0aXppb25pICgkZnN0eXBlKTogcGVyIGNhbmNlbGxhcmxvIEZPUkNFX0ZPUk1BVD15ZXMiOyByZXR1cm4gMTsgfQogICAgICAgICAgICB3YXJuICJGT1JDRV9GT1JNQVQ6IGlsIGNvbnRlbnV0byBkaSAkZGV2ICgkZnN0eXBlKSB2aWVuZSBjYW5jZWxsYXRvIiA7OwogICAgZXNhYwogICAgW1sgLW4gJChzdGF0ZV9sb29rdXAgMSAiJG5hbWUiKSBdXSAmJiB7IGVyciAiRXNpc3RlIGdpYScgdW4gcmVwb3NpdG9yeSBjb24gbm9tZSAkbmFtZSI7IHJldHVybiAxOyB9CiAgICBtb3VudHBvaW50IC1xICIkbXAiIDI+L2Rldi9udWxsICYmIHsgZXJyICIkbXAgZScgZ2lhJyB1biBwdW50byBkaSBtb3VudCI7IHJldHVybiAxOyB9CiAgICBbWyAtZCAkbXAgJiYgLW4gJChscyAtQSAiJG1wIiAyPi9kZXYvbnVsbCkgXV0gJiYgeyBlcnIgIiRtcCBub24gZScgdnVvdGEiOyByZXR1cm4gMTsgfQogICAgYXdrIC12IG09IiRtcCIgJyQwICF+IC9eW1s6c3BhY2U6XV0qIy8gJiYgJDI9PW0ge2Y9MX0gRU5Ee2V4aXQgIWZ9JyAvZXRjL2ZzdGFiICYmIHsgZXJyICIkbXAgZScgZ2lhJyBpbiAvZXRjL2ZzdGFiIjsgcmV0dXJuIDE7IH0KCiAgICBzdGVwICJMVU4gJGRldiAtPiAkbmFtZSAoJChoc2l6ZSAiJHNpemUiKSwgJHBhdGhzIHBlcmNvcnNpLCAkdHJhbikgc3UgJG1wIgogICAgbG9jYWwgdGFyZ2V0PSRkZXYgcGFydCB1dWlkIG9wdHM9ImRlZmF1bHRzLG5vZmFpbCIKICAgIGlmIFtbICRrID09IGRtLSogXV0gJiYgaXNfeWVzICIkQ0ZHX01VTFRJUEFUSF9BTElBUyIgJiYgW1sgJHtkZXYjIyovfSAhPSAiJG5hbWUiIF1dICYmIFtbICR3d2lkICE9IC0gXV07IHRoZW4KICAgICAgICBzZXRfbXBhdGhfYWxpYXMgIiR3d2lkIiAiJG5hbWUiIHx8IHJldHVybiAxCiAgICAgICAgKCggRFJZX1JVTiApKSB8fCB0YXJnZXQ9L2Rldi9tYXBwZXIvJG5hbWUKICAgIGZpCiAgICBbWyAkdHJhbiA9PSBpc2NzaSBdXSAmJiBvcHRzPSJkZWZhdWx0cyxfbmV0ZGV2LG5vZmFpbCIKICAgIHJ1biB3aXBlZnMgLWEgIiR0YXJnZXQiIHx8IHJldHVybiAxCiAgICBwYXJ0PSR0YXJnZXQKICAgIGlmIGlzX3llcyAiJENGR19QQVJUSVRJT04iOyB0aGVuCiAgICAgICAgcnVuIHBhcnRlZCAtcyAiJHRhcmdldCIgbWtsYWJlbCBncHQgbWtwYXJ0ICIkbmFtZSIgeGZzIDAlIDEwMCUgfHwgcmV0dXJuIDEKICAgICAgICBpZiAoKCBEUllfUlVOICkpOyB0aGVuIHBhcnQ9IiR0YXJnZXQgKHBhcnRpemlvbmUgMSkiCiAgICAgICAgZWxzZQogICAgICAgICAgICB1ZGV2YWRtIHNldHRsZSAyPi9kZXYvbnVsbAogICAgICAgICAgICBbWyAkayA9PSBkbS0qIF1dICYmIHsga3BhcnR4IC11ICIkdGFyZ2V0IiA+L2Rldi9udWxsIDI+JjE7IHVkZXZhZG0gc2V0dGxlIDI+L2Rldi9udWxsOyB9CiAgICAgICAgICAgIHBhcnQ9JChmaW5kX3BhcnRpdGlvbiAiJHRhcmdldCIpIHx8IHsgZXJyICJQYXJ0aXppb25lIGRpICR0YXJnZXQgbm9uIHRyb3ZhdGEiOyByZXR1cm4gMTsgfQogICAgICAgICAgICBpbmZvICJQYXJ0aXppb25lOiAkcGFydCIKICAgICAgICBmaQogICAgZmkKICAgIHJ1biBta2ZzLnhmcyAtZiAtYiBzaXplPTQwOTYgLW0gcmVmbGluaz0xLGNyYz0xIC1MICIke25hbWU6MDoxMn0iICIkcGFydCIgfHwgcmV0dXJuIDEKICAgIGlmICgoIERSWV9SVU4gKSk7IHRoZW4gdXVpZD0iPFVVSUQ+IgogICAgZWxzZQogICAgICAgIHVkZXZhZG0gc2V0dGxlIDI+L2Rldi9udWxsCiAgICAgICAgdXVpZD0kKGJsa2lkIC1zIFVVSUQgLW8gdmFsdWUgIiRwYXJ0IiAyPi9kZXYvbnVsbCkKICAgICAgICBbWyAtbiAkdXVpZCBdXSB8fCB7IGVyciAiVVVJRCBkaSAkcGFydCBub24gbGV0dG8iOyByZXR1cm4gMTsgfQogICAgICAgIG9rICJYRlMgY3JlYXRvIChyZWZsaW5rLCBjcmMsIGJsb2NjaGkgNEspLCBVVUlEICR1dWlkIgogICAgZmkKICAgIFtbIC1kICRtcCBdXSB8fCBydW4gbWtkaXIgLXAgIiRtcCIgfHwgcmV0dXJuIDEKICAgIHByb3RlY3RfbW91bnRwb2ludCAiJG1wIgogICAgbG9jYWwgbGluZT0iVVVJRD0kdXVpZCAkbXAgeGZzICRvcHRzIDAgMCIKICAgIGlmICgoIERSWV9SVU4gKSk7IHRoZW4gc2ltICJBZ2dpdW5nZXJlaSBhIC9ldGMvZnN0YWI6ICRsaW5lIgogICAgZWxpZiAhIGdyZXAgLXEgIlVVSUQ9JHV1aWQiIC9ldGMvZnN0YWI7IHRoZW4KICAgICAgICBiYWNrdXBfZmlsZSAvZXRjL2ZzdGFiCiAgICAgICAgcHJpbnRmICcjIHZyZXBvLXNldHVwOiBMVU4gJXMgKHd3aWQgJXMpXG4lc1xuJyAiJG5hbWUiICIkd3dpZCIgIiRsaW5lIiA+Pi9ldGMvZnN0YWIgfHwgeyBlcnIgIlNjcml0dHVyYSBkaSAvZXRjL2ZzdGFiIG5vbiByaXVzY2l0YSI7IHJldHVybiAxOyB9CiAgICAgICAgb2sgImZzdGFiOiAkbGluZSIKICAgICAgICBmaW5kbW50IC0tdmVyaWZ5IC0tdGFiLWZpbGUgL2V0Yy9mc3RhYiA+L2Rldi9udWxsIDI+JjEgfHwgd2FybiAiZmluZG1udCAtLXZlcmlmeSBzZWduYWxhIGF2dmlzaSBzdSAvZXRjL2ZzdGFiOiBjb250cm9sbGFyZSIKICAgIGZpCiAgICBydW5fcXVpZXQgc3lzdGVtY3RsIGRhZW1vbi1yZWxvYWQKICAgIHJ1biBtb3VudCAiJG1wIiB8fCByZXR1cm4gMQogICAgaWYgKCggISBEUllfUlVOICkpOyB0aGVuCiAgICAgICAgbW91bnRwb2ludCAtcSAiJG1wIiB8fCB7IGVyciAiJG1wIG5vbiByaXN1bHRhIG1vbnRhdG8iOyByZXR1cm4gMTsgfQogICAgICAgIGxvY2FsIHhpOyB4aT0kKHhmc19pbmZvICIkbXAiIDI+L2Rldi9udWxsKQogICAgICAgIGdyZXAgLXEgJ3JlZmxpbms9MScgPDw8IiR4aSIgJiYgb2sgInJlZmxpbmsgYXR0aXZvIChGYXN0IENsb25lKSIgfHwgd2FybiAicmVmbGluayBOT04gYXR0aXZvIHN1ICRtcCIKICAgICAgICBzdGF0ZV9hZGRfcmVwbyAiJG5hbWUiICIkd3dpZCIgIiR1dWlkIiAiJG1wIgogICAgZmkKICAgIGFwcGx5X3JlcG9fcGVybXMgIiRtcCIKICAgIG9rICJSZXBvc2l0b3J5ICRuYW1lIHByb250byBzdSAkbXAkKCAoKERSWV9SVU4pKSB8fCBwcmludGYgIiAoJXMpIiAiJChkZiAtaCAtLW91dHB1dD1zaXplICIkbXAiIDI+L2Rldi9udWxsIHwgdGFpbCAtbiAxIHwgeGFyZ3MpIikiCn0KCiMgdHV0dGUgbGUgTFVOIGxpYmVyZSAobW9kYWxpdGEnIG5vbiBpbnRlcmF0dGl2YTogc2VydmUgLS15ZXMpCnN0ZXBfbHVuc19hdXRvKCkgewogICAgc3RlcCAiUHJlcGFyYXppb25lIGRlbGxlIExVTiBsaWJlcmUiCiAgICBzY2FuX2x1bnMKICAgIGxvY2FsIHIgZCBrIHcgc3QgbiByYz0wIGFueT0wCiAgICBSRVNFUlZFRF9OQU1FUz0iIgogICAgZm9yIHIgaW4gIiR7TFVOU1tAXX0iOyBkbwogICAgICAgIElGUz0nfCcgcmVhZCAtciBkIGsgdyBfIF8gXyBfIHN0IF8gPDw8IiRyIgogICAgICAgIFtbICRzdCA9PSBsaWJlcm8gXV0gfHwgeyBpbmZvICJTYWx0byAkKGx1bl9sYWJlbCAiJHIiKSI7IGNvbnRpbnVlOyB9CiAgICAgICAgbj0kKGNvbmZpZ3VyZWRfbmFtZV9mb3IgIiR3IiAiJGsiKSB8fCBuPSQoc3VnZ2VzdF9uYW1lKQogICAgICAgIFJFU0VSVkVEX05BTUVTKz0iICRuIgogICAgICAgIGFueT0xCiAgICAgICAgY29uZmlndXJlX2x1biAiJGQiICIkbiIgIiRDRkdfTU9VTlRfQkFTRS8kbiIgfHwgcmM9MQogICAgZG9uZQogICAgKCggYW55ICkpIHx8IHdhcm4gIk5lc3N1bmEgTFVOIGxpYmVyYSB0cm92YXRhIgogICAgcmV0dXJuICRyYwp9CgpzdGVwX3VzZXIoKSB7CiAgICBzdGVwICJVdGVudGUgVmVlYW0gZSBwZXJtZXNzaSIKICAgIGxvY2FsIHU9JENGR19WRUVBTV9VU0VSIHB3PSRDRkdfVkVFQU1fUEFTU1dPUkQgZ2VuPTAgY3JlYXRlZD0wIG1wCiAgICB2YWxpZF91c2VyICIkdSIgfHwgeyBlcnIgIk5vbWUgdXRlbnRlIG5vbiB2YWxpZG86ICR1IjsgcmV0dXJuIDE7IH0KICAgIGlmIGlkICIkdSIgPi9kZXYvbnVsbCAyPiYxOyB0aGVuIGluZm8gIlV0ZW50ZSAkdSBlc2lzdGVudGUiCiAgICBlbHNlIHJ1biB1c2VyYWRkIC1tIC1zIC9iaW4vYmFzaCAiJHUiIHx8IHJldHVybiAxOyBjcmVhdGVkPTE7IGRvbmVfb2sgIlV0ZW50ZSAkdSBjcmVhdG8iOyBmaQogICAgaWYgW1sgLXogJHB3IF1dICYmIHsgKCggY3JlYXRlZCApKSB8fCAhIHVzZXJfaGFzX3Bhc3N3b3JkICIkdSI7IH07IHRoZW4gcHc9JChnZW5fcGFzc3dvcmQpOyBnZW49MTsgZmkKICAgIEdFTl9QQVNTV09SRD0iIgogICAgaWYgW1sgLW4gJHB3IF1dOyB0aGVuCiAgICAgICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbiBzaW0gIkltcG9zdGVyZWkgbGEgcGFzc3dvcmQgZGkgJHUiCiAgICAgICAgZWxzZSBwcmludGYgJyVzOiVzXG4nICIkdSIgIiRwdyIgfCBjaHBhc3N3ZCB8fCB7IGVyciAiUGFzc3dvcmQgZGkgJHUgbm9uIGltcG9zdGF0YSI7IHJldHVybiAxOyB9OyBwYXNzd2QgLXUgIiR1IiA+L2Rldi9udWxsIDI+JjE7IG9rICJQYXNzd29yZCBkaSAkdSBpbXBvc3RhdGEiOyBmaQogICAgZWxzZSBpbmZvICJQYXNzd29yZCBkaSAkdSBpbnZhcmlhdGEiOyBmaQogICAgcnVuIHVzZXJtb2QgLWFHIHN1ZG8gIiR1IiAmJiBkb25lX29rICIkdSBuZWwgZ3J1cHBvIHN1ZG8gKHRlbXBvcmFuZW86IGxvIHRvZ2xpZSBsYSBibGluZGF0dXJhKSIKICAgIHdoaWxlIHJlYWQgLXIgbXA7IGRvIFtbIC1uICRtcCAmJiAtZCAkbXAgXV0gJiYgYXBwbHlfcmVwb19wZXJtcyAiJG1wIjsgZG9uZSA8IDwocmVwb19tb3VudHMpCiAgICBpZiAoKCBnZW4gJiYgISBEUllfUlVOICkpOyB0aGVuCiAgICAgICAgR0VOX1BBU1NXT1JEPSRwdwogICAgICAgIG9rICJQQVNTV09SRCBHRU5FUkFUQSBwZXIgJHU6ICRwdyIKICAgICAgICBpbmZvICJTZXJ2ZSBzb2xvIHBlciBhZ2dpdW5nZXJlIGlsIHNlcnZlciBpbiBWQlIgKGNyZWRlbnppYWxpIHNpbmdsZS11c2UpOyBsYSBibGluZGF0dXJhIGxhIGJsb2NjYS4iCiAgICBmaQogICAgd2hpbGUgSUZTPSByZWFkIC1yIGw7IGRvIGluZm8gIiRsIjsgZG9uZSA8PDwiJCh2ZWVhbV9oaW50KSIKfQoKdmVlYW1fcHJlc2VudCgpIHsgW1sgLWQgL29wdC92ZWVhbSBdXSB8fCBzeXN0ZW1jdGwgbGlzdC11bml0LWZpbGVzIDI+L2Rldi9udWxsIHwgZ3JlcCAtcWkgJ152ZWVhbSc7IH0KCnN0ZXBfbG9ja2Rvd24oKSB7CiAgICBzdGVwICJCbGluZGF0dXJhIChkb3BvIGwnYWdnaXVudGEgZGVsIHJlcG9zaXRvcnkgaW4gVmVlYW0pIgogICAgbG9jYWwgdT0kQ0ZHX1ZFRUFNX1VTRVIgZgogICAgaWYgISB2ZWVhbV9wcmVzZW50OyB0aGVuCiAgICAgICAgaWYgaXNfeWVzICIkQ0ZHX0xPQ0tET1dOX0ZPUkNFIjsgdGhlbiB3YXJuICJDb21wb25lbnRpIFZlZWFtIG5vbiB0cm92YXRpOiBwcm9jZWRvIHBlcmNoZScgTE9DS0RPV05fRk9SQ0U9eWVzIgogICAgICAgIGVsaWYgKCggSU5URVJBQ1RJVkUgKSk7IHRoZW4gbm95ZXMgIkJsaW5kYXR1cmEiICJOb24gdHJvdm8gaSBjb21wb25lbnRpIFZlZWFtICgvb3B0L3ZlZWFtKTogaWwgc2VydmVyIG5vbiBzZW1icmEgYW5jb3JhIGFnZ2l1bnRvIGEgVkJSLlxuXG5Eb3BvIGxhIGJsaW5kYXR1cmEgU1NIIGUnIHNwZW50byBlIGwndXRlbnRlIG5vbiBoYSBwaXUnIHN1ZG8uXG5cblByb2NlZGVyZSBjb211bnF1ZT8iIHx8IHJldHVybiAxCiAgICAgICAgZWxzZSBlcnIgIkNvbXBvbmVudGkgVmVlYW0gbm9uIHRyb3ZhdGk6IGFnZ2l1bmdlcmUgcHJpbWEgaWwgc2VydmVyIGluIFZCUiAobyBMT0NLRE9XTl9GT1JDRT15ZXMpIjsgcmV0dXJuIDE7IGZpCiAgICBlbHNlIG9rICJDb21wb25lbnRpIFZlZWFtIHByZXNlbnRpIjsgZmkKICAgIGlmIGlkICIkdSIgPi9kZXYvbnVsbCAyPiYxOyB0aGVuCiAgICAgICAgaWYgdXNlcl9pbl9zdWRvICIkdSI7IHRoZW4gcnVuIGdwYXNzd2QgLWQgIiR1IiBzdWRvICYmIGRvbmVfb2sgIiR1IHJpbW9zc28gZGFsIGdydXBwbyBzdWRvIjsgZWxzZSBpbmZvICIkdSBub24gZScgbmVsIGdydXBwbyBzdWRvIjsgZmkKICAgICAgICBpZiAoKCAhIERSWV9SVU4gKSkgJiYgc3VkbyAtbCAtVSAiJHUiIDI+L2Rldi9udWxsIHwgZ3JlcCAtcSAnbWF5IHJ1bic7IHRoZW4gd2FybiAiJHUgaGEgYW5jb3JhIHJlZ29sZSBzdWRvIChjb250cm9sbGFyZSAvZXRjL3N1ZG9lcnMgZSAvZXRjL3N1ZG9lcnMuZCkiOyBmaQogICAgICAgIGlmIGlzX3llcyAiJENGR19MT0NLX1ZFRUFNX1BBU1NXT1JEIjsgdGhlbiBydW4gcGFzc3dkIC1sICIkdSIgJiYgZG9uZV9vayAiUGFzc3dvcmQgZGkgJHUgYmxvY2NhdGEgKFZlZWFtIHVzYSBpIGNlcnRpZmljYXRpLCBub24gbGEgcGFzc3dvcmQpIjsgZmkKICAgIGVsc2Ugd2FybiAiVXRlbnRlICR1IG5vbiB0cm92YXRvIjsgZmkKICAgIGlmIFtbIC1mICRTVURPRVJTX0ZJTEUgXV07IHRoZW4gcnVuIHJtIC1mICIkU1VET0VSU19GSUxFIiAmJiBkb25lX29rICJSaW1vc3NhIGxhIHJlZ29sYSBzdWRvIGRlbCB0b29sICgkU1VET0VSU19GSUxFKSI7IGZpCiAgICBmb3IgZiBpbiAvcm9vdC8uc3NoL2F1dGhvcml6ZWRfa2V5cyAvaG9tZS8qLy5zc2gvYXV0aG9yaXplZF9rZXlzOyBkbwogICAgICAgIFtbIC1mICRmIF1dICYmIGdyZXAgLXEgIiAkS0VZX0NPTU1FTlRcJCIgIiRmIiB8fCBjb250aW51ZQogICAgICAgIHJ1biBzZWQgLWkgIi8gJEtFWV9DT01NRU5UXCQvZCIgIiRmIiAmJiBkb25lX29rICJSaW1vc3NhIGxhIGNoaWF2ZSBTU0ggZGVsIHRvb2wgZGEgJGYiCiAgICBkb25lCiAgICBpZiBpc195ZXMgIiRDRkdfU1NIX0RJU0FCTEUiOyB0aGVuCiAgICAgICAgb2sgIkRpc2F0dGl2byBTU0ggKHJpYXR0aXZhYmlsZSBzb2xvIGRhIGNvbnNvbGU6IHN1ZG8gJElOU1RBTExfUEFUSCB1bmxvY2spIgogICAgICAgIHJ1bl9xdWlldCBzeXN0ZW1jdGwgZGlzYWJsZSAtLW5vdyBzc2guc29ja2V0CiAgICAgICAgcnVuX3F1aWV0IHN5c3RlbWN0bCBkaXNhYmxlIC0tbm93IHNzaC5zZXJ2aWNlIHx8IHJ1bl9xdWlldCBzeXN0ZW1jdGwgZGlzYWJsZSAtLW5vdyBzc2hkLnNlcnZpY2UKICAgICAgICBpZiAoKCAhIERSWV9SVU4gKSkgJiYgc3lzdGVtY3RsIGlzLWVuYWJsZWQgLXEgc3NoLnNlcnZpY2UgMj4vZGV2L251bGw7IHRoZW4gd2FybiAic3NoLnNlcnZpY2UgcmlzdWx0YSBhbmNvcmEgYWJpbGl0YXRvIjsgZmkKICAgIGVsc2UgaW5mbyAiU1NIIGxhc2NpYXRvIGF0dGl2byAoU1NIX0RJU0FCTEU9bm8pIjsgZmkKICAgIG9rICJCbGluZGF0dXJhIGNvbXBsZXRhdGEiCn0KCnN0ZXBfdW5sb2NrKCkgewogICAgc3RlcCAiUmlhcGVydHVyYSB0ZW1wb3JhbmVhIChhZ2dpb3JuYW1lbnRvIGNvbXBvbmVudGkgVmVlYW0pIgogICAgKCggSU5URVJBQ1RJVkUgKSkgfHwgeyBlcnIgIkxhIHJpYXBlcnR1cmEgc2kgZmEgc29sbyBkYSBjb25zb2xlLCBpbiBtb2RvIGludGVyYXR0aXZvIjsgcmV0dXJuIDE7IH0KICAgIGxvY2FsIHU9JENGR19WRUVBTV9VU0VSIHB3CiAgICBpZCAiJHUiID4vZGV2L251bGwgMj4mMSB8fCB7IGVyciAiVXRlbnRlICR1IG5vbiB0cm92YXRvIjsgcmV0dXJuIDE7IH0KICAgIHB3PSQoYXNrcHcgIlBhc3N3b3JkIHRlbXBvcmFuZWEiICJOdW92YSBwYXNzd29yZCBwZXIgJHUgKHZ1b3RvID0gZ2VuZXJhdGEpIikgfHwgcmV0dXJuIDEKICAgIFtbIC16ICRwdyBdXSAmJiBwdz0kKGdlbl9wYXNzd29yZCkKICAgIGlmICgoIERSWV9SVU4gKSk7IHRoZW4gc2ltICJJbXBvc3RlcmVpIGxhIHBhc3N3b3JkIGRpICR1IgogICAgZWxzZSBwcmludGYgJyVzOiVzXG4nICIkdSIgIiRwdyIgfCBjaHBhc3N3ZCAmJiBwYXNzd2QgLXUgIiR1IiA+L2Rldi9udWxsIDI+JjE7IGZpCiAgICBydW4gdXNlcm1vZCAtYUcgc3VkbyAiJHUiCiAgICBydW5fcXVpZXQgc3lzdGVtY3RsIGVuYWJsZSAtLW5vdyBzc2guc2VydmljZSB8fCBydW4gc3lzdGVtY3RsIGVuYWJsZSAtLW5vdyBzc2guc29ja2V0CiAgICBvayAiUmlhcGVydG86IFNTSCBhdHRpdm8sICR1IG5lbCBncnVwcG8gc3VkbywgcGFzc3dvcmQ6ICRwdyIKICAgIGluZm8gIkluIFZCUjogYWdnaW9ybmFyZSBpIGNvbXBvbmVudGkgY29uIGNyZWRlbnppYWxpIHNpbmdsZS11c2U7IHBvaSByaWVzZWd1aXJlOiBzdWRvICRJTlNUQUxMX1BBVEggbG9ja2Rvd24iCn0KCnN0ZXBfcmVtb3ZlX3RhcmdldHMoKSB7CiAgICBzdGVwICJEaXNjb25uZXNzaW9uZSB0YXJnZXQgaVNDU0kiCiAgICBsb2NhbCBzPSgpIGUgcG9ydGFsIGlxbiBjaG9zZW4gc2VsPSgpIHBhdHMgbW50cwogICAgd2hpbGUgcmVhZCAtciBwb3J0YWwgaXFuOyBkbyBbWyAtbiAkaXFuIF1dICYmIHMrPSgiJHBvcnRhbCAkaXFuIik7IGRvbmUgPCA8KGlzY3NpX3Nlc3Npb25zKQogICAgKCggJHsjc1tAXX0gKSkgfHwgeyBpbmZvICJOZXNzdW5hIHNlc3Npb25lIGlTQ1NJIGF0dGl2YSI7IHJldHVybiAwOyB9CiAgICBpZiAoKCBJTlRFUkFDVElWRSApKTsgdGhlbgogICAgICAgIGxvY2FsIGFyZ3M9KCkKICAgICAgICBmb3IgZSBpbiAiJHtzW0BdfSI7IGRvIGFyZ3MrPSgiJGUiICIiIE9GRik7IGRvbmUKICAgICAgICBjaG9zZW49JCh3dCAtLXRpdGxlICJEaXNjb25uZXR0aSB0YXJnZXQiIC0tc2VwYXJhdGUtb3V0cHV0IC0tY2hlY2tsaXN0ICJTZXNzaW9uaSBkYSBjaGl1ZGVyZSAobG9nb3V0IGVkIGVsaW1pbmF6aW9uZSBkZWwgbm9kbyk6IiAyMCAxMDAgMTAgIiR7YXJnc1tAXX0iKSB8fCByZXR1cm4gMQogICAgICAgIHdoaWxlIElGUz0gcmVhZCAtciBlOyBkbyBbWyAtbiAkZSBdXSAmJiBzZWwrPSgiJGUiKTsgZG9uZSA8PDwiJGNob3NlbiIKICAgIGVsc2UKICAgICAgICBwYXRzPSQobm9ybV9saXN0ICIke09QVF9UQVJHRVQ6LSRDRkdfUkVNT1ZFX1RBUkdFVFN9IikKICAgICAgICBbWyAtbiAkcGF0cyBdXSB8fCB7IGVyciAiSW5kaWNhcmUgaSB0YXJnZXQgZGEgZGlzY29ubmV0dGVyZSAoUkVNT1ZFX1RBUkdFVFMgbyAtLXRhcmdldCkiOyByZXR1cm4gMTsgfQogICAgICAgIGZvciBlIGluICIke3NbQF19IjsgZG8KICAgICAgICAgICAgcmVhZCAtciBwb3J0YWwgaXFuIDw8PCIkZSIKICAgICAgICAgICAgIyBzaGVsbGNoZWNrIGRpc2FibGU9U0MyMDUzCiAgICAgICAgICAgIGZvciBwIGluICRwYXRzOyBkbyBbWyAkaXFuID09ICRwIF1dICYmIHsgc2VsKz0oIiRlIik7IGJyZWFrOyB9OyBkb25lCiAgICAgICAgZG9uZQogICAgZmkKICAgICgoICR7I3NlbFtAXX0gKSkgfHwgeyB3YXJuICJOZXNzdW5hIHNlc3Npb25lIGNvcnJpc3BvbmRlIjsgcmV0dXJuIDA7IH0KICAgIGxvY2FsIHJjPTAgc2lkIGRldgogICAgZm9yIGUgaW4gIiR7c2VsW0BdfSI7IGRvCiAgICAgICAgcmVhZCAtciBwb3J0YWwgaXFuIDw8PCIkZSIKICAgICAgICBtbnRzPSIiCiAgICAgICAgZm9yIHNpZCBpbiAvc3lzL2NsYXNzL2lzY3NpX3Nlc3Npb24vc2Vzc2lvbio7IGRvCiAgICAgICAgICAgIFtbICQoY2F0ICIkc2lkL3RhcmdldG5hbWUiIDI+L2Rldi9udWxsKSA9PSAiJGlxbiIgXV0gfHwgY29udGludWUKICAgICAgICAgICAgZm9yIGRldiBpbiAiJHNpZCIvZGV2aWNlL3RhcmdldCovKi9ibG9jay8qOyBkbwogICAgICAgICAgICAgICAgW1sgLWUgJGRldiBdXSAmJiBtbnRzKz0kKGxzYmxrIC1ubHBvIE1PVU5UUE9JTlQgIi9kZXYvJHtkZXYjIyovfSIgMj4vZGV2L251bGwgfCBhd2sgJ05GJyB8IHRyICdcbicgJyAnKQogICAgICAgICAgICBkb25lCiAgICAgICAgZG9uZQogICAgICAgIGlmIFtbIC1uICQodHJpbSAiJG1udHMiKSBdXTsgdGhlbiBlcnIgIiRpcW4gaGEgZGlzY2hpIG1vbnRhdGkgKCRtbnRzKTogc21vbnRhcmxpIGUgdG9nbGllcmUgbGUgcmlnaGUgZGEgL2V0Yy9mc3RhYiBwcmltYSI7IHJjPTE7IGNvbnRpbnVlOyBmaQogICAgICAgIHJ1biBpc2NzaWFkbSAtbSBub2RlIC1UICIkaXFuIiAtcCAiJHBvcnRhbCIgLXUgJiYgZG9uZV9vayAiTG9nb3V0OiAkaXFuIEAgJHBvcnRhbCIKICAgICAgICBydW4gaXNjc2lhZG0gLW0gbm9kZSAtVCAiJGlxbiIgLXAgIiRwb3J0YWwiIC1vIGRlbGV0ZSAmJiBkb25lX29rICJOb2RvIGVsaW1pbmF0bzogJGlxbiBAICRwb3J0YWwiCiAgICAgICAgaWYgaXNfeWVzICIkQ0ZHX1JFTU9WRV9ESVNDT1ZFUlkiOyB0aGVuIHJ1bl9xdWlldCBpc2NzaWFkbSAtbSBkaXNjb3ZlcnlkYiAtdCBzZW5kdGFyZ2V0cyAtcCAiJHBvcnRhbCIgLW8gZGVsZXRlICYmIGluZm8gIkRpc2NvdmVyeSBlbGltaW5hdGE6ICRwb3J0YWwiOyBmaQogICAgZG9uZQogICAgcmV0dXJuICRyYwp9CgpzdGVwX2luc3RhbGxfYWNjZXNzKCkgewogICAgc3RlcCAiSW5zdGFsbGF6aW9uZSBkZWwgdG9vbCBlIGFjY2Vzc28gcGVyIGxhIEdVSSIKICAgIGxvY2FsIGFkbWluPSR7Q0ZHX0FETUlOX1VTRVI6LSR7U1VET19VU0VSOi19fSBzcmMKICAgIHNyYz0kKHJlYWRsaW5rIC1mICIkMCIpCiAgICBbWyAtbiAkYWRtaW4gJiYgJGFkbWluICE9IHJvb3QgXV0gfHwgeyBlcnIgIkVzZWd1aXJlIGNvbiBzdWRvIGRhbGwndXRlbnRlIGFtbWluaXN0cmF0b3JlIChTVURPX1VTRVIgbm9uIGRpc3BvbmliaWxlKSI7IHJldHVybiAxOyB9CiAgICB2YWxpZF91c2VyICIkYWRtaW4iIHx8IHsgZXJyICJVdGVudGUgYW1taW5pc3RyYXRvcmUgbm9uIHZhbGlkbzogJGFkbWluIjsgcmV0dXJuIDE7IH0KICAgIGlmIFtbICRzcmMgIT0gIiRJTlNUQUxMX1BBVEgiIF1dOyB0aGVuIHJ1biBpbnN0YWxsIC1vIHJvb3QgLWcgcm9vdCAtbSAwNzU1ICIkc3JjIiAiJElOU1RBTExfUEFUSCIgfHwgcmV0dXJuIDE7IG9rICJTY3JpcHQgaW5zdGFsbGF0byBpbiAkSU5TVEFMTF9QQVRIIjsgZmkKICAgIGxvY2FsIHJ1bGU9IiRhZG1pbiBBTEw9KHJvb3QpIE5PUEFTU1dEOiAkSU5TVEFMTF9QQVRIIgogICAgaWYgKCggRFJZX1JVTiApKTsgdGhlbiBzaW0gIlJlZ29sYSBzdWRvOiAkcnVsZSI7IHJldHVybiAwOyBmaQogICAgbG9jYWwgdG1wOyB0bXA9JChta3RlbXApCiAgICBwcmludGYgJyMgdnJlcG8tc2V0dXA6IGxhIEdVSSBlc2VndWUgc29sbyBxdWVzdG8gc2NyaXB0IHNlbnphIHBhc3N3b3JkLiBSaW1vc3NhIGRhbGxhIGJsaW5kYXR1cmEuXG4lc1xuJyAiJHJ1bGUiID4iJHRtcCIKICAgIGlmIHZpc3VkbyAtY2YgIiR0bXAiID4vZGV2L251bGwgMj4mMTsgdGhlbiBpbnN0YWxsIC1vIHJvb3QgLWcgcm9vdCAtbSAwNDQwICIkdG1wIiAiJFNVRE9FUlNfRklMRSIgJiYgb2sgIlJlZ29sYSBzdWRvOiAkcnVsZSIKICAgIGVsc2UgZXJyICJSZWdvbGEgc3VkbyBub24gdmFsaWRhLCBub24gaW5zdGFsbGF0YSI7IHJtIC1mICIkdG1wIjsgcmV0dXJuIDE7IGZpCiAgICBybSAtZiAiJHRtcCIKfQoKc3RlcF9zdGF0dXMoKSB7CiAgICBzdGVwICJTdGF0byBkZWwgc2VydmVyICQoaG9zdG5hbWUpIgogICAgbG9jYWwgaWQgdmVyIHByZXR0eSByIGQgayB3IHN6IG1vIHAgdCBzdCBmcyBtbnQgbm0gdT0kQ0ZHX1ZFRUFNX1VTRVIKICAgIElGUz0nfCcgcmVhZCAtciBpZCB2ZXIgcHJldHR5IDw8PCIkKG9zX2luZm8pIgogICAgaW5mbyAiU2lzdGVtYTogJHByZXR0eSwga2VybmVsICQodW5hbWUgLXIpLCBJUDogJChob3N0bmFtZSAtSSAyPi9kZXYvbnVsbCB8IHhhcmdzKSIKICAgIGluZm8gIk9yYTogJChkYXRlICcrJUYgJVQgJVonKSwgTlRQIHNpbmNyb25penphdG86ICQodGltZWRhdGVjdGwgc2hvdyAtcCBOVFBTeW5jaHJvbml6ZWQgLS12YWx1ZSAyPi9kZXYvbnVsbCkiCiAgICBpbmZvICJJbml0aWF0b3JOYW1lOiAkKHNlZCAtbiAncy9eSW5pdGlhdG9yTmFtZT0vL3AnIC9ldGMvaXNjc2kvaW5pdGlhdG9ybmFtZS5pc2NzaSAyPi9kZXYvbnVsbCkiCiAgICBpbmZvICJTZXNzaW9uaSBpU0NTSTogJChzZXNzaW9uX2NvdW50KSIKICAgIGlzY3NpX3Nlc3Npb25zIHwgd2hpbGUgcmVhZCAtciBwIHc7IGRvIFtbIC1uICR3IF1dICYmIGluZm8gIiAgJHcgQCAkcCI7IGRvbmUKICAgIGlmIHN5c3RlbWN0bCBpcy1hY3RpdmUgLXEgbXVsdGlwYXRoZCAyPi9kZXYvbnVsbDsgdGhlbiBpbmZvICJtdWx0aXBhdGhkIGF0dGl2bywgbWFwcGU6ICQobXVsdGlwYXRoIC1sIDI+L2Rldi9udWxsIHwgZ3JlcCAtYyAnZG0tJykiOyBlbHNlIGluZm8gIm11bHRpcGF0aGQgbm9uIGF0dGl2byI7IGZpCiAgICBzY2FuX2x1bnMKICAgIGluZm8gIkRpc2NoaSB1dGlsaXp6YWJpbGkgKGVzY2x1c2kgcXVlbGxpIGRpIHNpc3RlbWEpOiAkeyNMVU5TW0BdfSIKICAgIGZvciByIGluICIke0xVTlNbQF19IjsgZG8gaW5mbyAiICAkKGx1bl9sYWJlbCAiJHIiKSI7IGRvbmUKICAgIGlmIFtbIC1zICRTVEFURV9SRVBPUyBdXTsgdGhlbgogICAgICAgIHdoaWxlIElGUz0nfCcgcmVhZCAtciBubSB3IGQgbW50OyBkbwogICAgICAgICAgICBpZiBtb3VudHBvaW50IC1xICIkbW50IiAyPi9kZXYvbnVsbDsgdGhlbgogICAgICAgICAgICAgICAgbG9jYWwgb3duOyBvd249JChzdGF0IC1jICclVSAlYScgIiRtbnQiKQogICAgICAgICAgICAgICAgbG9jYWwgcmY7IHJmPSQoeGZzX2luZm8gIiRtbnQiIDI+L2Rldi9udWxsIHwgZ3JlcCAtbyAncmVmbGluaz1bMDFdJykKICAgICAgICAgICAgICAgIG9rICJSZXBvc2l0b3J5ICRubSBzdSAkbW50OiAkKGRmIC1oIC0tb3V0cHV0PXNpemUsYXZhaWwgIiRtbnQiIHwgdGFpbCAtbiAxIHwgeGFyZ3MpLCBvd25lci9wZXJtZXNzaSAkb3duLCAkcmYiCiAgICAgICAgICAgIGVsc2UgZXJyICJSZXBvc2l0b3J5ICRubTogJG1udCBOT04gbW9udGF0byI7IGZpCiAgICAgICAgZG9uZSA8IiRTVEFURV9SRVBPUyIKICAgIGZpCiAgICBpZiBpZCAiJHUiID4vZGV2L251bGwgMj4mMTsgdGhlbgogICAgICAgIGxvY2FsIHBzdDsgcHN0PSQocGFzc3dkIC1TICIkdSIgMj4vZGV2L251bGwgfCBhd2sgJ3twcmludCAkMn0nKQogICAgICAgIGluZm8gIlV0ZW50ZSAkdTogc3VkbyAkKHVzZXJfaW5fc3VkbyAiJHUiICYmIGVjaG8gU0kgfHwgZWNobyBubyksIHBhc3N3b3JkICQoIFtbICRwc3QgPT0gTCBdXSAmJiBlY2hvIGJsb2NjYXRhIHx8IGVjaG8gYXR0aXZhKSIKICAgIGVsc2UgaW5mbyAiVXRlbnRlICR1IG5vbiBwcmVzZW50ZSI7IGZpCiAgICBpbmZvICJDb21wb25lbnRpIFZlZWFtOiAkKHZlZWFtX3ByZXNlbnQgJiYgZWNobyBwcmVzZW50aSB8fCBlY2hvIGFzc2VudGkpIgogICAgaW5mbyAiU1NIOiAkKHN5c3RlbWN0bCBpcy1hY3RpdmUgc3NoLnNlcnZpY2UgMj4vZGV2L251bGwpIC8gc29ja2V0ICQoc3lzdGVtY3RsIGlzLWFjdGl2ZSBzc2guc29ja2V0IDI+L2Rldi9udWxsKSwgcmVnb2xhIHN1ZG8gZGVsIHRvb2w6ICQoW1sgLWYgJFNVRE9FUlNfRklMRSBdXSAmJiBlY2hvIHByZXNlbnRlIHx8IGVjaG8gYXNzZW50ZSkiCn0KCiMgb3V0cHV0IGEgcmlnaGUgcGVyIGxhIEdVSTogVElQT3xjYW1waS4uLgpzdGVwX3NjYW4oKSB7CiAgICBsb2NhbCBpZCB2ZXIgcHJldHR5IHIgZCBrIHcgc3ogbW8gcCB0IHN0IGZzIG1udCBubSB1PSRDRkdfVkVFQU1fVVNFUgogICAgSUZTPSd8JyByZWFkIC1yIGlkIHZlciBwcmV0dHkgPDw8IiQob3NfaW5mbykiCiAgICBlY2hvICJWRVJ8JFZFUlNJT04iCiAgICBlY2hvICJIT1NUfCQoaG9zdG5hbWUpfCRwcmV0dHl8JChob3N0bmFtZSAtSSAyPi9kZXYvbnVsbCB8IHhhcmdzKSIKICAgIGVjaG8gIklOSVRJQVRPUnwkKHNlZCAtbiAncy9eSW5pdGlhdG9yTmFtZT0vL3AnIC9ldGMvaXNjc2kvaW5pdGlhdG9ybmFtZS5pc2NzaSAyPi9kZXYvbnVsbCkiCiAgICBsb2NhbCBwa3M9b2s7IGZvciBwIGluIG9wZW4taXNjc2kgeGZzcHJvZ3MgcGFydGVkOyBkbyBwa2dfaW5zdGFsbGVkICIkcCIgfHwgcGtzPXRvZG87IGRvbmUKICAgIGVjaG8gIlNURVB8UEFDS0FHRVN8JHBrc3xvcGVuLWlzY3NpLCB4ZnNwcm9ncywgcGFydGVkJChwa2dfaW5zdGFsbGVkIG11bHRpcGF0aC10b29scyAmJiBlY2hvICcsIG11bHRpcGF0aC10b29scycpIgogICAgbG9jYWwgc3k7IHN5PSQodGltZWRhdGVjdGwgc2hvdyAtcCBOVFBTeW5jaHJvbml6ZWQgLS12YWx1ZSAyPi9kZXYvbnVsbCkKICAgIGVjaG8gIlNURVB8TlRQfCQoW1sgJHN5ID09IHllcyBdXSAmJiBlY2hvIG9rIHx8IGVjaG8gdG9kbyl8TlRQIHNpbmNyb25penphdG86ICR7c3k6LT99LCAkKGRhdGUgJyslRiAlVCAlWicpIgogICAgbG9jYWwgbnM9dG9kbzsgZ3JlcCAtcUUgJ15bWzpzcGFjZTpdXSpub2RlXC5zdGFydHVwW1s6c3BhY2U6XV0qPVtbOnNwYWNlOl1dKmF1dG9tYXRpYycgL2V0Yy9pc2NzaS9pc2NzaWQuY29uZiAyPi9kZXYvbnVsbCAmJiBucz1vawogICAgZWNobyAiU1RFUHxJTklUSUFUT1J8JG5zfG5vZGUuc3RhcnR1cCBhdXRvbWF0aWM6ICRucyIKICAgIGxvY2FsIHNjOyBzYz0kKHNlc3Npb25fY291bnQpCiAgICBlY2hvICJTVEVQfFRBUkdFVFN8JCggKChzYyA+IDApKSAmJiBlY2hvIG9rIHx8IGVjaG8gdG9kbyl8c2Vzc2lvbmkgYXR0aXZlOiAkc2MiCiAgICBsb2NhbCBtcGM9dG9kbzsgZ3JlcCAtcUYgIiRNUF9NQVJLIiAvZXRjL211bHRpcGF0aC5jb25mIDI+L2Rldi9udWxsICYmIHN5c3RlbWN0bCBpcy1hY3RpdmUgLXEgbXVsdGlwYXRoZCAyPi9kZXYvbnVsbCAmJiBtcGM9b2sKICAgIGVjaG8gIlNURVB8TVVMVElQQVRIfCRtcGN8bXVsdGlwYXRoLmNvbmYgZGVsIHRvb2w6ICRtcGMsIExVTiBjb24gcGl1JyBwZXJjb3JzaTogJChkZXRlY3RfbXVsdGlfcGF0aHMpIgogICAgbG9jYWwgdXM9dG9kbzsgaWQgIiR1IiA+L2Rldi9udWxsIDI+JjEgJiYgdXM9b2sKICAgIGVjaG8gIlNURVB8VVNFUnwkdXN8dXRlbnRlICR1OiAkdXMkKGlkICIkdSIgPi9kZXYvbnVsbCAyPiYxICYmIHVzZXJfaW5fc3VkbyAiJHUiICYmIGVjaG8gJywgaW4gc3VkbycpIgogICAgZWNobyAiU1RFUHxMT0NLRE9XTnx0b2RvfGNvbXBvbmVudGkgVmVlYW06ICQodmVlYW1fcHJlc2VudCAmJiBlY2hvIHByZXNlbnRpIHx8IGVjaG8gYXNzZW50aSkiCiAgICB3aGlsZSByZWFkIC1yIHAgdzsgZG8gW1sgLW4gJHcgXV0gJiYgZWNobyAiU0VTU0lPTnwkcHwkdyI7IGRvbmUgPCA8KGlzY3NpX3Nlc3Npb25zKQogICAgaWYgW1sgLW4gJChub3JtX2xpc3QgIiRDRkdfSVNDU0lfUE9SVEFMUyIpIF1dOyB0aGVuCiAgICAgICAgZGlzY292ZXJfdGFyZ2V0cyAxIDI+L2Rldi9udWxsCiAgICAgICAgZm9yIHIgaW4gIiR7RElTQ1tAXX0iOyBkbyByZWFkIC1yIHAgdyA8PDwiJHIiOyBlY2hvICJUQVJHRVR8JHB8JHciOyBkb25lCiAgICBmaQogICAgc2Nhbl9sdW5zCiAgICBmb3IgciBpbiAiJHtMVU5TW0BdfSI7IGRvIGVjaG8gIkxVTnwkciI7IGRvbmUKICAgIFtbIC1zICRTVEFURV9SRVBPUyBdXSAmJiB3aGlsZSBJRlM9J3wnIHJlYWQgLXIgbm0gdyBkIG1udDsgZG8gZWNobyAiUkVQT3wkbm18JHd8JG1udHwkKG1vdW50cG9pbnQgLXEgIiRtbnQiIDI+L2Rldi9udWxsICYmIGVjaG8gbW9udGF0byB8fCBlY2hvIHNtb250YXRvKSI7IGRvbmUgPCIkU1RBVEVfUkVQT1MiCiAgICByZXR1cm4gMAp9CgpzdGVwX3ByZXBhcmUoKSB7CiAgICBsb2NhbCByYz0wCiAgICBzdGVwX3BhY2thZ2VzIHx8IHJldHVybiAxCiAgICBzdGVwX250cAogICAgc3RlcF9pbml0aWF0b3IgfHwgcmV0dXJuIDEKICAgIHN0ZXBfdGFyZ2V0cyB8fCByZXR1cm4gMQogICAgc3RlcF9tdWx0aXBhdGggfHwgcmM9MQogICAgaWYgKCggQVNTVU1FX1lFUyApKTsgdGhlbiBzdGVwX2x1bnNfYXV0byB8fCByYz0xCiAgICBlbHNlIGluZm8gIkxVTjogbmVzc3VuYSBmb3JtYXR0YXRhIHNlbnphIC0teWVzICh1c2FyZSBpbCBjb21hbmRvICdsdW4nIG8gJ2x1bnMgLS15ZXMnKSI7IGZpCiAgICBzdGVwX3VzZXIgfHwgcmM9MQogICAgcmV0dXJuICRyYwp9CgojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0gV0laQVJECnBvcnRhbF9jb3VudCgpIHsgd2MgLXcgPDw8IiQobm9ybV9saXN0ICIkQ0ZHX0lTQ1NJX1BPUlRBTFMiKSI7IH0KCiMgc3RhdG8gYXR0dWFsZSBpbiBicmV2ZSwgcGVyIGxhIHNjaGVybWF0YSBpbml6aWFsZTogcmlnaGUgIlt4XSB2b2NlIgpzdGF0ZV9saW5lcygpIHsKICAgIGxvY2FsIHBraT0xIHAgc3kgc2MgbXAgcnAgdXMKICAgIGZvciBwIGluIG9wZW4taXNjc2kgeGZzcHJvZ3MgcGFydGVkOyBkbyBwa2dfaW5zdGFsbGVkICIkcCIgfHwgcGtpPTA7IGRvbmUKICAgIHN5PSQodGltZWRhdGVjdGwgc2hvdyAtcCBOVFBTeW5jaHJvbml6ZWQgLS12YWx1ZSAyPi9kZXYvbnVsbCkKICAgIHNjPSQoc2Vzc2lvbl9jb3VudCkKICAgIG1wPSQobXVsdGlwYXRoIC1sIDI+L2Rldi9udWxsIHwgZ3JlcCAtYyAnZG0tJykKICAgIHJwPTA7IFtbIC1zICRTVEFURV9SRVBPUyBdXSAmJiBycD0kKHdjIC1sIDwiJFNUQVRFX1JFUE9TIikKICAgIHVzPTA7IGlkICIkQ0ZHX1ZFRUFNX1VTRVIiID4vZGV2L251bGwgMj4mMSAmJiB1cz0xCiAgICBwcmludGYgJyVzIFBhY2NoZXR0aVxuJyAiJCggKChwa2kpKSAmJiBlY2hvICdbeF0nIHx8IGVjaG8gJ1sgXScpIgogICAgcHJpbnRmICclcyBPcmEgc2luY3Jvbml6emF0YVxuJyAiJChbWyAkc3kgPT0geWVzIF1dICYmIGVjaG8gJ1t4XScgfHwgZWNobyAnWyBdJykiCiAgICBwcmludGYgJyVzIFNlc3Npb25pIGlTQ1NJOiAlc1xuJyAiJCggKChzYyA+IDApKSAmJiBlY2hvICdbeF0nIHx8IGVjaG8gJ1sgXScpIiAiJHNjIgogICAgcHJpbnRmICclcyBNdWx0aXBhdGg6ICVzXG4nICIkKCAoKG1wID4gMCkpICYmIGVjaG8gJ1t4XScgfHwgZWNobyAnWyBdJykiICIkbXAiCiAgICBwcmludGYgJyVzIFJlcG9zaXRvcnk6ICVzXG4nICIkKCAoKHJwID4gMCkpICYmIGVjaG8gJ1t4XScgfHwgZWNobyAnWyBdJykiICIkcnAiCiAgICBwcmludGYgJyVzIFV0ZW50ZSAlc1xuJyAiJCggKCh1cykpICYmIGVjaG8gJ1t4XScgfHwgZWNobyAnWyBdJykiICIkQ0ZHX1ZFRUFNX1VTRVIiCn0Kc3RhdGVfb3ZlcnZpZXcoKSB7CiAgICBsb2NhbCBzdGVwcz0oIjEuIE9yYSBkaSBzaXN0ZW1hIGUgcGFjY2hldHRpIiAiMi4gSW5pdGlhdG9yIGlTQ1NJIiAiMy4gTG9naW4gYWkgdGFyZ2V0IGRlbCBOQVMiICI0LiBNdWx0aXBhdGgiICI1LiBMVU4gZSByZXBvc2l0b3J5IiAiNi4gVXRlbnRlIFZlZWFtIikKICAgIGxvY2FsIGk9MCBsCiAgICBwcmludGYgJyUtMjZzICVzXG4nICJTdGF0byBhdHR1YWxlOiIgIlBhc3NpIGRlbGxhIHByb2NlZHVyYToiCiAgICB3aGlsZSBJRlM9IHJlYWQgLXIgbDsgZG8gcHJpbnRmICclLTI2cyAlc1xuJyAiJGwiICIke3N0ZXBzW2ldfSI7IGk9JCgoaSArIDEpKTsgZG9uZSA8IDwoc3RhdGVfbGluZXMpCn0KCndpemFyZF9uZXR3b3JrKCkgewogICAgbG9jYWwgY3VyIHYKICAgIGN1cj0kKHNlZCAtbiAncy9eSW5pdGlhdG9yTmFtZT0vL3AnIC9ldGMvaXNjc2kvaW5pdGlhdG9ybmFtZS5pc2NzaSAyPi9kZXYvbnVsbCkKICAgIHY9JChhc2sgIiR7V1p9SW5pdGlhdG9yIGlTQ1NJIiAiTm9tZSBpU0NTSSBkaSBxdWVzdG8gc2VydmVyOiB2YSBhdXRvcml6emF0byBzdWwgTkFTIChjcml0ZXJpIGRpIGFjY2Vzc28gLyBBQ0wgZGVsIHRhcmdldCkuXG5cbkxhc2NpYSBxdWVsbG8gcHJvcG9zdG8sIHNhbHZvIGVzaWdlbnplIHBhcnRpY29sYXJpLiIgIiR7Q0ZHX0lOSVRJQVRPUl9OQU1FOi0kY3VyfSIpIHx8IHJldHVybiAxCiAgICBbWyAkdiA9PSAiJGN1ciIgXV0gJiYgdj0iIgogICAgQ0ZHX0lOSVRJQVRPUl9OQU1FPSR2CiAgICBsb2NhbCBwIGJhZAogICAgd2hpbGUgOjsgZG8KICAgICAgICB2PSQoYXNrICIke1dafUluZGlyaXp6aSBkZWwgTkFTIiAiSVAgaVNDU0kgZGVsIE5BUywgc2VwYXJhdGkgZGEgc3BhemlvLlxuXG5VbiBJUCBwZXIgb2duaSBwZXJjb3JzbzogY29uIGR1ZSBvIHBpdScgSVAgaWwgbXVsdGlwYXRoIHNpIGF0dGl2YSBkYSBzb2xvLlxuRXNlbXBpbzogMTkyLjE2OC40MC4xMTEgMTkyLjE2OC40MC4xMTIiICIkQ0ZHX0lTQ1NJX1BPUlRBTFMiKSB8fCByZXR1cm4gMQogICAgICAgIHY9JChub3JtX2xpc3QgIiR2Iik7IGJhZD0iIgogICAgICAgIGZvciBwIGluICR2OyBkbyB2YWxpZF9ob3N0ICIkcCIgfHwgYmFkKz0iICRwIjsgZG9uZQogICAgICAgIGlmIFtbIC16ICR2IF1dOyB0aGVuIG1zZyAiJHtXWn1JbmRpcml6emkgZGVsIE5BUyIgIlNlcnZlIGFsbWVubyB1biBpbmRpcml6em8gSVAgZGVsIE5BUy4iCiAgICAgICAgZWxpZiBbWyAtbiAkYmFkIF1dOyB0aGVuIG1zZyAiJHtXWn1JbmRpcml6emkgZGVsIE5BUyIgIkluZGlyaXp6aSBub24gdmFsaWRpOiRiYWQiCiAgICAgICAgZWxzZSBicmVhazsgZmkKICAgIGRvbmUKICAgIENGR19JU0NTSV9QT1JUQUxTPSR2CiAgICB3aGlsZSA6OyBkbwogICAgICAgIHY9JChhc2sgIiR7V1p9UG9ydGEgaVNDU0kiICJQb3J0YSBUQ1AgZGVsIHNlcnZpemlvIGlTQ1NJIChxdWFzaSBzZW1wcmUgMzI2MCkuIiAiJHtDRkdfSVNDU0lfUE9SVDotMzI2MH0iKSB8fCByZXR1cm4gMQogICAgICAgIFtbICR2ID1+IF5bMC05XXsxLDV9JCBdXSAmJiBicmVhawogICAgICAgIG1zZyAiUG9ydGEgbm9uIHZhbGlkYSIgIlwiJHZcIiBub24gZScgdW4gbnVtZXJvIGRpIHBvcnRhLiIKICAgIGRvbmUKICAgIENGR19JU0NTSV9QT1JUPSR2CiAgICB2PSQoYXNrICIke1dafVRhcmdldCIgIlZ1b3RvIChjb25zaWdsaWF0byk6IHNjZWdsaSBkYWxsJ2VsZW5jbyBkZWkgdGFyZ2V0IHRyb3ZhdGkuXG5cbkluIGFsdGVybmF0aXZhIElRTiBkZWwgdGFyZ2V0LCBhbmNoZSBjb24gKiAoZXMuIGlxbi4yMDA0LTA0LmNvbS5xbmFwOip2ZWVhbSopLiIgIiRDRkdfSVNDU0lfVEFSR0VUUyIgdnVvdG9fb2spIHx8IHJldHVybiAxCiAgICBDRkdfSVNDU0lfVEFSR0VUUz0kdgogICAgaWYgbm95ZXMgIiR7V1p9QXV0ZW50aWNhemlvbmUgQ0hBUCIgIklsIHRhcmdldCBzdWwgTkFTIHJpY2hpZWRlIGF1dGVudGljYXppb25lIENIQVA/XG5cblN1IHVuYSByZXRlIGRpIGJhY2t1cCBpc29sYXRhIGRpIHNvbGl0byBuby4iOyB0aGVuCiAgICAgICAgQ0ZHX0NIQVBfVVNFUj0kKGFzayAiJHtXWn1DSEFQIiAiVXRlbnRlIENIQVAiICIkQ0ZHX0NIQVBfVVNFUiIpIHx8IHJldHVybiAxCiAgICAgICAgQ0ZHX0NIQVBfUEFTU1dPUkQ9JChhc2twdyAiJHtXWn1DSEFQIiAiUGFzc3dvcmQgQ0hBUCAoMTItMTYgY2FyYXR0ZXJpIHN1IFFOQVApIikgfHwgcmV0dXJuIDEKICAgIGVsc2UgQ0ZHX0NIQVBfVVNFUj0iIjsgQ0ZHX0NIQVBfUEFTU1dPUkQ9IiI7IGZpCiAgICB2YWxpZGF0ZV9jb25maWcgfHwgeyBtc2cgIkVycm9yZSIgIlZhbG9yaSBub24gdmFsaWRpOiB2ZWRpIGkgbWVzc2FnZ2kgbmVsIHRlcm1pbmFsZS4iOyByZXR1cm4gMTsgfQp9Cgp3aXphcmRfbnRwKCkgewogICAgbG9jYWwgdiB0egogICAgdj0kKGFzayAiJHtXWn1PcmEgZGkgc2lzdGVtYSIgIlNlcnZlciBOVFAsIHNlcGFyYXRpIGRhIHNwYXppby5cblxuTCdpbW11dGFiaWxpdGEnIGRlaSBiYWNrdXAgZGlwZW5kZSBkYSB1biBvcm9sb2dpbyBjb3JyZXR0by4gU2UgcXVlc3RvIHNlcnZlciBub24gZXNjZSBzdSBJbnRlcm5ldCwgaW5kaWNhIHVuIE5UUCBpbnRlcm5vIHJhZ2dpdW5naWJpbGUgKGVzLiBpbCBzZXJ2ZXIgVmVlYW0sIGFiaWxpdGF0byBjb21lIHNlcnZlciBOVFApLlxuXG5WdW90byA9IHNlcnZlciBwcmVkZWZpbml0aSBkaSBVYnVudHUgKHNlcnZlIEludGVybmV0KS4iICIkQ0ZHX05UUF9TRVJWRVJTIiB2dW90b19vaykgfHwgcmV0dXJuIDEKICAgIENGR19OVFBfU0VSVkVSUz0kKG5vcm1fbGlzdCAiJHYiKQogICAgdHo9JCh0aW1lZGF0ZWN0bCBzaG93IC1wIFRpbWV6b25lIC0tdmFsdWUgMj4vZGV2L251bGwpCiAgICB2PSQoYXNrICIke1dafUZ1c28gb3JhcmlvIiAiRnVzbyBvcmFyaW8gZGVsIHNlcnZlciAoZXMuIEV1cm9wZS9Sb21lKS5cbkF0dHVhbGU6ICR7dHo6LT99IiAiJHtDRkdfVElNRVpPTkU6LSR0en0iKSB8fCByZXR1cm4gMQogICAgW1sgJHYgPT0gIiR0eiIgXV0gJiYgdj0iIgogICAgQ0ZHX1RJTUVaT05FPSR2Cn0KCndpemFyZF9tdWx0aXBhdGgoKSB7CiAgICBsb2NhbCBuIG5wIGNoIGRlZj1ubwogICAgbj0kKGRldGVjdF9tdWx0aV9wYXRocyk7IG5wPSQocG9ydGFsX2NvdW50KQogICAgKCggbiA+IDAgfHwgbnAgPiAxICkpICYmIGRlZj1xbmFwCiAgICBjaD0kKHd0IC0tdGl0bGUgIiR7V1p9TXVsdGlwYXRoIiAtLWRlZmF1bHQtaXRlbSAiJGRlZiIgLS1tZW51ICJJbmRpcml6emkgZGVsIE5BUzogJG5wICAgLSAgIExVTiB2aXN0ZSBzdSBwaXUnIHBlcmNvcnNpOiAkblxuXG5Db24gZHVlIG8gcGl1JyBpbmRpcml6emkgc2VydmUgaWwgbXVsdGlwYXRoIChjb25zaWdsaWF0byBpbCBwcm9maWxvIFFOQVAgcGVyIGkgTkFTIFFOQVApLiIgMTUgIiRXVF9XIiAzIFwKICAgICAgICBxbmFwICJQcm9maWxvIFFOQVAgKHJvdW5kLXJvYmluLCBtdWx0aWJ1cywgYWx1YSkiIFwKICAgICAgICBnZW5lcmljICJQcm9maWxvIGdlbmVyaWNvIChpbXBvc3RhemlvbmkgZGkgZGVmYXVsdCkiIFwKICAgICAgICBubyAiTmVzc3VuIG11bHRpcGF0aCAodW4gc29sbyBwZXJjb3JzbykiKSB8fCByZXR1cm4gMQogICAgaWYgW1sgJGNoID09IG5vIF1dOyB0aGVuIENGR19NVUxUSVBBVEg9bm87IGVsc2UgQ0ZHX01VTFRJUEFUSD15ZXM7IENGR19NVUxUSVBBVEhfUFJPRklMRT0kY2g7IGZpCiAgICBpZiBbWyAkQ0ZHX01VTFRJUEFUSCA9PSB5ZXMgXV07IHRoZW4KICAgICAgICBpZiB5ZXNubyAiJHtXWn1Ob21pIGRlaSBkaXNwb3NpdGl2aSIgIkNoaWFtYXJlIGkgZGlzcG9zaXRpdmkgbXVsdGlwYXRoIGNvbiBpbCBub21lIGRlbCByZXBvc2l0b3J5XG4oL2Rldi9tYXBwZXIvTFVOX0JDSzAxIGludmVjZSBkaSBtcGF0aGEsIG1wYXRoYi4uLik/XG5cbkNvbnNpZ2xpYXRvOiBzaSBjYXBpc2NlIHN1Yml0byBxdWFsZSBMVU4gZScgcXVhbGUuIjsgdGhlbiBDRkdfTVVMVElQQVRIX0FMSUFTPXllczsgZWxzZSBDRkdfTVVMVElQQVRIX0FMSUFTPW5vOyBmaQogICAgZmkKfQoKIyBzY2VsdGEgZGVsbGUgTFVOOiByaWVtcGllIFdMX0RFVlMsIFdMX05BTUVTLCBXTF9NUFMsIFdMX0ZPUkNFCndpemFyZF9sdW5zX3NlbGVjdCgpIHsKICAgIFdMX0RFVlM9KCk7IFdMX05BTUVTPSgpOyBXTF9NUFM9KCk7IFdMX0ZPUkNFPSgpCiAgICBzY2FuX2x1bnMKICAgIGlmICgoICR7I0xVTlNbQF19ID09IDAgKSk7IHRoZW4KICAgICAgICBpZiAoKCBEUllfUlVOICkpOyB0aGVuIG1zZyAiJHtXWn1MVU4iICJJbiBzaW11bGF6aW9uZSBpbCBsb2dpbiBhaSB0YXJnZXQgbm9uIGF2dmllbmUsIHF1aW5kaSBsZSBMVU4gZGVsIE5BUyBub24gc29ubyB2aXNpYmlsaS5cblxuRScgbm9ybWFsZTogbmVsIGdpcm8gcmVhbGUgcXVpIGNvbXBhaW9ubyBpIGRpc2NoaSBkYSBwcmVwYXJhcmUuIgogICAgICAgIGVsc2UgbXNnICIke1dafUxVTiIgIk5lc3N1biBkaXNjbyB1dGlsaXp6YWJpbGUgdHJvdmF0byAoaSBkaXNjaGkgZGkgc2lzdGVtYSBzb25vIGVzY2x1c2kpLlxuXG5Db250cm9sbGE6IGxvZ2luIGFpIHRhcmdldCAocGFzc28gVGFyZ2V0KSwgY3JpdGVyaSBkaSBhY2Nlc3NvIHN1bCBOQVMgKEluaXRpYXRvck5hbWUpLCBtdWx0aXBhdGguIjsgZmkKICAgICAgICByZXR1cm4gMAogICAgZmkKICAgIGxvY2FsIGFyZ3M9KCkgciBkIGsgdyBzdCBzZWwgbiBtIHBsYW49IiIgdiBjbnQ9MAogICAgd3Rfc2l6ZQogICAgZm9yIHIgaW4gIiR7TFVOU1tAXX0iOyBkbwogICAgICAgIElGUz0nfCcgcmVhZCAtciBkIGsgdyBfIF8gXyBfIHN0IF8gPDw8IiRyIgogICAgICAgIFtbICRzdCA9PSBjb25maWd1cmF0byBdXSAmJiBjb250aW51ZQogICAgICAgIGFyZ3MrPSgiJGQiICIkKGx1bl9zaG9ydCAiJHIiICQoKFdUX1cgLSAzNCkpKSIgIiQoW1sgJHN0ID09IGxpYmVybyBdXSAmJiBlY2hvIE9OIHx8IGVjaG8gT0ZGKSIpCiAgICAgICAgY250PSQoKGNudCArIDEpKQogICAgZG9uZQogICAgKCggY250ICkpIHx8IHsgbXNnICIke1dafUxVTiIgIlR1dHRpIGkgZGlzY2hpIHNvbm8gZ2lhJyBjb25maWd1cmF0aSBjb21lIHJlcG9zaXRvcnkuIjsgcmV0dXJuIDA7IH0KICAgIHdoaWxlIDo7IGRvCiAgICAgICAgc2VsPSQod3QgLS10aXRsZSAiJHtXWn1MVU4gZGEgcHJlcGFyYXJlIiAtLXNlcGFyYXRlLW91dHB1dCAtLWNoZWNrbGlzdCAiU3B1bnRhIGkgZGlzY2hpIGRhIHVzYXJlIGNvbWUgcmVwb3NpdG9yeSAoU3BhemlvIHBlciBzcHVudGFyZSwgcG9pIFRhYiBlIEludmlvKS5cblZlcnJhbm5vIFBBUlRJWklPTkFUSSBlIEZPUk1BVFRBVEkgaW4gWEZTLiBRdWVsbGkgW0lOIFVTT10gY29udGVuZ29ubyBkYXRpLiIgIiRXVF9IIiAiJFdUX1ciICQoKGNudCA8IDEwID8gY250IDogMTApKSAiJHthcmdzW0BdfSIpIHx8IHJldHVybiAxCiAgICAgICAgW1sgLW4gJHNlbCBdXSAmJiBicmVhawogICAgICAgIG5veWVzICIke1dafU5lc3N1biBkaXNjbyBzY2VsdG8iICJOb24gaGFpIHNwdW50YXRvIG5lc3N1biBkaXNjbyAoc2kgc3B1bnRhIGNvbiBsYSBiYXJyYSBTcGF6aW8pLlxuXG5TYWx0YXJlIGxhIHByZXBhcmF6aW9uZSBkZWxsZSBMVU4/IiAmJiByZXR1cm4gMAogICAgZG9uZQogICAgUkVTRVJWRURfTkFNRVM9IiIKICAgIHdoaWxlIElGUz0gcmVhZCAtciBkOyBkbwogICAgICAgIFtbIC1uICRkIF1dIHx8IGNvbnRpbnVlCiAgICAgICAgcj0kKGZpbmRfbHVuICIkZCIpOyBJRlM9J3wnIHJlYWQgLXIgZCBrIHcgXyBfIF8gXyBzdCBfIDw8PCIkciIKICAgICAgICBuPSQoY29uZmlndXJlZF9uYW1lX2ZvciAiJHciICIkayIpIHx8IG49JChzdWdnZXN0X25hbWUpCiAgICAgICAgd2hpbGUgOjsgZG8KICAgICAgICAgICAgdj0kKGFzayAiJHtXWn1Ob21lIGRlbCByZXBvc2l0b3J5IiAiRGlzY286ICRkICAkKGx1bl9zaG9ydCAiJHIiIDYwKVxuXG5Ob21lIGRlbCByZXBvc2l0b3J5OiBkaXZlbnRhIGwnZXRpY2hldHRhIFhGUywgaWwgbm9tZSBkZWwgZGlzcG9zaXRpdm8gbXVsdGlwYXRoIGUgbGEgY2FydGVsbGEgZGkgbW91bnQgKGxldHRlcmUsIG51bWVyaSwgLiBfIC0pLiIgIiRuIikgfHwgcmV0dXJuIDEKICAgICAgICAgICAgaWYgISB2YWxpZF9uYW1lICIkdiI7IHRoZW4gbXNnICJOb21lIG5vbiB2YWxpZG8iICJcIiR2XCI6IHVzYSBsZXR0ZXJlLCBudW1lcmksIHB1bnRvLCB0cmF0dGlubyBlIHRyYXR0aW5vIGJhc3NvIChtYXggMzIpLiIKICAgICAgICAgICAgZWxpZiBbWyAiICRSRVNFUlZFRF9OQU1FUyAiID09ICoiICR2ICIqIHx8IC1uICQoc3RhdGVfbG9va3VwIDEgIiR2IikgXV07IHRoZW4gbXNnICJOb21lIGdpYScgdXNhdG8iICJcIiR2XCIgZScgZ2lhJyB1c2F0byBkYSB1biBhbHRybyByZXBvc2l0b3J5LiIKICAgICAgICAgICAgZWxzZSBuPSR2OyBicmVhazsgZmkKICAgICAgICBkb25lCiAgICAgICAgUkVTRVJWRURfTkFNRVMrPSIgJG4iCiAgICAgICAgd2hpbGUgOjsgZG8KICAgICAgICAgICAgbT0kKGFzayAiJHtXWn1QdW50byBkaSBtb3VudCIgIkNhcnRlbGxhIGluIGN1aSBtb250YXJlICRuOiBlJyBpbCBwZXJjb3JzbyBkYSBpbmRpY2FyZSBpbiBWZWVhbS4iICIkQ0ZHX01PVU5UX0JBU0UvJG4iKSB8fCByZXR1cm4gMQogICAgICAgICAgICB2YWxpZF9wYXRoICIkbSIgJiYgYnJlYWsKICAgICAgICAgICAgbXNnICJQZXJjb3JzbyBub24gdmFsaWRvIiAiXCIkbVwiOiBkZXZlIGluaXppYXJlIGNvbiAvIGUgY29udGVuZXJlIHNvbG8gbGV0dGVyZSwgbnVtZXJpLCAvIC4gXyAtIgogICAgICAgIGRvbmUKICAgICAgICBpZiBbWyAkc3QgPT0gaW5fdXNvIF1dOyB0aGVuCiAgICAgICAgICAgIG5veWVzICJBVFRFTlpJT05FOiBkYXRpIHByZXNlbnRpIiAiJGQgY29udGllbmUgZGF0aSBvIHBhcnRpemlvbmk6XG5cbiQobHVuX2xhYmVsICIkciIpXG5cbkNhbmNlbGxhcmUgVFVUVE8gaWwgY29udGVudXRvPyIgfHwgY29udGludWUKICAgICAgICAgICAgV0xfRk9SQ0UrPSgieWVzIikKICAgICAgICBlbHNlIFdMX0ZPUkNFKz0oIm5vIik7IGZpCiAgICAgICAgV0xfREVWUys9KCIkZCIpOyBXTF9OQU1FUys9KCIkbiIpOyBXTF9NUFMrPSgiJG0iKQogICAgICAgIHBsYW4rPSIgICRkICAtPiAgJG4gIHN1ICAkbVxuIgogICAgZG9uZSA8PDwiJHNlbCIKICAgICgoICR7I1dMX0RFVlNbQF19ICkpIHx8IHJldHVybiAwCiAgICB2PSQoYXNrICIke1dafUNvbmZlcm1hIGZvcm1hdHRhemlvbmUiICJRdWVzdGkgZGlzY2hpIHZlcnJhbm5vIENBTkNFTExBVEkgZSBmb3JtYXR0YXRpOlxuXG4kcGxhblxuU2NyaXZpIEZPUk1BVFRBIChtYWl1c2NvbG8pIHBlciBwcm9jZWRlcmU6IiAiIikgfHwgeyBXTF9ERVZTPSgpOyByZXR1cm4gMTsgfQogICAgaWYgW1sgJHYgIT0gRk9STUFUVEEgXV07IHRoZW4gV0xfREVWUz0oKTsgbXNnICIke1dafUxVTiIgIkFubnVsbGF0bzogbmVzc3VuYSBtb2RpZmljYSBhaSBkaXNjaGkuIjsgcmV0dXJuIDE7IGZpCiAgICByZXR1cm4gMAp9CgpsdW5zX2FwcGx5KCkgewogICAgbG9jYWwgaSByYz0wIHNhdmVmPSRDRkdfRk9SQ0VfRk9STUFUCiAgICBmb3IgaSBpbiAiJHshV0xfREVWU1tAXX0iOyBkbwogICAgICAgIENGR19GT1JDRV9GT1JNQVQ9JHtXTF9GT1JDRVtpXX0KICAgICAgICBjb25maWd1cmVfbHVuICIke1dMX0RFVlNbaV19IiAiJHtXTF9OQU1FU1tpXX0iICIke1dMX01QU1tpXX0iIHx8IHJjPTEKICAgICAgICBlY2hvCiAgICBkb25lCiAgICBDRkdfRk9SQ0VfRk9STUFUPSRzYXZlZgogICAgcmV0dXJuICRyYwp9Cgp3aXphcmRfbHVucygpIHsKICAgIHdpemFyZF9sdW5zX3NlbGVjdCB8fCByZXR1cm4gMQogICAgKCggJHsjV0xfREVWU1tAXX0gKSkgfHwgcmV0dXJuIDAKICAgIFNURVBfREVTQz0iR1BULCBYRlMgcmVmbGluaywgZnN0YWIgcGVyIFVVSUQsIG1vdW50IHByb3RldHRvLCBwZXJtZXNzaSIKICAgIHJ1bl9zdGVwICIke1dafVByZXBhcmF6aW9uZSBMVU4iIGx1bnNfYXBwbHkKfQoKd2l6YXJkX3VzZXIoKSB7CiAgICBsb2NhbCB2IHB3IHB3MiByYwogICAgd2hpbGUgOjsgZG8KICAgICAgICB2PSQoYXNrICIke1dafVV0ZW50ZSBWZWVhbSIgIlV0ZW50ZSBsb2NhbGUgY2hlIFZlZWFtIHVzZXJhJyBwZXIgaWwgcmVwb3NpdG9yeSAoY3JlZGVuemlhbGkgc2luZ2xlLXVzZSBpbiBWQlIpLiIgIiRDRkdfVkVFQU1fVVNFUiIpIHx8IHJldHVybiAxCiAgICAgICAgdmFsaWRfdXNlciAiJHYiICYmIGJyZWFrCiAgICAgICAgbXNnICJOb21lIG5vbiB2YWxpZG8iICJcIiR2XCI6IHVzYSBtaW51c2NvbGUsIG51bWVyaSwgXyBlIC0gKG1heCAzMiwgaW5pemlhIGNvbiB1bmEgbGV0dGVyYSkuIgogICAgZG9uZQogICAgQ0ZHX1ZFRUFNX1VTRVI9JHYKICAgIHB3PSQoYXNrcHcgIiR7V1p9UGFzc3dvcmQiICJQYXNzd29yZCBwZXIgJHYuXG5cblZ1b3RvIChjb25zaWdsaWF0bykgPSBnZW5lcmF0YSBlIG1vc3RyYXRhIGFsbGEgZmluZTsgc2UgbCd1dGVudGUgZXNpc3RlIGdpYScgcmVzdGEgaW52YXJpYXRhLiIpIHx8IHJldHVybiAxCiAgICBpZiBbWyAtbiAkcHcgXV07IHRoZW4KICAgICAgICBwdzI9JChhc2twdyAiJHtXWn1QYXNzd29yZCIgIlJpcGV0aSBsYSBwYXNzd29yZCIpIHx8IHJldHVybiAxCiAgICAgICAgW1sgJHB3ID09ICIkcHcyIiBdXSB8fCB7IG1zZyAiRXJyb3JlIiAiTGUgcGFzc3dvcmQgbm9uIGNvaW5jaWRvbm8uIjsgcmV0dXJuIDE7IH0KICAgIGZpCiAgICBDRkdfVkVFQU1fUEFTU1dPUkQ9JHB3CiAgICBTVEVQX0RFU0M9ImNyZWF6aW9uZSwgcGFzc3dvcmQsIHN1ZG8gdGVtcG9yYW5lbywgcGVybWVzc2kgNzAwIHN1aSByZXBvc2l0b3J5IgogICAgcnVuX3N0ZXAgIiR7V1p9VXRlbnRlIFZlZWFtIiBzdGVwX3VzZXI7IHJjPSQ/CiAgICBDRkdfVkVFQU1fUEFTU1dPUkQ9IiIKICAgIHJldHVybiAkcmMKfQoKIyByaWVwaWxvZ28gZmluYWxlIG5lbCB0ZXJtaW5hbGU6IGEgY29sb3JpIGUgc2NvcnJldm9sZQp3aXphcmRfc3VtbWFyeSgpIHsKICAgIGxvY2FsIG5tIHcgZCBtbnQgc3ogcmYgb3duIHNjIG1wIGwKICAgIHNjPSQoc2Vzc2lvbl9jb3VudCk7IG1wPSQobXVsdGlwYXRoIC1sIDI+L2Rldi9udWxsIHwgZ3JlcCAtYyAnZG0tJykKICAgIGNsZWFyCiAgICBiYW5uZXIgIlJpZXBpbG9nbyIgInNlcnZlciAkKGhvc3RuYW1lKSAtIElQICQoaG9zdG5hbWUgLUkgMj4vZGV2L251bGwgfCB4YXJncykiCiAgICAoKCBEUllfUlVOICkpICYmIG91dGNvbWUgU0lNICJTaW11bGF6aW9uZTogbmVzc3VuYSBtb2RpZmljYSBlJyBzdGF0YSBlc2VndWl0YSIKICAgIGVjaG8gIkVzaXRvIGRlaSBwYXNzaToiCiAgICBwcmludGYgJyViJyAiJFdaX1JFUE9SVCIgfCB3aGlsZSBJRlM9IHJlYWQgLXIgbDsgZG8KICAgICAgICBjYXNlICRsIGluIConW09LXScqKSBvayAiJHtsIypdIH0iIDs7IConWyEhXScqKSB3YXJuICIke2wjKl0gfSIgOzsgKikgZXJyICIke2wjKl0gfSIgOzsgZXNhYwogICAgZG9uZQogICAgZWNobwogICAgaW5mbyAiaVNDU0k6ICRzYyBzZXNzaW9uaSAgLSAgbXVsdGlwYXRoOiAkbXAgZGlzcG9zaXRpdmkiCiAgICBpZiBbWyAtcyAkU1RBVEVfUkVQT1MgXV07IHRoZW4KICAgICAgICB3aGlsZSBJRlM9J3wnIHJlYWQgLXIgbm0gdyBkIG1udDsgZG8KICAgICAgICAgICAgaWYgbW91bnRwb2ludCAtcSAiJG1udCIgMj4vZGV2L251bGw7IHRoZW4KICAgICAgICAgICAgICAgIHN6PSQoZGYgLWggLS1vdXRwdXQ9c2l6ZSAiJG1udCIgMj4vZGV2L251bGwgfCB0YWlsIC1uIDEgfCB4YXJncykKICAgICAgICAgICAgICAgIHJmPSQoeGZzX2luZm8gIiRtbnQiIDI+L2Rldi9udWxsIHwgZ3JlcCAtcSAncmVmbGluaz0xJyAmJiBlY2hvICdyZWZsaW5rIHNpJyB8fCBlY2hvICdyZWZsaW5rIE5PJykKICAgICAgICAgICAgICAgIG93bj0kKHN0YXQgLWMgJyVVICVhJyAiJG1udCIgMj4vZGV2L251bGwpCiAgICAgICAgICAgICAgICBvayAiUmVwb3NpdG9yeSAkbm06ICRtbnQgICRzeiAgJHJmICAkb3duIgogICAgICAgICAgICBlbHNlIGVyciAiUmVwb3NpdG9yeSAkbm06ICRtbnQgTk9OIG1vbnRhdG8iOyBmaQogICAgICAgIGRvbmUgPCIkU1RBVEVfUkVQT1MiCiAgICBlbHNlIGluZm8gIk5lc3N1biByZXBvc2l0b3J5IHByZXBhcmF0byI7IGZpCiAgICBpZiBbWyAtbiAkR0VOX1BBU1NXT1JEIF1dOyB0aGVuCiAgICAgICAgZWNobwogICAgICAgIG91dGNvbWUgV0FSTiAiVXRlbnRlICRDRkdfVkVFQU1fVVNFUiAtIHBhc3N3b3JkOiAkR0VOX1BBU1NXT1JEICAgKGFubm90YWxhOiBzZXJ2ZSBpbiBWQlIpIgogICAgZmkKICAgIGVjaG8KICAgIHZlZWFtX2hpbnQKICAgIHBhdXNlCn0KCm9mZmVyX2luc3RhbGwoKSB7CiAgICAoKCBEUllfUlVOICkpICYmIHJldHVybiAwCiAgICBbWyAkU0VMRiA9PSAiJElOU1RBTExfUEFUSCIgXV0gJiYgcmV0dXJuIDAKICAgIGlmIFtbIC14ICRJTlNUQUxMX1BBVEggXV0gJiYgY21wIC1zICIkU0VMRiIgIiRJTlNUQUxMX1BBVEgiOyB0aGVuIHJldHVybiAwOyBmaQogICAgaWYgeWVzbm8gIkNvbWFuZG8gdnJlcG8tc2V0dXAuc2giICJJbnN0YWxsbyBsbyBzY3JpcHQgY29tZSBjb21hbmRvIGRpIHNpc3RlbWE/XG5cblBvdHJhaSB1c2FybG8gZGEgcXVhbHNpYXNpIGNhcnRlbGxhLCBhbmNoZSBkb3BvIHVuIHJpYXZ2aW86XG4gIHN1ZG8gdnJlcG8tc2V0dXAuc2ggICAgICAgICAgICAocXVlc3RvIG1lbnUpXG4gIHN1ZG8gdnJlcG8tc2V0dXAuc2ggc3RhdHVzICAgICAodmVyaWZpY2EpXG4gIHN1ZG8gdnJlcG8tc2V0dXAuc2ggbG9ja2Rvd24gICAoYmxpbmRhdHVyYSkiOyB0aGVuCiAgICAgICAgaWYgaW5zdGFsbCAtbyByb290IC1nIHJvb3QgLW0gMDc1NSAiJFNFTEYiICIkSU5TVEFMTF9QQVRIIjsgdGhlbiBvayAiSW5zdGFsbGF0byAkSU5TVEFMTF9QQVRIIjsgZWxzZSBlcnIgIkluc3RhbGxhemlvbmUgZGkgJElOU1RBTExfUEFUSCBub24gcml1c2NpdGEiOyBmaQogICAgZmkKfQoKIyBwYXNzbyBkZWwgd2l6YXJkOiBpbiBjYXNvIGRpIHByb2JsZW1pIGNoaWVkZSBzZSBwcm9zZWd1aXJlCnd6X3N0ZXAoKSB7CiAgICBsb2NhbCBsYWJlbD0kMTsgc2hpZnQKICAgICIkQCIKICAgIGxvY2FsIHJjPSQ/CiAgICBXWl9SRVBPUlQrPSIgICQoY2FzZSAkTEFTVF9SRVNVTFQgaW4gb2spIGVjaG8gJ1tPS10nOzsgYXZ2aXNpKSBlY2hvICdbISFdJzs7ICopIGVjaG8gJ1tYWF0nOzsgZXNhYykgJGxhYmVsXG4iCiAgICBpZiAoKCByYyAhPSAwICkpOyB0aGVuCiAgICAgICAgbm95ZXMgIlBhc3NvIG5vbiBjb21wbGV0YXRvIiAiXCIkbGFiZWxcIiBub24gZScgYW5kYXRvIGEgYnVvbiBmaW5lICh2ZWRpIGxlIHJpZ2hlIHJvc3NlIG5lbCB0ZXJtaW5hbGUpLlxuXG5Qcm9zZWd1aXJlIGNvbXVucXVlIGNvbiBpIHBhc3NpIHN1Y2Nlc3Npdmk/IiB8fCByZXR1cm4gMQogICAgZmkKICAgIHJldHVybiAwCn0KCndpemFyZF9mdWxsKCkgewogICAgbG9jYWwgdG90PTYKICAgIFdaX1JFUE9SVD0iIgogICAgbXNnICJDb25maWd1cmF6aW9uZSBndWlkYXRhIiAiU2VydmVyICQoaG9zdG5hbWUpICgkKGhvc3RuYW1lIC1JIDI+L2Rldi9udWxsIHwgeGFyZ3MpKSAtICQob3NfaW5mbyB8IGN1dCAtZCd8JyAtZjMpXG5Jbml0aWF0b3JOYW1lOiAkKHNlZCAtbiAncy9eSW5pdGlhdG9yTmFtZT0vL3AnIC9ldGMvaXNjc2kvaW5pdGlhdG9ybmFtZS5pc2NzaSAyPi9kZXYvbnVsbClcblxuJChzdGF0ZV9vdmVydmlldylcblxuQWxsYSBmaW5lOiByaWVwaWxvZ28gZSBwYXNzaSBkYSBmYXJlIGluIFZlZWFtLlxuJCggKChEUllfUlVOKSkgJiYgZWNobyAnU0lNVUxBWklPTkUgQVRUSVZBOiBtb3N0cmEgaSBjb21hbmRpIHNlbnphIGVzZWd1aXJsaS4nIHx8IGVjaG8gJ0xlIG1vZGlmaWNoZSB2ZW5nb25vIGFwcGxpY2F0ZSBkYXZ2ZXJvLicpIiB8fCByZXR1cm4KCiAgICBXWj0iUGFzc28gMS8kdG90IC0gIgogICAgd2l6YXJkX250cCB8fCByZXR1cm4KICAgIFNURVBfREVTQz0icGFjY2hldHRpIG9wZW4taXNjc2ksIHhmc3Byb2dzLCBwYXJ0ZWQsIG11bHRpcGF0aC10b29sczsgZnVzbyBvcmFyaW8gZSBOVFAiCiAgICB3el9zdGVwICJPcmEgZGkgc2lzdGVtYSBlIHBhY2NoZXR0aSIgcnVuX3N0ZXAgIiR7V1p9T3JhIGUgcGFjY2hldHRpIiBzdGVwX3ByZXBfYmFzZSB8fCByZXR1cm4KCiAgICBXWj0iUGFzc28gMi8kdG90IC0gIgogICAgd2l6YXJkX25ldHdvcmsgfHwgcmV0dXJuCiAgICBTVEVQX0RFU0M9IkluaXRpYXRvck5hbWUgZSBhdnZpbyBhdXRvbWF0aWNvIGRlbGxlIHNlc3Npb25pIgogICAgd3pfc3RlcCAiSW5pdGlhdG9yIGlTQ1NJIiBydW5fc3RlcCAiJHtXWn1Jbml0aWF0b3IgaVNDU0kiIHN0ZXBfaW5pdGlhdG9yIHx8IHJldHVybgoKICAgIFdaPSJQYXNzbyAzLyR0b3QgLSAiCiAgICBTVEVQX0RFU0M9ImRpc2NvdmVyeSBzdWkgcG9ydGFsaSwgc2NlbHRhIGRlbCB0YXJnZXQsIGxvZ2luIGNvbiByaWNvbm5lc3Npb25lIGF1dG9tYXRpY2EiCiAgICB3el9zdGVwICJMb2dpbiBhaSB0YXJnZXQiIHJ1bl9zdGVwICIke1dafVRhcmdldCBpU0NTSSIgc3RlcF90YXJnZXRzIHx8IHJldHVybgoKICAgIFdaPSJQYXNzbyA0LyR0b3QgLSAiCiAgICB3aXphcmRfbXVsdGlwYXRoIHx8IHJldHVybgogICAgU1RFUF9ERVNDPSJtdWx0aXBhdGguY29uZiwgc2Vydml6aW8gbXVsdGlwYXRoZCwgdmVyaWZpY2EgZGVpIHBlcmNvcnNpIgogICAgd3pfc3RlcCAiTXVsdGlwYXRoIiBydW5fc3RlcCAiJHtXWn1NdWx0aXBhdGgiIHN0ZXBfbXVsdGlwYXRoIHx8IHJldHVybgoKICAgIFdaPSJQYXNzbyA1LyR0b3QgLSAiCiAgICBMQVNUX1JFU1VMVD0ib2siCiAgICB3el9zdGVwICJMVU4gZSByZXBvc2l0b3J5IiB3aXphcmRfbHVucyB8fCByZXR1cm4KCiAgICBXWj0iUGFzc28gNi8kdG90IC0gIgogICAgd3pfc3RlcCAiVXRlbnRlIFZlZWFtIiB3aXphcmRfdXNlciB8fCByZXR1cm4KCiAgICBXWj0iIgogICAgc2F2ZV9jb25maWcKICAgIG9mZmVyX2luc3RhbGwKICAgIHdpemFyZF9zdW1tYXJ5Cn0KCnN0ZXBfcHJlcF9iYXNlKCkgeyBsb2NhbCByYz0wOyBzdGVwX3BhY2thZ2VzIHx8IHJjPTE7IHN0ZXBfbnRwIHx8IHJjPTE7IHJldHVybiAkcmM7IH0KCndpemFyZF9tZW51KCkgewogICAgbG9jYWwgY2gKICAgIHdoaWxlIDo7IGRvCiAgICAgICAgV1o9IiIKICAgICAgICB3dF9zaXplCiAgICAgICAgY2g9JCh3dCAtLW9rLWJ1dHRvbiAiU2NlZ2xpIiAtLWNhbmNlbC1idXR0b24gIkVzY2kiIC0tdGl0bGUgInZyZXBvLXNldHVwIC0gbWVudSBwcmluY2lwYWxlIiAtLWRlZmF1bHQtaXRlbSAiJHtjaDotMX0iIC0tbWVudSAiU2VydmVyICQoaG9zdG5hbWUpICAoJChob3N0bmFtZSAtSSAyPi9kZXYvbnVsbCB8IHhhcmdzKSlcblNpbXVsYXppb25lOiAkKCAoKERSWV9SVU4pKSAmJiBlY2hvICdBVFRJVkEgKG5lc3N1bmEgbW9kaWZpY2EpJyB8fCBlY2hvICdubyAobGUgbW9kaWZpY2hlIHZlbmdvbm8gYXBwbGljYXRlKScpXG5cblByaW1hIGNvbmZpZ3VyYXppb25lOiB2b2NlIDEuIERvcG8gbCdhZ2dpdW50YSBpbiBWZWVhbTogdm9jZSA4LiIgIiRXVF9IIiAiJFdUX1ciICQoKFdUX0ggLSAxMCA8IDEzID8gV1RfSCAtIDEwIDogMTMpKSBcCiAgICAgICAgICAgIDEgIkNvbmZpZ3VyYXppb25lIGd1aWRhdGEgY29tcGxldGEgKGNvbnNpZ2xpYXRhKSIgXAogICAgICAgICAgICAyICJPcmEgZGkgc2lzdGVtYSBlIHBhY2NoZXR0aSIgXAogICAgICAgICAgICAzICJJbml0aWF0b3IgaVNDU0kiIFwKICAgICAgICAgICAgNCAiTG9naW4gYWkgdGFyZ2V0IGlTQ1NJIiBcCiAgICAgICAgICAgIDUgIk11bHRpcGF0aCIgXAogICAgICAgICAgICA2ICJQcmVwYXJhIExVTiAocGFydGl6aW9uZSwgWEZTLCBtb3VudCkiIFwKICAgICAgICAgICAgNyAiVXRlbnRlIFZlZWFtIGUgcGVybWVzc2kiIFwKICAgICAgICAgICAgOCAiQmxpbmRhdHVyYSAoZG9wbyBsJ2FnZ2l1bnRhIGluIFZlZWFtKSIgXAogICAgICAgICAgICA5ICJSaWFwcmkgcGVyIGFnZ2lvcm5hcmUgVmVlYW0gKHRlbXBvcmFuZW8pIiBcCiAgICAgICAgICAgIDEwICJEaXNjb25uZXR0aSB0YXJnZXQgaVNDU0kiIFwKICAgICAgICAgICAgMTEgIlN0YXRvIGUgdmVyaWZpY2EiIFwKICAgICAgICAgICAgMTIgIlNpbXVsYXppb25lOiAkKCAoKERSWV9SVU4pKSAmJiBlY2hvICdkaXNhdHRpdmEnIHx8IGVjaG8gJ2F0dGl2YScpIiBcCiAgICAgICAgICAgIDAgIkVzY2kiKSB8fCBicmVhawogICAgICAgIGNhc2UgJGNoIGluCiAgICAgICAgICAgIDEpIHdpemFyZF9mdWxsIDs7CiAgICAgICAgICAgIDIpIHdpemFyZF9udHAgJiYgcnVuX3N0ZXAgIk9yYSBlIHBhY2NoZXR0aSIgc3RlcF9wcmVwX2Jhc2UgOzsKICAgICAgICAgICAgMykgd2l6YXJkX25ldHdvcmsgJiYgcnVuX3N0ZXAgIkluaXRpYXRvciBpU0NTSSIgc3RlcF9pbml0aWF0b3IgOzsKICAgICAgICAgICAgNCkgeyBbWyAtbiAkQ0ZHX0lTQ1NJX1BPUlRBTFMgXV0gfHwgd2l6YXJkX25ldHdvcms7IH0gJiYgcnVuX3N0ZXAgIlRhcmdldCBpU0NTSSIgc3RlcF90YXJnZXRzIDs7CiAgICAgICAgICAgIDUpIHdpemFyZF9tdWx0aXBhdGggJiYgcnVuX3N0ZXAgIk11bHRpcGF0aCIgc3RlcF9tdWx0aXBhdGggOzsKICAgICAgICAgICAgNikgd2l6YXJkX2x1bnMgOzsKICAgICAgICAgICAgNykgd2l6YXJkX3VzZXIgOzsKICAgICAgICAgICAgOCkgcnVuX3N0ZXAgIkJsaW5kYXR1cmEiIHN0ZXBfbG9ja2Rvd24gOzsKICAgICAgICAgICAgOSkgcnVuX3N0ZXAgIlJpYXBlcnR1cmEgdGVtcG9yYW5lYSIgc3RlcF91bmxvY2sgOzsKICAgICAgICAgICAgMTApIHJ1bl9zdGVwICJEaXNjb25uZXNzaW9uZSB0YXJnZXQiIHN0ZXBfcmVtb3ZlX3RhcmdldHMgOzsKICAgICAgICAgICAgMTEpIHJ1bl9zdGVwICJTdGF0byBlIHZlcmlmaWNhIiBzdGVwX3N0YXR1cyA7OwogICAgICAgICAgICAxMikgRFJZX1JVTj0kKCgxIC0gRFJZX1JVTikpIDs7CiAgICAgICAgICAgIDApIGJyZWFrIDs7CiAgICAgICAgZXNhYwogICAgICAgIHNhdmVfY29uZmlnCiAgICBkb25lCiAgICBjbGVhcgp9CgojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0gTUFJTgp1c2FnZSgpIHsKICAgIGNhdCA8PEVPRgp2cmVwby1zZXR1cCAkVkVSU0lPTiAtIGhhcmRlbmVkIHJlcG9zaXRvcnkgVmVlYW0gc3UgVWJ1bnR1CgpVc286IHN1ZG8gJDAgW29wemlvbmldIFtjb21hbmRvXQoKQ29tYW5kaToKICB3aXphcmQgICAgICAgICAgbWVudSBpbnRlcmF0dGl2byAocHJlZGVmaW5pdG8gZGEgdGVybWluYWxlKQogIHByZXBhcmUgICAgICAgICBwYWNjaGV0dGksIE5UUCwgaW5pdGlhdG9yLCB0YXJnZXQsIG11bHRpcGF0aCwgdXRlbnRlIChMVU4gc29sbyBjb24gLS15ZXMpCiAgcGFja2FnZXMgfCBudHAgfCBpbml0aWF0b3IgfCB0YXJnZXRzIHwgbXVsdGlwYXRoIHwgdXNlciAgICBzaW5nb2xpIHBhc3NpCiAgbHVuICAgICAgICAgICAgIHByZXBhcmEgdW5hIExVTjogLS1kZXYgL2Rldi9zZFh8LS13d2lkIFcgIC0tbmFtZSBOT01FICBbLS1tb3VudCBQRVJDT1JTT10KICBsdW5zIC0teWVzICAgICAgcHJlcGFyYSB0dXR0ZSBsZSBMVU4gbGliZXJlIChub21pIGRhIExVTl9OQU1FUyBvIDxwcmVmaXNzbz5OTikKICBsb2NrZG93biAgICAgICAgYmxpbmRhdHVyYSBkb3BvIGwnYWdnaXVudGEgaW4gVkJSCiAgdW5sb2NrICAgICAgICAgIHJpYXBlcnR1cmEgdGVtcG9yYW5lYSBwZXIgYWdnaW9ybmFyZSBpIGNvbXBvbmVudGkgVmVlYW0gKHNvbG8gY29uc29sZSkKICByZW1vdmUtdGFyZ2V0cyAgbG9nb3V0IGVkIGVsaW1pbmF6aW9uZSBkZWkgdGFyZ2V0IChSRU1PVkVfVEFSR0VUUyBvIC0tdGFyZ2V0IElRTikKICBzdGF0dXMgICAgICAgICAgc3RhdG8gZSB2ZXJpZmljYQogIHNjYW4gICAgICAgICAgICBzdGF0byBpbiBmb3JtYXRvIG1hY2NoaW5hIChwZXIgbGEgR1VJKQogIGluc3RhbGwtYWNjZXNzICBpbnN0YWxsYSBsbyBzY3JpcHQgaW4gJElOU1RBTExfUEFUSCBlIGxhIHJlZ29sYSBzdWRvIHBlciBsYSBHVUkKICB2ZXJzaW9uCgpPcHppb25pOgogIC0tY29uZmlnIEZJTEUgICBjb25maWd1cmF6aW9uZSBLRVk9VkFMVUUgKC0gPSBzdGFuZGFyZCBpbnB1dCk7IHByZWRlZmluaXRhICRTQVZFRF9DT05GCiAgLS1kcnktcnVuICAgICAgIHNpbXVsYXppb25lOiBtb3N0cmEgY29zYSBmYXJlYmJlIHNlbnphIG1vZGlmaWNhcmUgbnVsbGEKICAtLXllcyAgICAgICAgICAgY29uZmVybWEgbGUgYXppb25pIGRpc3RydXR0aXZlIGluIG1vZGFsaXRhJyBub24gaW50ZXJhdHRpdmEKICAtLWd1aSAgICAgICAgICAgb3V0cHV0IHNlbXBsaWNlIHBlciBsYSBHVUksIG5lc3N1bmEgZG9tYW5kYQoKTG9nOiAkTE9HX0ZJTEUKRU9GCn0KCm1haW4oKSB7CiAgICBsb2NhbCBjbWQ9IiIgYQogICAgd2hpbGUgKCggJCMgKSk7IGRvCiAgICAgICAgYT0kMTsgc2hpZnQKICAgICAgICBjYXNlICRhIGluCiAgICAgICAgICAgIC0tY29uZmlnKSBDT05GSUdfRklMRT0kezE6LX07IHNoaWZ0IDs7CiAgICAgICAgICAgIC0tZHJ5LXJ1bnwtLXNpbXVsYXRlKSBEUllfUlVOPTEgOzsKICAgICAgICAgICAgLS15ZXN8LXkpIEFTU1VNRV9ZRVM9MSA7OwogICAgICAgICAgICAtLWd1aSkgR1VJPTEgOzsKICAgICAgICAgICAgLS1kZXYpIE9QVF9ERVY9JHsxOi19OyBzaGlmdCA7OwogICAgICAgICAgICAtLXd3aWQpIE9QVF9XV0lEPSR7MTotfTsgc2hpZnQgOzsKICAgICAgICAgICAgLS1uYW1lKSBPUFRfTkFNRT0kezE6LX07IHNoaWZ0IDs7CiAgICAgICAgICAgIC0tbW91bnQpIE9QVF9NT1VOVD0kezE6LX07IHNoaWZ0IDs7CiAgICAgICAgICAgIC0tdGFyZ2V0KSBPUFRfVEFSR0VUPSR7MTotfTsgc2hpZnQgOzsKICAgICAgICAgICAgLWh8LS1oZWxwfGhlbHApIHVzYWdlOyBleGl0IDAgOzsKICAgICAgICAgICAgdmVyc2lvbnwtLXZlcnNpb24pIGVjaG8gIiRWRVJTSU9OIjsgZXhpdCAwIDs7CiAgICAgICAgICAgIC0qKSBlY2hvICJPcHppb25lIHNjb25vc2NpdXRhOiAkYSIgPiYyOyB1c2FnZSA+JjI7IGV4aXQgMiA7OwogICAgICAgICAgICAqKSBbWyAteiAkY21kIF1dICYmIGNtZD0kYSB8fCB7IGVjaG8gIkNvbWFuZG8gaW4gcGl1JzogJGEiID4mMjsgZXhpdCAyOyB9IDs7CiAgICAgICAgZXNhYwogICAgZG9uZQogICAgaWYgW1sgLXogJGNtZCBdXTsgdGhlbgogICAgICAgIGlmIFtbIC10IDAgJiYgLXQgMSBdXSAmJiAoKCAhIEdVSSApKTsgdGhlbiBjbWQ9d2l6YXJkOyBlbHNlIHVzYWdlOyBleGl0IDI7IGZpCiAgICBmaQogICAgcmVxdWlyZV9yb290ICIkY21kIgogICAgdG91Y2ggIiRMT0dfRklMRSIgMj4vZGV2L251bGwgJiYgY2htb2QgNjAwICIkTE9HX0ZJTEUiIDI+L2Rldi9udWxsCiAgICBsb2NhbCBxPSIiOyBbWyAkY21kID09IHNjYW4gXV0gJiYgcT0xCiAgICBpZiBbWyAtbiAkQ09ORklHX0ZJTEUgXV07IHRoZW4gaWYgW1sgLW4gJHEgXV07IHRoZW4gbG9hZF9jb25maWcgIiRDT05GSUdfRklMRSIgPi9kZXYvbnVsbDsgZWxzZSBsb2FkX2NvbmZpZyAiJENPTkZJR19GSUxFIjsgZmkKICAgIGVsaWYgW1sgLXIgJFNBVkVEX0NPTkYgXV07IHRoZW4gbG9hZF9jb25maWcgIiRTQVZFRF9DT05GIiA+L2Rldi9udWxsOyBmaQogICAgW1sgJGNtZCA9PSBzY2FuIF1dIHx8IHsgdmFsaWRhdGVfY29uZmlnIHx8IGV4aXQgMjsgfQogICAgaWYgW1sgJGNtZCA9PSB3aXphcmQgfHwgJGNtZCA9PSB1bmxvY2sgXV07IHRoZW4KICAgICAgICAoKCBHVUkgKSkgJiYgeyBlcnIgIklsIGNvbWFuZG8gJGNtZCByaWNoaWVkZSB1biB0ZXJtaW5hbGUiOyBleGl0IDI7IH0KICAgICAgICBjb21tYW5kIC12IHdoaXB0YWlsID4vZGV2L251bGwgMj4mMSB8fCBlbnN1cmVfcGtncyB3aGlwdGFpbCB8fCBkaWUgIndoaXB0YWlsIG5vbiBkaXNwb25pYmlsZSIKICAgICAgICBJTlRFUkFDVElWRT0xCiAgICAgICAgZXhwb3J0IE5FV1RfQ09MT1JTPSIkV1RfVEhFTUUiCiAgICBmaQogICAgW1sgJGNtZCA9PSBzY2FuIF1dIHx8IGluZm8gInZyZXBvLXNldHVwICRWRVJTSU9OIC0gY29tYW5kbyAkY21kJCggKChEUllfUlVOKSkgJiYgZWNobyAnIChTSU1VTEFaSU9ORSknKSIKICAgIGxvY2FsIHJjPTAKICAgIGNhc2UgJGNtZCBpbgogICAgICAgIHdpemFyZCkgd2l6YXJkX21lbnUgOzsKICAgICAgICBwcmVwYXJlKSBzdGVwX3ByZXBhcmUgfHwgcmM9MSA7OwogICAgICAgIHBhY2thZ2VzKSBzdGVwX3BhY2thZ2VzIHx8IHJjPTEgOzsKICAgICAgICBudHApIHN0ZXBfbnRwIHx8IHJjPTEgOzsKICAgICAgICBpbml0aWF0b3IpIHN0ZXBfaW5pdGlhdG9yIHx8IHJjPTEgOzsKICAgICAgICB0YXJnZXRzKSBzdGVwX3RhcmdldHMgfHwgcmM9MSA7OwogICAgICAgIG11bHRpcGF0aCkgc3RlcF9tdWx0aXBhdGggfHwgcmM9MSA7OwogICAgICAgIGx1bikKICAgICAgICAgICAgW1sgLW4gJHtPUFRfREVWOi0kT1BUX1dXSUR9IF1dIHx8IGRpZSAiSW5kaWNhcmUgLS1kZXYgbyAtLXd3aWQiCiAgICAgICAgICAgIGlmIFtbIC16ICRPUFRfTkFNRSBdXTsgdGhlbiBzY2FuX2x1bnM7IHI9JChmaW5kX2x1biAiJHtPUFRfREVWOi0kT1BUX1dXSUR9IikgJiYgSUZTPSd8JyByZWFkIC1yIF8gayB3IF8gPDw8IiRyIjsgT1BUX05BTUU9JChjb25maWd1cmVkX25hbWVfZm9yICIke3c6LX0iICIke2s6LX0iKSB8fCBPUFRfTkFNRT0kKHN1Z2dlc3RfbmFtZSk7IGZpCiAgICAgICAgICAgIGNvbmZpZ3VyZV9sdW4gIiR7T1BUX0RFVjotJE9QVF9XV0lEfSIgIiRPUFRfTkFNRSIgIiRPUFRfTU9VTlQiIHx8IHJjPTEgOzsKICAgICAgICBsdW5zKSAoKCBBU1NVTUVfWUVTICkpIHx8IGRpZSAiSWwgY29tYW5kbyBsdW5zIGZvcm1hdHRhIGkgZGlzY2hpOiBhZ2dpdW5nZXJlIC0teWVzIjsgc3RlcF9sdW5zX2F1dG8gfHwgcmM9MSA7OwogICAgICAgIHVzZXIpIHN0ZXBfdXNlciB8fCByYz0xIDs7CiAgICAgICAgbG9ja2Rvd24pIHN0ZXBfbG9ja2Rvd24gfHwgcmM9MSA7OwogICAgICAgIHVubG9jaykgc3RlcF91bmxvY2sgfHwgcmM9MSA7OwogICAgICAgIHJlbW92ZS10YXJnZXRzKSBzdGVwX3JlbW92ZV90YXJnZXRzIHx8IHJjPTEgOzsKICAgICAgICBzdGF0dXMpIHN0ZXBfc3RhdHVzIDs7CiAgICAgICAgc2Nhbikgc3RlcF9zY2FuOyBleGl0IDAgOzsKICAgICAgICBpbnN0YWxsLWFjY2Vzcykgc3RlcF9pbnN0YWxsX2FjY2VzcyB8fCByYz0xIDs7CiAgICAgICAgKikgZWNobyAiQ29tYW5kbyBzY29ub3NjaXV0bzogJGNtZCIgPiYyOyB1c2FnZSA+JjI7IGV4aXQgMiA7OwogICAgZXNhYwogICAgKCggcmMgPT0gMCAmJiBFUlJPUlMgPiAwICkpICYmIHJjPTEKICAgIGlmIFtbICRjbWQgIT0gd2l6YXJkIF1dOyB0aGVuCiAgICAgICAgaWYgKCggcmMgPT0gMCApKTsgdGhlbiBvayAiRmluZTogJGNtZCBjb21wbGV0YXRvICgkV0FSTklOR1MgYXZ2aXNpKSI7IGVsc2UgZXJyICJGaW5lOiAkY21kIHRlcm1pbmF0byBjb24gZXJyb3JpICgkRVJST1JTIGVycm9yaSwgJFdBUk5JTkdTIGF2dmlzaSkiOyBmaQogICAgZmkKICAgIGV4aXQgJHJjCn0KCm1haW4gIiRAIgo='
    $script:RemoteScript = '/usr/local/sbin/vrepo-setup.sh'
    $script:KeyComment = 'vrepo-setup'

    function Get-ToolDefaultConfig {
        [ordered]@{
            Host              = ''
            Port              = 22
            SshUser           = ''
            SshKeyFile        = (Join-Path $env:USERPROFILE '.ssh\vrepo_ed25519')
            InitiatorName     = ''
            IscsiPortals      = @()
            IscsiPort         = 3260
            IscsiTargets      = @()
            OnlyListedPortals = $true
            ChapUser          = ''
            ChapPassword      = ''
            Multipath         = 'Automatico'
            MultipathProfile  = 'QNAP'
            MultipathAlias    = $true
            LunPrefix         = 'veeam-repo'
            LunNames          = @()
            MountBase         = '/mnt'
            Partition         = $true
            ForceFormat       = $false
            VeeamUser         = 'veeambck'
            NtpServers        = @()
            Timezone          = ''
            SshDisable        = $true
            LockVeeamPassword = $true
            LockdownForce     = $false
            RemoveTargets     = @()
            RemoveDiscovery   = $false
            ScriptPath        = ''
            LogDir            = (Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name + '\Log'))
            DryRun            = $true
        }
    }

    # ------------------------------------------------------------------ OpenSSH di Windows

    function Get-OpenSshExe([string]$Name) {
        $cands = @()
        if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) { $cands += (Join-Path $env:WINDIR "Sysnative\OpenSSH\$Name.exe") }
        $cands += (Join-Path $env:WINDIR "System32\OpenSSH\$Name.exe")
        foreach ($c in $cands) { if (Test-Path -LiteralPath $c) { return $c } }
        $cmd = Get-Command "$Name.exe" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd) { return $cmd.Source }
        $null
    }

    function Get-ToolPrereqIssues($Config) {
        $w = @()
        foreach ($n in @('ssh', 'ssh-keygen')) {
            if (-not (Get-OpenSshExe $n)) { $w += "$n.exe non trovato: installare il Client OpenSSH (Impostazioni > App > Funzionalita' facoltative, oppure Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0)." }
        }
        $w
    }

    # argomenti per la riga di comando di Windows (regole di CommandLineToArgvW)
    function Join-ProcessArgs([string[]]$List) {
        $out = foreach ($a in $List) {
            if ($a -eq '') { '""' }
            elseif ($a -notmatch '[\s"]') { $a }
            else { '"' + (($a -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
        }
        $out -join ' '
    }

    function Get-SshArgs($Config, [switch]$Batch, [switch]$Tty) {
        $a = @('-p', [string]$Config.Port, '-i', [string]$Config.SshKeyFile,
            '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=accept-new',
            '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=30')
        if ($Batch) { $a += @('-o', 'BatchMode=yes') }
        if ($Tty) { $a += '-t' }
        $a + @(('{0}@{1}' -f $Config.SshUser, $Config.Host))
    }

    # valore sicuro tra apici singoli per la shell remota
    function ConvertTo-ShQuote([string]$s) { "'" + $s.Replace("'", "'\''") + "'" }

    function Get-VrepoScriptBytes($Config) {
        if ($Config.ScriptPath) {
            $bytes = [System.IO.File]::ReadAllBytes([string]$Config.ScriptPath)
        } else {
            if ($script:VrepoB64 -like '__EMBED*') { throw 'vrepo-setup.sh non incorporato: generare il tool con python _lib/build.py oppure indicare il percorso dello script.' }
            $bytes = [Convert]::FromBase64String($script:VrepoB64)
        }
        $txt = [System.Text.Encoding]::UTF8.GetString($bytes).Replace("`r`n", "`n")
        [System.Text.Encoding]::UTF8.GetBytes($txt)
    }

    function Get-VrepoLocalVersion($Config) {
        try {
            $t = [System.Text.Encoding]::UTF8.GetString((Get-VrepoScriptBytes $Config))
            if ($t -match '(?m)^VERSION="([^"]+)"') { return $Matches[1] }
        } catch { }
        ''
    }

    function Get-YesNo($v) { if ($v) { 'yes' } else { 'no' } }

    # configurazione per vrepo-setup.sh (KEY="valore"), inviata su standard input
    function ConvertTo-VrepoConf($Config) {
        $mp = switch ([string]$Config.Multipath) { 'Si' { 'yes' } 'No' { 'no' } default { 'auto' } }
        $prof = if ([string]$Config.MultipathProfile -eq 'Generico') { 'generic' } else { 'qnap' }
        $map = [ordered]@{
            INITIATOR_NAME      = [string]$Config.InitiatorName
            ISCSI_PORTALS       = (@($Config.IscsiPortals) -join ' ')
            ISCSI_PORT          = [string]$Config.IscsiPort
            ISCSI_TARGETS       = (@($Config.IscsiTargets) -join ' ')
            ONLY_LISTED_PORTALS = (Get-YesNo $Config.OnlyListedPortals)
            CHAP_USER           = [string]$Config.ChapUser
            CHAP_PASSWORD       = [string]$Config.ChapPassword
            MULTIPATH           = $mp
            MULTIPATH_PROFILE   = $prof
            MULTIPATH_ALIAS     = (Get-YesNo $Config.MultipathAlias)
            LUN_PREFIX          = [string]$Config.LunPrefix
            LUN_NAMES           = (@($Config.LunNames) -join ';')
            MOUNT_BASE          = [string]$Config.MountBase
            PARTITION           = (Get-YesNo $Config.Partition)
            FORCE_FORMAT        = (Get-YesNo $Config.ForceFormat)
            VEEAM_USER          = [string]$Config.VeeamUser
            NTP_SERVERS         = (@($Config.NtpServers) -join ' ')
            TIMEZONE            = [string]$Config.Timezone
            SSH_DISABLE         = (Get-YesNo $Config.SshDisable)
            LOCK_VEEAM_PASSWORD = (Get-YesNo $Config.LockVeeamPassword)
            LOCKDOWN_FORCE      = (Get-YesNo $Config.LockdownForce)
            REMOVE_TARGETS      = (@($Config.RemoveTargets) -join ' ')
            REMOVE_DISCOVERY    = (Get-YesNo $Config.RemoveDiscovery)
            ADMIN_USER          = [string]$Config.SshUser
        }
        $lines = foreach ($k in $map.Keys) { '{0}="{1}"' -f $k, (([string]$map[$k]) -replace '[\r\n]', '') }
        ($lines -join "`n") + "`n"
    }

    # riga di vrepo-setup.sh --gui -> log del tool
    function Write-VrepoLine([string]$Line) {
        if ($Line -match '^\[(INFO|OK|WARN|ERR|STEP|SIM)\] (.*)$') {
            switch ($Matches[1]) {
                'OK' { Write-ToolLog $Matches[2] 'OK' }
                'WARN' { Write-ToolLog $Matches[2] 'WARN' }
                'ERR' { Write-ToolLog $Matches[2] 'ERROR' }
                'STEP' { Write-ToolLog $Matches[2] 'STEP' }
                'SIM' { Write-ToolLog ('[simulazione] ' + $Matches[2]) 'INFO' }
                default { Write-ToolLog $Matches[2] 'INFO' }
            }
        } elseif ($Line.Trim()) { Write-ToolLog ('  ' + $Line) 'INFO' }
    }

    # comando remoto non interattivo (chiave SSH, BatchMode); output riga per riga nel log o restituito
    function Invoke-VrepoRemote($Config, [string]$Command, [byte[]]$StdIn, [switch]$Capture) {
        $ssh = Get-OpenSshExe 'ssh'
        if (-not $ssh) { throw 'ssh.exe non trovato (Client OpenSSH di Windows).' }
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ssh
        $psi.Arguments = Join-ProcessArgs (@(Get-SshArgs $Config -Batch) + @($Command))
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $lines = New-Object System.Collections.Generic.List[string]
        try {
            $errTask = $p.StandardError.ReadToEndAsync()
            try {
                if ($StdIn) { $p.StandardInput.BaseStream.Write($StdIn, 0, $StdIn.Length); $p.StandardInput.BaseStream.Flush() }
            } catch { }
            try { $p.StandardInput.Close() } catch { }
            while ($null -ne ($line = $p.StandardOutput.ReadLine())) {
                $lines.Add($line)
                if (-not $Capture) { Write-VrepoLine $line }
            }
            $p.WaitForExit()
            [pscustomobject]@{ ExitCode = $p.ExitCode; Lines = $lines.ToArray(); StdErr = [string]$errTask.Result }
        } finally { $p.Dispose() }
    }

    # comando remoto in una finestra console (password SSH e/o sudo digitate dall'operatore)
    function Invoke-VrepoConsole($Config, [string]$Command, [switch]$Tty) {
        $ssh = Get-OpenSshExe 'ssh'
        if (-not $ssh) { throw 'ssh.exe non trovato (Client OpenSSH di Windows).' }
        $sshArgs = @(Get-SshArgs $Config -Tty:$Tty) + @($Command)
        $p = Start-Process -FilePath $ssh -ArgumentList (Join-ProcessArgs $sshArgs) -Wait -PassThru
        $p.ExitCode
    }

    function Get-SshFailureText($Result, $Config) {
        $e = [string]$Result.StdErr
        if ($e -match 'REMOTE HOST IDENTIFICATION HAS CHANGED') { return "La chiave host del server e' cambiata (reinstallato?). Se e' atteso: ssh-keygen -R $($Config.Host)" }
        if ($e -match 'Permission denied') { return 'Accesso con la chiave non riuscito: eseguire il passo Accesso.' }
        if ($e -match 'timed out|Connection refused|No route|Could not resolve') { return "Server non raggiungibile in SSH: $(($e.Trim() -split "`n")[-1])" }
        if ($e -match 'sudo: .*password' -or ($Result.Lines -join "`n") -match 'sudo: .*password') { return "Regola sudo del tool assente: eseguire il passo Accesso." }
        if ($e -match 'UNPROTECTED PRIVATE KEY|bad permissions') { return 'Permessi della chiave privata troppo aperti: usare una chiave nel profilo utente (.ssh).' }
        $t = $e.Trim()
        if ($t) { return ($t -split "`n")[-1] }
        "codice $($Result.ExitCode)"
    }

    # ------------------------------------------------------------------ verifica configurazione

    function Test-ToolConfig($Config, [switch]$Scan) {
        $e = @()
        if ([string]$Config.Host -notmatch '^[A-Za-z0-9.:_-]+$') { $e += 'Indicare il server (IP o nome).' }
        if ([string]$Config.SshUser -notmatch '^[a-z_][a-z0-9_-]{0,31}$') { $e += "Indicare l'utente amministratore del server (minuscole, numeri, _ e -)." }
        if (-not $Config.SshKeyFile) { $e += 'Indicare il percorso della chiave SSH (viene creata se non esiste).' }
        if (-not (Get-OpenSshExe 'ssh')) { $e += 'Client OpenSSH di Windows non installato (ssh.exe).' }
        if ($Config.ScriptPath -and -not (Test-Path -LiteralPath $Config.ScriptPath)) { $e += "Script non trovato: $($Config.ScriptPath)" }
        foreach ($p in @($Config.IscsiPortals) + @($Config.NtpServers)) { if ($p -notmatch '^[A-Za-z0-9.:_-]+$') { $e += "Indirizzo non valido: $p" } }
        if ($Config.InitiatorName -and [string]$Config.InitiatorName -notmatch '^(iqn\.\d{4}-\d{2}\.|eui\.|naa\.)\S+$') { $e += 'InitiatorName non valido (es. iqn.2004-10.com.ubuntu:01:vrepo01).' }
        foreach ($t in @($Config.IscsiTargets) + @($Config.RemoveTargets)) { if ($t -match '\s|\|') { $e += "Target non valido: $t" } }
        if ([string]$Config.VeeamUser -notmatch '^[a-z_][a-z0-9_-]{0,31}$') { $e += "Utente Veeam non valido: $($Config.VeeamUser)" }
        if ([string]$Config.MountBase -notmatch '^/[A-Za-z0-9/._-]+$' -or [string]$Config.MountBase -match '\.\.|/$') { $e += "Cartella dei punti di mount non valida: $($Config.MountBase)" }
        if ([string]$Config.LunPrefix -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,28}$') { $e += 'Prefisso dei nomi LUN non valido.' }
        foreach ($n in @($Config.LunNames)) { if ($n -notmatch '^[^=\s]+=[A-Za-z0-9][A-Za-z0-9._-]{0,31}$') { $e += "Nome LUN non valido (formato WWID=nome): $n" } }
        if ($Config.Timezone -and [string]$Config.Timezone -notmatch '^[A-Za-z0-9/_+-]+$') { $e += 'Fuso orario non valido.' }
        if ([string]$Config.ChapUser + [string]$Config.ChapPassword -match '[\r\n]') { $e += 'Credenziali CHAP non valide.' }
        if ($Scan) { return $e }
        if (-not $Config.LogDir) { $e += 'Indicare la cartella dei log.' }
        if ($State.Headless -and -not $User) { $e += 'Con -NoGui indicare i passi da eseguire con -User (es. -User Pacchetti,NTP,Initiator,Target,Multipath).' }
        $e
    }

    # ------------------------------------------------------------------ analisi

    function New-VrepoItem([string]$Key, [string]$Name, [string]$Step, [string]$Detail, [string]$Status, [bool]$Selectable) {
        [pscustomobject]@{
            Key = $Key; Utente = $Name; SID = ''; Origine = $Detail
            Passo = $Name; Dettaglio = $Detail; Dispositivo = ''; Dimensione = ''; Percorsi = ''; Nome = ''; Mount = ''
            Stato = $Status; Selectable = $Selectable; Step = $Step; Device = ''; LunName = ''; Wwid = ''
        }
    }

    function Format-Bytes([string]$b) {
        $n = 0.0
        if (-not [double]::TryParse($b, [ref]$n) -or $n -le 0) { return '' }
        $u = @('B', 'KB', 'MB', 'GB', 'TB', 'PB'); $i = 0
        while ($n -ge 1024 -and $i -lt $u.Count - 1) { $n /= 1024; $i++ }
        '{0:N1} {1}' -f $n, $u[$i]
    }

    function Get-ToolItems($Config) {
        Write-ToolLog "Analisi di $($Config.SshUser)@$($Config.Host)" 'STEP'
        $items = New-Object System.Collections.Generic.List[object]
        $local = Get-VrepoLocalVersion $Config
        $scan = $null; $why = ''
        if (-not (Test-Path -LiteralPath $Config.SshKeyFile)) { $why = 'chiave SSH non ancora creata' }
        else {
            try {
                $r = Invoke-VrepoRemote -Config $Config -Command "sudo -n $script:RemoteScript --config - scan" -StdIn ([System.Text.Encoding]::UTF8.GetBytes((ConvertTo-VrepoConf $Config))) -Capture
                if ($r.ExitCode -eq 0 -and ($r.Lines -match '^VER\|')) { $scan = $r.Lines }
                else { $why = Get-SshFailureText $r $Config }
            } catch { $why = $_.Exception.Message }
        }
        $st = @{}; $luns = @(); $repos = @(); $targets = @(); $sessions = @(); $ver = ''; $init = ''; $hostInfo = ''
        foreach ($l in @($scan)) {
            $f = $l -split '\|'
            switch ($f[0]) {
                'VER' { $ver = $f[1] }
                'HOST' { $hostInfo = '{0}, {1}, IP {2}' -f $f[1], $f[2], $f[3] }
                'INITIATOR' { $init = $f[1] }
                'STEP' { $st[$f[1]] = @{ S = $f[2]; D = ($f[3..($f.Count - 1)] -join '|') } }
                'LUN' { $luns += , $f }
                'REPO' { $repos += , $f }
                'TARGET' { $targets += ('{0} @ {1}' -f $f[2], $f[1]) }
                'SESSION' { $sessions += ('{0} @ {1}' -f $f[2], $f[1]) }
            }
        }
        if ($scan) {
            Write-ToolLog "Server: $hostInfo" 'OK'
            if ($init) { Write-ToolLog "InitiatorName: $init (da autorizzare sul NAS/target)" 'INFO' }
            foreach ($t in $targets) { Write-ToolLog "Target scoperto: $t" 'INFO' }
            foreach ($t in $sessions) { Write-ToolLog "Sessione attiva: $t" 'INFO' }
        } else { Write-ToolLog "Stato del server non leggibile: $why" 'WARN' }

        # 1. accesso
        if ($scan) {
            if ($ver -eq $local) { $items.Add((New-VrepoItem 'ACCESS' 'Accesso' 'ACCESS' "Chiave e regola sudo attive, script $ver" 'Fatto' $true)) }
            else { $items.Add((New-VrepoItem 'ACCESS' 'Accesso' 'ACCESS' "Script sul server $ver, nel tool $local`: rieseguire per aggiornarlo" 'Pronto' $true)) }
        } else {
            $items.Add((New-VrepoItem 'ACCESS' 'Accesso' 'ACCESS' "Da eseguire per primo ($why): chiede password SSH e sudo in una console" 'Pronto' $true))
        }
        $steps = @(
            , @('PACKAGES', 'Pacchetti', 'packages', 'open-iscsi, xfsprogs, parted, multipath-tools')
            , @('NTP', 'NTP', 'ntp', 'Fuso orario, server NTP, sincronizzazione')
            , @('INITIATOR', 'Initiator', 'initiator', 'InitiatorName e node.startup automatico')
            , @('TARGETS', 'Target', 'targets', 'Discovery e login sui portali indicati')
            , @('MULTIPATH', 'Multipath', 'multipath', 'multipath.conf e alias')
        )
        foreach ($s in $steps) {
            $d = $s[3]; $stato = 'Da verificare'
            if ($scan -and $st.ContainsKey($s[0])) {
                $d = $st[$s[0]].D
                $stato = if ($st[$s[0]].S -eq 'ok') { 'Fatto' } else { 'Pronto' }
            }
            if ($s[0] -eq 'INITIATOR' -and $init) { $d = "$init - $d" }
            if ($s[0] -eq 'TARGETS' -and $scan) { $d = "{0}; target scoperti: {1}" -f $d, $targets.Count }
            if ($s[0] -eq 'TARGETS' -and -not @($Config.IscsiPortals).Count) { $d = 'Indicare i portali del target nella configurazione'; $stato = 'Non configurato' }
            $items.Add((New-VrepoItem $s[0] $s[1] $s[2] $d $stato ($stato -ne 'Non configurato')))
        }

        # LUN viste dal server
        $used = @($repos | ForEach-Object { $_[1] })
        $reserved = New-Object System.Collections.Generic.List[string]
        $i = 1
        foreach ($f in $luns) {
            # LUN|dev|kname|wwid|byte|modello|percorsi|trasporto|stato|fstype|mount|nome
            $dev = $f[1]; $k = $f[2]; $wwid = $f[3]; $state = $f[8]; $fs = $f[9]; $mnt = $f[10]; $cur = $f[11]
            # stato prima del nome: i nomi si assegnano solo alle LUN utilizzabili
            $sel = $true; $stato = 'Pronto'
            switch ($state) {
                'libero' { }
                'configurato' { $stato = 'Fatto' }
                default {
                    if ($mnt -ne '-') { $stato = "In uso: montato su $mnt"; $sel = $false }
                    elseif ($Config.ForceFormat) { $stato = "DATI PRESENTI ($fs): verranno cancellati" }
                    else { $stato = "In uso ($fs): serve 'Consenti di formattare'"; $sel = $false }
                }
            }
            $name = ''
            if ($state -eq 'configurato' -and $cur -ne '-') { $name = $cur }
            elseif ($sel) {
                foreach ($e in @($Config.LunNames)) {
                    $kv = $e -split '=', 2
                    if ($kv[0] -in @($wwid, $k, $dev)) { $name = $kv[1] }
                }
                while (-not $name) {
                    $cand = '{0}{1:D2}' -f $Config.LunPrefix, $i; $i++
                    if ($cand -notin $used -and $cand -notin $reserved) { $name = $cand }
                }
                $reserved.Add($name)
            }
            $label = if ($name) { 'LUN:' + $name } else { 'LUN:' + $k }
            $mount = ''
            if ($state -eq 'configurato' -and $mnt -ne '-') { $mount = $mnt }
            elseif ($name) { $mount = '{0}/{1}' -f ([string]$Config.MountBase).TrimEnd('/'), $name }
            $it = New-VrepoItem ('LUN:' + $dev) $label 'LUN' ("$($f[5]) - $($f[7]) - WWID $wwid") $stato $sel
            $it.Dispositivo = $dev; $it.Dimensione = Format-Bytes $f[4]; $it.Percorsi = $f[6]; $it.Nome = $name; $it.Mount = $mount
            $it.Device = $dev; $it.LunName = $name; $it.Wwid = $wwid
            $items.Add($it)
        }
        if ($scan -and -not $luns.Count) {
            $items.Add((New-VrepoItem 'LUN:none' 'LUN' 'NONE' 'Nessun disco utilizzabile: eseguire Target (e Multipath), poi di nuovo Analizza' 'Non disponibile' $false))
        }

        $u = 'Da verificare'; $ud = "Utente $($Config.VeeamUser), password generata nel log, sudo temporaneo, permessi 700"
        if ($scan -and $st.ContainsKey('USER')) { $ud = $st['USER'].D; $u = if ($st['USER'].S -eq 'ok') { 'Fatto' } else { 'Pronto' } }
        $items.Add((New-VrepoItem 'USER' 'Utente' 'user' $ud $u $true))
        $ld = "Solo dopo l'aggiunta in VBR: via sudo, password bloccata, chiave e regola del tool rimosse"
        if ($Config.SshDisable) { $ld += ', SSH spento' }
        if ($scan -and $st.ContainsKey('LOCKDOWN')) { $ld += ' (' + $st['LOCKDOWN'].D + ')' }
        $items.Add((New-VrepoItem 'LOCKDOWN' 'Blindatura' 'lockdown' $ld 'Dopo VBR' $true))
        if (@($Config.RemoveTargets).Count) {
            $items.Add((New-VrepoItem 'REMOVE' 'Disconnessione' 'remove-targets' ('Logout ed eliminazione: ' + (@($Config.RemoveTargets) -join ', ')) 'Pronto' $true))
        }
        $items.ToArray()
    }

    # ------------------------------------------------------------------ esecuzione

    function Invoke-VrepoAccess($Config) {
        $key = [string]$Config.SshKeyFile
        if (-not (Test-Path -LiteralPath $key)) {
            $dir = Split-Path -Parent $key
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $kg = Get-OpenSshExe 'ssh-keygen'
            if (-not $kg) { throw 'ssh-keygen.exe non trovato (Client OpenSSH di Windows).' }
            $r = Invoke-ProcessCapture $kg ('-q -t ed25519 -N "" -C {0} -f {1}' -f $script:KeyComment, (Join-ProcessArgs @($key)))
            if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $key)) { throw "Creazione della chiave non riuscita: $($r.StdErr)" }
            Write-ToolLog "Chiave SSH creata: $key" 'OK'
        }
        $pubFile = "$key.pub"
        if (-not (Test-Path -LiteralPath $pubFile)) { throw "Chiave pubblica non trovata: $pubFile" }
        $pub = ((Get-Content -LiteralPath $pubFile -Raw) -split "`n")[0].Trim()
        $parts = $pub -split '\s+'
        if ($parts.Count -lt 2 -or $parts[0] -notmatch '^(ssh-|ecdsa-)') { throw "Chiave pubblica non valida: $pubFile" }
        $line = '{0} {1} {2}' -f $parts[0], $parts[1], $script:KeyComment

        $t = Invoke-VrepoRemote -Config $Config -Command 'true' -Capture
        if ($t.ExitCode -ne 0) {
            Write-ToolLog "Installazione della chiave: nella finestra console inserire la password SSH di $($Config.SshUser)" 'STEP'
            $cmd = "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && (grep -qF '$($parts[1])' ~/.ssh/authorized_keys || echo '$line' >> ~/.ssh/authorized_keys) && echo 'Chiave installata' && sleep 2"
            $rc = Invoke-VrepoConsole -Config $Config -Command $cmd
            if ($rc -ne 0) { throw "Installazione della chiave non riuscita (codice $rc): password errata o accesso SSH con password disattivato." }
            $t = Invoke-VrepoRemote -Config $Config -Command 'true' -Capture
            if ($t.ExitCode -ne 0) { throw "Accesso con la chiave ancora non riuscito: $(Get-SshFailureText $t $Config)" }
            Write-ToolLog 'Accesso con la chiave attivo' 'OK'
        } else { Write-ToolLog 'Accesso con la chiave gia'' attivo' 'OK' }

        $local = Get-VrepoLocalVersion $Config
        $v = Invoke-VrepoRemote -Config $Config -Command "sudo -n $script:RemoteScript version" -Capture
        if ($v.ExitCode -eq 0 -and (@($v.Lines)[-1]).Trim() -eq $local) {
            Write-ToolLog "vrepo-setup.sh $local gia' installato con la regola sudo" 'OK'
            return @{ Esito = 'OK'; Messaggio = "Accesso gia' configurato (script $local)" }
        }
        $up = Invoke-VrepoRemote -Config $Config -Command 'umask 077; cat > /tmp/vrepo-setup.sh && chmod 700 /tmp/vrepo-setup.sh' -StdIn (Get-VrepoScriptBytes $Config) -Capture
        if ($up.ExitCode -ne 0) { throw "Copia dello script non riuscita: $(Get-SshFailureText $up $Config)" }
        Write-ToolLog "Installazione dello script e della regola sudo: nella console inserire la password sudo di $($Config.SshUser)" 'STEP'
        $cmd = 'sudo bash /tmp/vrepo-setup.sh install-access; rc=$?; rm -f /tmp/vrepo-setup.sh; if [ $rc -ne 0 ]; then echo; echo ERRORE: vedere i messaggi sopra; sleep 15; else sleep 3; fi; exit $rc'
        $rc = Invoke-VrepoConsole -Config $Config -Command $cmd -Tty
        if ($rc -ne 0) { throw "Installazione sul server non riuscita (codice $rc)." }
        $v = Invoke-VrepoRemote -Config $Config -Command "sudo -n $script:RemoteScript version" -Capture
        if ($v.ExitCode -ne 0) { throw "Verifica non riuscita: $(Get-SshFailureText $v $Config)" }
        Write-ToolLog "vrepo-setup.sh $((@($v.Lines)[-1]).Trim()) installato in $script:RemoteScript" 'OK'
        @{ Esito = 'OK'; Messaggio = "Chiave, script $local e regola sudo installati" }
    }

    function Invoke-ToolItem($Config, $Item) {
        if ($Item.Step -eq 'ACCESS') {
            if ($Config.DryRun) { Write-ToolLog "Il passo Accesso viene eseguito anche in simulazione: installa solo chiave, script e regola sudo." 'INFO' }
            return (Invoke-VrepoAccess $Config)
        }
        $cmd = [string]$Item.Step
        if ($Item.Step -eq 'LUN') {
            $cmd = 'lun --dev {0} --name {1} --mount {2}' -f (ConvertTo-ShQuote $Item.Device), (ConvertTo-ShQuote $Item.LunName), (ConvertTo-ShQuote $Item.Mount)
        }
        $dry = if ($Config.DryRun) { '--dry-run ' } else { '' }
        $remote = "sudo -n $script:RemoteScript --config - --gui $dry$cmd 2>&1"
        $r = Invoke-VrepoRemote -Config $Config -Command $remote -StdIn ([System.Text.Encoding]::UTF8.GetBytes((ConvertTo-VrepoConf $Config)))
        $out = @($r.Lines)
        $last = @($out | Where-Object { $_ -match '^\[ERR\]' } | Select-Object -Last 1)
        $warn = 0
        $fine = @($out | Where-Object { $_ -match 'Fine: .*\((\d+) avvisi\)' } | Select-Object -Last 1)
        if ($fine.Count -and $fine[0] -match '\((\d+) avvisi\)') { $warn = [int]$Matches[1] }
        switch ($r.ExitCode) {
            0 {
                $msg = ''
                if ($Item.Step -eq 'user' -and ($out -match 'PASSWORD GENERATA')) { $msg = 'Password generata: vedere il log. ' }
                if ($Item.Step -eq 'lockdown' -and $Config.SshDisable -and -not $Config.DryRun) { $msg = "SSH spento: la GUI non si collega piu' (riapertura da console: sudo vrepo-setup.sh unlock). " }
                if ($Config.DryRun) { return @{ Esito = 'Simulato'; Messaggio = ($msg + 'Comandi mostrati nel log') } }
                if ($warn -gt 0) { return @{ Esito = 'Attenzione'; Messaggio = ($msg + "$warn avvisi: vedere il log") } }
                return @{ Esito = 'OK'; Messaggio = $msg.Trim() }
            }
            255 { return @{ Esito = 'Fallito'; Messaggio = (Get-SshFailureText $r $Config) } }
            2 { return @{ Esito = 'Fallito'; Messaggio = 'Configurazione rifiutata dallo script: vedere il log' } }
            default {
                if (($out -join "`n") -match 'sudo: .*password') { return @{ Esito = 'Fallito'; Messaggio = 'Regola sudo del tool assente: eseguire il passo Accesso' } }
                $m = if ($last.Count) { $last[0] -replace '^\[ERR\] ', '' } else { "codice $($r.ExitCode)" }
                return @{ Esito = 'Fallito'; Messaggio = $m }
            }
        }
    }
    #endregion
}

#region SPECIFICO: campi della configurazione e colonne
$ToolSchema = @(
    @{ Type = 'Section'; Label = 'Server vrepo (SSH)' }
    @{ Key = 'Host'; Label = 'Server'; Type = 'Text'; Help = 'IP o nome del server Ubuntu appena installato (rete di gestione).' }
    @{ Key = 'Port'; Label = 'Porta SSH'; Type = 'Int'; Min = 1; Max = 65535 }
    @{ Key = 'SshUser'; Label = 'Utente amministratore'; Type = 'Text'; Help = "Utente creato durante l'installazione di Ubuntu (con sudo). Al passo Accesso si inseriscono una volta la sua password SSH e quella di sudo in una finestra console." }
    @{ Key = 'SshKeyFile'; Label = 'Chiave SSH privata'; Type = 'File'; Help = 'Chiave dedicata al tool: se non esiste viene creata (ed25519) al passo Accesso. La blindatura la rimuove dal server.' }
    @{ Type = 'Section'; Label = 'iSCSI' }
    @{ Key = 'InitiatorName'; Label = 'InitiatorName'; Type = 'Text'; Help = "Vuoto = mantiene quello generato da Ubuntu (mostrato da Analizza, da autorizzare sul NAS). Es. iqn.2004-10.com.ubuntu:01:vrepo01" }
    @{ Key = 'IscsiPortals'; Label = 'Portali del target'; Type = 'List'; Help = 'IP del NAS/SAN separati da punto e virgola: uno per percorso, es. 10.10.1.10; 10.10.2.10. Con due o piu'' portali il multipath si attiva in automatico.' }
    @{ Key = 'IscsiPort'; Label = 'Porta iSCSI'; Type = 'Int'; Min = 1; Max = 65535 }
    @{ Key = 'IscsiTargets'; Label = 'Target (IQN)'; Type = 'List'; Help = 'IQN o caratteri jolly, es. iqn.2004-04.com.qnap:*:veeam*. Vuoto = tutti i target scoperti. I record degli altri target vengono eliminati, cosi'' al riavvio non si collega altro.' }
    @{ Key = 'OnlyListedPortals'; Label = 'Login solo sui portali indicati'; Type = 'Bool'; Help = "Il NAS annuncia il target su tutte le sue interfacce (anche la LAN di gestione): con questa opzione il login avviene solo sugli IP indicati sopra." }
    @{ Key = 'ChapUser'; Label = 'Utente CHAP'; Type = 'Text'; Help = 'Vuoto = nessuna autenticazione CHAP.' }
    @{ Key = 'ChapPassword'; Label = 'Password CHAP'; Type = 'Text'; Help = 'Attenzione: viene salvata in chiaro nel profilo JSON (non nel log). Lasciare vuoto se non serve.' }
    @{ Type = 'Section'; Label = 'Multipath' }
    @{ Key = 'Multipath'; Label = 'Multipath'; Type = 'Choice'; Choices = @('Automatico', 'Si', 'No'); Help = "Automatico: attivo se ci sono piu' portali o LUN viste su piu' percorsi." }
    @{ Key = 'MultipathProfile'; Label = 'Profilo'; Type = 'Choice'; Choices = @('QNAP', 'Generico'); Help = "QNAP: round-robin 0, multibus, alua, uid ID_SERIAL, failback immediate, no_path_retry fail. Generico: user_friendly_names e find_multipaths. /etc/multipath.conf esistente salvato in backup." }
    @{ Key = 'MultipathAlias'; Label = 'Alias multipath = nome della LUN'; Type = 'Bool'; Help = '/dev/mapper/<nome> invece di mpatha, mpathb...' }
    @{ Type = 'Section'; Label = 'LUN e repository' }
    @{ Key = 'LunPrefix'; Label = 'Prefisso dei nomi'; Type = 'Text'; Help = 'Nomi proposti per le LUN senza nome assegnato: <prefisso>01, <prefisso>02... Il nome e'' etichetta XFS (primi 12 caratteri), alias multipath e cartella di mount.' }
    @{ Key = 'LunNames'; Label = 'Nomi delle LUN'; Type = 'List'; Help = 'Associazioni WWID=nome o dispositivo=nome separate da punto e virgola, es. 36e843b6...=repo-giornaliero; sdc=repo-mensile. Il WWID si copia dalla scheda Passi dopo Analizza.' }
    @{ Key = 'MountBase'; Label = 'Cartella dei punti di mount'; Type = 'Text'; Help = 'Ogni LUN si monta in <cartella>/<nome>, es. /mnt/veeam-repo01. Il punto di mount vuoto e'' reso immutabile (chattr +i): se la LUN non si monta nessuno scrive sul disco di sistema.' }
    @{ Key = 'Partition'; Label = 'Crea una partizione GPT'; Type = 'Bool'; Help = 'Una partizione su tutto il disco (consigliato). Senza, XFS viene creato direttamente sul dispositivo.' }
    @{ Key = 'ForceFormat'; Label = 'Consenti di formattare LUN con dati'; Type = 'Bool'; Help = 'Disattivo: le LUN con filesystem, partizioni o firme esistenti non si toccano. Le LUN montate o in uso non si toccano mai.' }
    @{ Type = 'Section'; Label = 'Utente Veeam e sistema' }
    @{ Key = 'VeeamUser'; Label = 'Utente Veeam'; Type = 'Text'; Help = "Utente locale per le credenziali single-use in VBR. La password viene generata e mostrata nel log al passo Utente; la blindatura la blocca." }
    @{ Key = 'NtpServers'; Label = 'Server NTP'; Type = 'List'; Help = "Vuoto = predefiniti di Ubuntu. L'immutabilita' dipende da un orologio corretto: con rete isolata indicare un NTP interno (es. il domain controller)." }
    @{ Key = 'Timezone'; Label = 'Fuso orario'; Type = 'Text'; Help = 'Es. Europe/Rome. Vuoto = non modificare.' }
    @{ Type = 'Section'; Label = "Blindatura (dopo l'aggiunta del repository in VBR)" }
    @{ Key = 'SshDisable'; Label = 'Disattiva SSH'; Type = 'Bool'; Help = "Dopo la blindatura la GUI non si collega piu'. Per aggiornare i componenti Veeam: da console sudo vrepo-setup.sh unlock, poi di nuovo lockdown." }
    @{ Key = 'LockVeeamPassword'; Label = "Blocca la password dell'utente Veeam"; Type = 'Bool'; Help = 'Dopo l''aggiunta VBR usa i certificati: la password non serve piu''.' }
    @{ Key = 'LockdownForce'; Label = 'Blinda anche se Veeam non risulta installato'; Type = 'Bool'; Help = "Normalmente la blindatura si rifiuta se non trova /opt/veeam, per non chiudere fuori l'operatore prima dell'aggiunta in VBR." }
    @{ Key = 'RemoveTargets'; Label = 'Target da disconnettere'; Type = 'List'; Help = 'IQN o caratteri jolly: aggiunge il passo Disconnessione (logout ed eliminazione del nodo). Le LUN montate bloccano la disconnessione.' }
    @{ Key = 'RemoveDiscovery'; Label = 'Elimina anche la discovery del portale'; Type = 'Bool' }
    @{ Type = 'Section'; Label = 'Script, log e simulazione' }
    @{ Key = 'ScriptPath'; Label = 'vrepo-setup.sh alternativo'; Type = 'File'; Filter = 'Script bash (*.sh)|*.sh|Tutti i file (*.*)|*.*'; Help = 'Vuoto = la versione incorporata in questo tool (consigliato).' }
    @{ Key = 'LogDir'; Label = 'Cartella log e report'; Type = 'Folder' }
    @{ Key = 'DryRun'; Label = 'Simulazione (nessuna modifica)'; Type = 'Bool'; Help = "Attiva di default: ogni passo mostra i comandi che eseguirebbe sul server. Fa eccezione il passo Accesso, che installa chiave e script anche in simulazione (non tocca storage, rete o utenti)." }
)

$ToolColumns = @(
    @{ Name = 'Passo'; Header = 'Passo'; Weight = 9 }
    @{ Name = 'Dettaglio'; Header = 'Dettaglio'; Weight = 26 }
    @{ Name = 'Dispositivo'; Header = 'Dispositivo'; Weight = 10 }
    @{ Name = 'Dimensione'; Header = 'Dimensione'; Weight = 6 }
    @{ Name = 'Percorsi'; Header = 'Percorsi'; Weight = 5 }
    @{ Name = 'Nome'; Header = 'Nome'; Weight = 9 }
    @{ Name = 'Mount'; Header = 'Mount'; Weight = 11 }
    @{ Name = 'Stato'; Header = 'Stato'; Weight = 10 }
)
#endregion

#region CONFIGURAZIONE E INTERFACCIA (libreria _lib/toolkit)
. $Engine

# etichette dell'interfaccia: ogni tool puo' personalizzarle in $Tool
foreach ($kv in @{ ItemNoun = 'elementi'; ItemTab = 'Elementi'; StartLabel = 'Avvia'; RunningLabel = 'Operazione in corso'; CloseWarning = '' }.GetEnumerator()) {
    if (-not $Tool.ContainsKey($kv.Key)) { $Tool[$kv.Key] = $kv.Value }
}

$ToolDataDir = Join-Path $env:ProgramData ('FispaTools\' + $Tool.Name)
$DefaultConfigPath = Join-Path $ToolDataDir 'config.json'

function ConvertTo-ConfigValue($Field, $Value) {
    switch ($Field.Type) {
        'Int' { try { return [int]$Value } catch { return $null } }
        'Bool' { return [bool]$Value }
        'List' {
            if ($null -eq $Value) { return , @() }
            $arr = @(@($Value) | ForEach-Object { "$_" -split '[;\r\n]+' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            return , $arr
        }
        'Choice' {
            if (@($Field.Choices) -contains [string]$Value) { return [string]$Value }
            return $null
        }
        default {
            if ($null -eq $Value) { return '' }
            return [string]$Value
        }
    }
}

function Read-ToolConfig([string]$Path) {
    $cfg = Get-ToolDefaultConfig
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        $loaded = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($f in $ToolSchema) {
            if (-not $f.Key) { continue }
            $p = $loaded.PSObject.Properties[$f.Key]
            if ($p) {
                $v = ConvertTo-ConfigValue $f $p.Value
                if ($null -ne $v) { $cfg[$f.Key] = $v }
            }
        }
    }
    $cfg
}

function Save-ToolConfig($Config, [string]$Path) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # i campi Password non finiscono mai su disco: vanno digitati a ogni esecuzione
    $save = [ordered]@{}
    $secret = @($ToolSchema | Where-Object { $_.Type -eq 'Password' -and $_.Key } | ForEach-Object { $_.Key })
    foreach ($k in @($Config.Keys)) { if ($secret -notcontains $k) { $save[$k] = $Config[$k] } }
    $json = [pscustomobject]$save | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($true)))
}

function Initialize-ToolLog($Config) {
    $dir = [string]$Config.LogDir
    if (-not $dir) { $dir = Join-Path $ToolDataDir 'Log' }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $State.LogDir = $dir
    $State.LogFile = Join-Path $dir ('{0}_{1}.log' -f $Tool.Name, (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

# ------------------------------------------------------------------ modalita' senza GUI
if ($NoGui) {
    $cfgPath = $DefaultConfigPath
    if ($ConfigPath) {
        if (-not (Test-Path -LiteralPath $ConfigPath)) { Write-Error "File di configurazione non trovato: $ConfigPath"; exit 1 }
        $cfgPath = $ConfigPath
    }
    $Config = Read-ToolConfig $cfgPath
    if ($Simulate) { $Config.DryRun = $true }
    Initialize-ToolLog $Config
    Write-ToolLog "Configurazione: $cfgPath"
    foreach ($w in @(Get-ToolPrereqIssues $Config)) { Write-ToolLog $w 'WARN' }
    $errs = @(Test-ToolConfig $Config)
    if ($errs.Count) { foreach ($e in $errs) { Write-ToolLog $e 'ERROR' }; exit 1 }
    $items = @(Get-ToolItems -Config $Config | Where-Object { $_.Selectable })
    if ($User) { $items = @($items | Where-Object { $User -contains $_.Utente }) }
    if (-not $items.Count) { Write-ToolLog "Nessun elemento da elaborare ($($Tool.ItemNoun))." 'WARN'; exit 0 }
    $res = @(Invoke-ToolRun -Config $Config -Items $items)
    if (@($res | Where-Object { $_.Esito -eq 'Fallito' }).Count) { exit 2 }
    exit 0
}

# ------------------------------------------------------------------ GUI
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
# testo nitido sugli schermi ad alta densita' (prima di creare qualsiasi finestra)
try {
    if (-not ('FispaTools.Dpi' -as [type])) { Add-Type -Namespace FispaTools -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();' }
    [void][FispaTools.Dpi]::SetProcessDPIAware()
} catch { }
[System.Windows.Forms.Application]::EnableVisualStyles()

# ---------------------------------------------------------- tema grafico (comune a tutti i tool)
function New-UiColor([string]$Hex) { [System.Drawing.ColorTranslator]::FromHtml($Hex) }
$Ui = @{
    Bg = New-UiColor '#F6F7FB'; Surface = New-UiColor '#FFFFFF'; Surface2 = New-UiColor '#F1F4F9'; Border = New-UiColor '#E3E8F0'
    Text = New-UiColor '#0F172A'; Muted = New-UiColor '#64748B'; Accent = New-UiColor '#2563EB'; AccentDark = New-UiColor '#1D4ED8'; AccentSoft = New-UiColor '#DBEAFE'
    Header = New-UiColor '#0F172A'; HeaderText = New-UiColor '#F8FAFC'; HeaderMuted = New-UiColor '#94A3B8'
    Ok = New-UiColor '#16A34A'; OkSoft = New-UiColor '#DCFCE7'; Warn = New-UiColor '#B45309'; WarnSoft = New-UiColor '#FEF3C7'
    Err = New-UiColor '#DC2626'; ErrSoft = New-UiColor '#FEE2E2'; Sim = New-UiColor '#7C3AED'; SimSoft = New-UiColor '#EDE9FE'
    Info = New-UiColor '#0E7490'; InfoSoft = New-UiColor '#CFFAFE'; Neutral = New-UiColor '#475569'; NeutralSoft = New-UiColor '#E2E8F0'
    LogBg = New-UiColor '#0B1020'; LogText = New-UiColor '#CBD5E1'
}
$installed = @((New-Object System.Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name })
$Ui.FontName = if ($installed -contains 'Segoe UI Variable Text') { 'Segoe UI Variable Text' } else { 'Segoe UI' }
$Ui.FontSemi = if ($installed -contains 'Segoe UI Variable Display Semib') { 'Segoe UI Variable Display Semib' } elseif ($installed -contains 'Segoe UI Semibold') { 'Segoe UI Semibold' } else { $Ui.FontName }
$Ui.Font = New-Object System.Drawing.Font($Ui.FontName, 9.5)
$Ui.FontBold = New-Object System.Drawing.Font($Ui.FontSemi, 9.5)
$Ui.MonoName = if ($installed -contains 'Cascadia Mono') { 'Cascadia Mono' } else { 'Consolas' }

# Pulsanti piatti: Primary (azione principale), Secondary, Danger
function Set-UiButton($Button, [string]$Kind = 'Secondary') {
    $Button.FlatStyle = 'Flat'
    $Button.Cursor = [System.Windows.Forms.Cursors]::Hand
    $Button.Font = $Ui.FontBold
    $Button.Padding = New-Object System.Windows.Forms.Padding(10, 2, 10, 2)
    $Button.Margin = New-Object System.Windows.Forms.Padding(4, 3, 4, 3)
    if ($Button.Height -lt 32) { $Button.Height = 32 }
    $Button.UseVisualStyleBackColor = $false
    switch ($Kind) {
        'Primary' { $Button.BackColor = $Ui.Accent; $Button.ForeColor = [System.Drawing.Color]::White; $Button.FlatAppearance.BorderSize = 0; $Button.FlatAppearance.MouseOverBackColor = $Ui.AccentDark; $Button.FlatAppearance.MouseDownBackColor = $Ui.AccentDark }
        'Danger' { $Button.BackColor = $Ui.Surface; $Button.ForeColor = $Ui.Err; $Button.FlatAppearance.BorderColor = $Ui.ErrSoft; $Button.FlatAppearance.BorderSize = 1; $Button.FlatAppearance.MouseOverBackColor = $Ui.ErrSoft }
        default { $Button.BackColor = $Ui.Surface; $Button.ForeColor = $Ui.Text; $Button.FlatAppearance.BorderColor = $Ui.Border; $Button.FlatAppearance.BorderSize = 1; $Button.FlatAppearance.MouseOverBackColor = $Ui.Surface2 }
    }
}

# Colori della pillola di un esito
function Get-UiTone([string]$Status) {
    switch -Regex ($Status) {
        '^(OK|Conforme)' { return @($Ui.OkSoft, $Ui.Ok) }
        '^(Attenzione|Saltato|Da applicare)' { return @($Ui.WarnSoft, $Ui.Warn) }
        '^(Fallito|Critico)' { return @($Ui.ErrSoft, $Ui.Err) }
        '^(Simulato)' { return @($Ui.SimSoft, $Ui.Sim) }
        '^(Info|Pronto|In corso)' { return @($Ui.InfoSoft, $Ui.Info) }
        default { return @($Ui.NeutralSoft, $Ui.Neutral) }
    }
}

function New-UiRoundPath([System.Drawing.Rectangle]$R, [int]$Radius) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $Radius * 2
    $p.AddArc($R.X, $R.Y, $d, $d, 180, 90)
    $p.AddArc($R.Right - $d, $R.Y, $d, $d, 270, 90)
    $p.AddArc($R.Right - $d, $R.Bottom - $d, $d, $d, 0, 90)
    $p.AddArc($R.X, $R.Bottom - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    $p
}

function Show-Err([string]$m) { [void][System.Windows.Forms.MessageBox]::Show($m, $Tool.Title, 'OK', 'Error') }
function Show-Info([string]$m) { [void][System.Windows.Forms.MessageBox]::Show($m, $Tool.Title, 'OK', 'Information') }
function Confirm-UI([string]$m) { [System.Windows.Forms.MessageBox]::Show($m, $Tool.Title, 'YesNo', 'Question') -eq 'Yes' }

$script:CurrentConfigPath = $DefaultConfigPath
if ($ConfigPath) { $script:CurrentConfigPath = $ConfigPath }
try { $Config = Read-ToolConfig $script:CurrentConfigPath }
catch { Show-Err "Configurazione non leggibile, uso i valori predefiniti.`n$($_.Exception.Message)"; $Config = Get-ToolDefaultConfig }
Initialize-ToolLog $Config

$script:Running = $false
$script:CloseWhenDone = $false
$script:Handle = $null
$script:PS = $null
$script:Runspace = $null
$script:LastDone = $null

$form = New-Object System.Windows.Forms.Form
$form.Text = '{0} {1}' -f $Tool.Title, $Tool.Version
$form.Size = New-Object System.Drawing.Size(1150, 780)
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.StartPosition = 'CenterScreen'
$form.Font = $Ui.Font
$form.BackColor = $Ui.Bg
$form.ForeColor = $Ui.Text

# intestazione: titolo, versione, computer, modalita'
$header = New-Object System.Windows.Forms.Panel
$header.Dock = 'Top'
$header.Height = 68
$header.BackColor = $Ui.Header
$hdrBadge = New-Object System.Windows.Forms.Label
$hdrBadge.Text = (($Tool.Name -creplace '[^A-Z]', '') + 'FT').Substring(0, 2)
$hdrBadge.Size = New-Object System.Drawing.Size(40, 40)
$hdrBadge.Location = New-Object System.Drawing.Point(20, 14)
$hdrBadge.TextAlign = 'MiddleCenter'
$hdrBadge.BackColor = $Ui.Accent
$hdrBadge.ForeColor = [System.Drawing.Color]::White
$hdrBadge.Font = New-Object System.Drawing.Font($Ui.FontSemi, 11)
$hdrTitle = New-Object System.Windows.Forms.Label
$hdrTitle.Text = $Tool.Title
$hdrTitle.AutoSize = $true
$hdrTitle.Location = New-Object System.Drawing.Point(72, 12)
$hdrTitle.ForeColor = $Ui.HeaderText
$hdrTitle.Font = New-Object System.Drawing.Font($Ui.FontSemi, 14)
$hdrSub = New-Object System.Windows.Forms.Label
$hdrSub.Text = 'Versione {0}  -  {1}  -  {2}\{3}' -f $Tool.Version, $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME
$hdrSub.AutoSize = $true
$hdrSub.Location = New-Object System.Drawing.Point(74, 40)
$hdrSub.ForeColor = $Ui.HeaderMuted
$hdrMode = New-Object System.Windows.Forms.Label
$hdrMode.AutoSize = $false
$hdrMode.Size = New-Object System.Drawing.Size(210, 28)
$hdrMode.Anchor = 'Top, Right'
$hdrMode.TextAlign = 'MiddleCenter'
$hdrMode.Font = $Ui.FontBold
$header.Controls.AddRange(@($hdrBadge, $hdrTitle, $hdrSub, $hdrMode))
$header.Add_Resize({ $hdrMode.Location = New-Object System.Drawing.Point(($header.Width - $hdrMode.Width - 20), 20) })
$hdrBadge.Add_Paint({
    param($s, $e)
    $e.Graphics.SmoothingMode = 'AntiAlias'
    $e.Graphics.Clear($Ui.Header)
    $path = New-UiRoundPath (New-Object System.Drawing.Rectangle(0, 0, ($s.Width - 1), ($s.Height - 1))) 10
    $brush = New-Object System.Drawing.SolidBrush($Ui.Accent)
    $e.Graphics.FillPath($brush, $path)
    [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.Text, $s.Font, $s.ClientRectangle, [System.Drawing.Color]::White, [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter')
    $brush.Dispose(); $path.Dispose()
})

# chip della modalita': sola lettura, simulazione o esecuzione reale
function Update-ModeChip($Cfg) {
    $txt = 'ESECUZIONE REALE'; $bg = $Ui.Err; $fg = [System.Drawing.Color]::White
    if ($Cfg -and $Cfg.Contains('DryRun') -and $Cfg.DryRun) { $txt = 'SIMULAZIONE'; $bg = $Ui.Sim }
    if ($Tool.ReadOnly) { $txt = 'SOLA LETTURA'; $bg = $Ui.Ok }
    $hdrMode.Text = $txt; $hdrMode.BackColor = $bg; $hdrMode.ForeColor = $fg
}

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = 'Fill'
$tabs.DrawMode = 'OwnerDrawFixed'
$tabs.SizeMode = 'Fixed'
$tabs.ItemSize = New-Object System.Drawing.Size(170, 38)
$tabs.Padding = New-Object System.Drawing.Point(18, 6)
$tabs.Add_DrawItem({
    param($s, $e)
    $g = $e.Graphics
    $g.SmoothingMode = 'AntiAlias'
    $r = $s.GetTabRect($e.Index)
    $sel = $e.Index -eq $s.SelectedIndex
    $bgBrush = New-Object System.Drawing.SolidBrush($Ui.Bg)
    $g.FillRectangle($bgBrush, (New-Object System.Drawing.Rectangle(($r.X - 2), ($r.Y - 2), ($r.Width + 4), ($r.Height + 4))))
    $fg = $Ui.Muted
    if ($sel) {
        $fg = $Ui.Accent
        $lineBrush = New-Object System.Drawing.SolidBrush($Ui.Accent)
        $g.FillRectangle($lineBrush, (New-Object System.Drawing.Rectangle(($r.X + 14), ($r.Bottom - 3), ($r.Width - 28), 3)))
        $lineBrush.Dispose()
    }
    $font = $Ui.Font
    if ($sel) { $font = $Ui.FontBold }
    [System.Windows.Forms.TextRenderer]::DrawText($g, $s.TabPages[$e.Index].Text, $font, $r, $fg, [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter')
    $bgBrush.Dispose()
})
$tabCfg = New-Object System.Windows.Forms.TabPage('Configurazione')
$tabPro = New-Object System.Windows.Forms.TabPage($Tool.ItemTab)
$tabLog = New-Object System.Windows.Forms.TabPage('Log')
$tabs.TabPages.AddRange(@($tabCfg, $tabPro, $tabLog))

# ---------------------------------------------------------- scheda Configurazione
$tlp = New-Object System.Windows.Forms.TableLayoutPanel
$tlp.Dock = 'Fill'
$tlp.AutoScroll = $true
$tlp.ColumnCount = 3
$tlp.Padding = New-Object System.Windows.Forms.Padding(24, 8, 24, 16)
$tlp.BackColor = $Ui.Surface
[void]$tlp.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
[void]$tlp.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
[void]$tlp.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
$tip = New-Object System.Windows.Forms.ToolTip
$Ctl = @{}
$row = 0
foreach ($f in $ToolSchema) {
    if ($f.Type -eq 'Section') {
        $sec = New-Object System.Windows.Forms.Label
        $sec.Text = $f.Label
        $sec.AutoSize = $true
        $sec.Text = $f.Label.ToUpperInvariant()
        $sec.Font = New-Object System.Drawing.Font($Ui.FontSemi, 9)
        $sec.ForeColor = $Ui.Accent
        $sec.Margin = New-Object System.Windows.Forms.Padding(0, 22, 0, 6)
        $tlp.Controls.Add($sec, 0, $row)
        $tlp.SetColumnSpan($sec, 3)
        $row++
        continue
    }
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $f.Label
    $lbl.AutoSize = $true
    $lbl.Anchor = 'Left'
    $lbl.Margin = New-Object System.Windows.Forms.Padding(3, 6, 12, 3)
    switch ($f.Type) {
        'Int' {
            $c = New-Object System.Windows.Forms.NumericUpDown
            $c.Minimum = [decimal]$f.Min
            $c.Maximum = [decimal]$f.Max
            $c.Width = 140
            $c.Anchor = 'Left'
        }
        'Choice' {
            $c = New-Object System.Windows.Forms.ComboBox
            $c.DropDownStyle = 'DropDownList'
            [void]$c.Items.AddRange([object[]]@($f.Choices))
            $c.Width = 240
            $c.Anchor = 'Left'
        }
        'Bool' {
            $c = New-Object System.Windows.Forms.CheckBox
            $c.AutoSize = $true
            $c.Anchor = 'Left'
        }
        'Password' {
            $c = New-Object System.Windows.Forms.TextBox
            $c.Anchor = 'Left, Right'
            $c.UseSystemPasswordChar = $true
        }
        default {
            $c = New-Object System.Windows.Forms.TextBox
            $c.Anchor = 'Left, Right'
        }
    }
    $tlp.Controls.Add($lbl, 0, $row)
    $tlp.Controls.Add($c, 1, $row)
    if ($f.Type -in @('Folder', 'File')) {
        $btn = New-Object System.Windows.Forms.Button
        $btn.Text = 'Sfoglia...'
        $btn.AutoSize = $true
        $btn.Tag = @{ Box = $c; Type = $f.Type; Filter = $f.Filter }
        $btn.Add_Click({
            param($s, $e)
            $t = $s.Tag
            if ($t.Type -eq 'Folder') {
                $d = New-Object System.Windows.Forms.FolderBrowserDialog
                $d.ShowNewFolderButton = $true
                if ($t.Box.Text -and (Test-Path -LiteralPath $t.Box.Text)) { $d.SelectedPath = $t.Box.Text }
                if ($d.ShowDialog() -eq 'OK') { $t.Box.Text = $d.SelectedPath }
            } else {
                $d = New-Object System.Windows.Forms.OpenFileDialog
                if ($t.Filter) { $d.Filter = $t.Filter }
                if ($d.ShowDialog() -eq 'OK') { $t.Box.Text = $d.FileName }
            }
        })
        $tlp.Controls.Add($btn, 2, $row)
    }
    if ($f.Help) { $tip.SetToolTip($lbl, $f.Help); $tip.SetToolTip($c, $f.Help) }
    $row++
    if ($f.Help) {
        $h = New-Object System.Windows.Forms.Label
        $h.Text = $f.Help
        $h.AutoSize = $true
        $h.MaximumSize = New-Object System.Drawing.Size(760, 0)
        $h.ForeColor = $Ui.Muted
        $h.Font = New-Object System.Drawing.Font($Ui.FontName, 8.5)
        $h.Margin = New-Object System.Windows.Forms.Padding(3, 0, 3, 6)
        $tlp.Controls.Add($h, 1, $row)
        $tlp.SetColumnSpan($h, 2)
        $row++
    }
    $Ctl[$f.Key] = $c
}
$tlp.RowCount = $row + 1

function Set-FormFromConfig($Cfg) {
    foreach ($f in $ToolSchema) {
        if (-not $f.Key) { continue }
        $c = $Ctl[$f.Key]
        $v = $Cfg[$f.Key]
        switch ($f.Type) {
            'Int' { $c.Value = [decimal][math]::Min([math]::Max([double]$v, [double]$f.Min), [double]$f.Max) }
            'Choice' { $c.SelectedItem = [string]$v; if ($c.SelectedIndex -lt 0 -and $c.Items.Count) { $c.SelectedIndex = 0 } }
            'Bool' { $c.Checked = [bool]$v }
            'List' { $c.Text = (@($v) -join '; ') }
            default { $c.Text = [string]$v }
        }
    }
}

function Get-ConfigFromForm {
    $cfg = Get-ToolDefaultConfig
    foreach ($f in $ToolSchema) {
        if (-not $f.Key) { continue }
        $c = $Ctl[$f.Key]
        switch ($f.Type) {
            'Int' { $cfg[$f.Key] = [int]$c.Value }
            'Choice' { $cfg[$f.Key] = [string]$c.SelectedItem }
            'Bool' { $cfg[$f.Key] = [bool]$c.Checked }
            'List' { $cfg[$f.Key] = ConvertTo-ConfigValue $f $c.Text }
            default { $cfg[$f.Key] = $c.Text.Trim() }
        }
    }
    $cfg
}

$cfgBar = New-Object System.Windows.Forms.FlowLayoutPanel
$cfgBar.Dock = 'Bottom'
$cfgBar.AutoSize = $true
$cfgBar.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 10)
$cfgBar.BackColor = $Ui.Bg
$btnSave = New-Object System.Windows.Forms.Button; $btnSave.Text = 'Salva'; $btnSave.AutoSize = $true
$btnSaveAs = New-Object System.Windows.Forms.Button; $btnSaveAs.Text = 'Salva come...'; $btnSaveAs.AutoSize = $true
$btnLoad = New-Object System.Windows.Forms.Button; $btnLoad.Text = 'Carica...'; $btnLoad.AutoSize = $true
$btnDefaults = New-Object System.Windows.Forms.Button; $btnDefaults.Text = 'Valori predefiniti'; $btnDefaults.AutoSize = $true
$lblCfg = New-Object System.Windows.Forms.Label; $lblCfg.AutoSize = $true; $lblCfg.Margin = New-Object System.Windows.Forms.Padding(12, 8, 3, 3)
$cfgBar.Controls.AddRange(@($btnSave, $btnSaveAs, $btnLoad, $btnDefaults, $lblCfg))
$tabCfg.Controls.Add($tlp)
$tabCfg.Controls.Add($cfgBar)
$tlp.BringToFront()

function Update-CfgLabel { $lblCfg.Text = "File: $script:CurrentConfigPath" }

$btnSave.Add_Click({
    try { Save-ToolConfig (Get-ConfigFromForm) $script:CurrentConfigPath; Update-CfgLabel; Show-Info "Configurazione salvata in`n$script:CurrentConfigPath" }
    catch { Show-Err "Salvataggio non riuscito: $($_.Exception.Message)" }
})
$btnSaveAs.Add_Click({
    $d = New-Object System.Windows.Forms.SaveFileDialog
    $d.Filter = 'Configurazione (*.json)|*.json'
    $d.InitialDirectory = $ToolDataDir
    $d.FileName = 'config.json'
    if ($d.ShowDialog() -eq 'OK') {
        try { Save-ToolConfig (Get-ConfigFromForm) $d.FileName; $script:CurrentConfigPath = $d.FileName; Update-CfgLabel }
        catch { Show-Err "Salvataggio non riuscito: $($_.Exception.Message)" }
    }
})
$btnLoad.Add_Click({
    $d = New-Object System.Windows.Forms.OpenFileDialog
    $d.Filter = 'Configurazione (*.json)|*.json'
    if (Test-Path -LiteralPath $ToolDataDir) { $d.InitialDirectory = $ToolDataDir }
    if ($d.ShowDialog() -eq 'OK') {
        try { Set-FormFromConfig (Read-ToolConfig $d.FileName); $script:CurrentConfigPath = $d.FileName; Update-CfgLabel }
        catch { Show-Err "Configurazione non valida: $($_.Exception.Message)" }
    }
})
$btnDefaults.Add_Click({ if (Confirm-UI 'Ripristinare i valori predefiniti? Le modifiche non salvate vanno perse.') { Set-FormFromConfig (Get-ToolDefaultConfig) } })

# ---------------------------------------------------------- scheda elementi (analisi e selezione)
$proBar = New-Object System.Windows.Forms.FlowLayoutPanel
$proBar.Dock = 'Top'
$proBar.AutoSize = $true
$proBar.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 10)
$proBar.BackColor = $Ui.Bg
$btnScan = New-Object System.Windows.Forms.Button; $btnScan.Text = 'Analizza'; $btnScan.AutoSize = $true
$btnAll = New-Object System.Windows.Forms.Button; $btnAll.Text = 'Seleziona tutti'; $btnAll.AutoSize = $true
$btnNone = New-Object System.Windows.Forms.Button; $btnNone.Text = 'Nessuno'; $btnNone.AutoSize = $true
$lblFilter = New-Object System.Windows.Forms.Label; $lblFilter.Text = 'Filtro:'; $lblFilter.AutoSize = $true; $lblFilter.Margin = New-Object System.Windows.Forms.Padding(16, 8, 3, 3)
$txtFilter = New-Object System.Windows.Forms.TextBox; $txtFilter.Width = 260; $txtFilter.Margin = New-Object System.Windows.Forms.Padding(3, 7, 3, 3)
$lblCount = New-Object System.Windows.Forms.Label; $lblCount.AutoSize = $true; $lblCount.Margin = New-Object System.Windows.Forms.Padding(16, 8, 3, 3)
$proBar.Controls.AddRange(@($btnScan, $btnAll, $btnNone, $lblFilter, $txtFilter, $lblCount))

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Dock = 'Fill'
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.AllowUserToResizeRows = $false
$grid.RowHeadersVisible = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.AutoSizeColumnsMode = 'Fill'
$grid.BackgroundColor = $Ui.Surface
$grid.BorderStyle = 'None'
$grid.CellBorderStyle = 'SingleHorizontal'
$grid.GridColor = $Ui.Border
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersBorderStyle = 'None'
$grid.ColumnHeadersHeightSizeMode = 'DisableResizing'
$grid.ColumnHeadersHeight = 38
$grid.ColumnHeadersDefaultCellStyle.BackColor = $Ui.Surface2
$grid.ColumnHeadersDefaultCellStyle.ForeColor = $Ui.Muted
$grid.ColumnHeadersDefaultCellStyle.Font = $Ui.FontBold
$grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $Ui.Surface2
$grid.ColumnHeadersDefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)
$grid.RowTemplate.Height = 32
$grid.DefaultCellStyle.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)
$grid.DefaultCellStyle.SelectionBackColor = $Ui.AccentSoft
$grid.DefaultCellStyle.SelectionForeColor = $Ui.Text
$grid.DefaultCellStyle.ForeColor = $Ui.Text
$grid.AlternatingRowsDefaultCellStyle.BackColor = New-UiColor '#FAFBFD'
# esito come pillola colorata
$grid.Add_CellPainting({
    param($s, $e)
    if ($e.RowIndex -lt 0 -or $e.ColumnIndex -lt 0) { return }
    if ($s.Columns[$e.ColumnIndex].Name -ne 'Esito') { return }
    $v = [string]$e.Value
    $e.PaintBackground($e.CellBounds, $true)
    if ($v) {
        $g = $e.Graphics
        $g.SmoothingMode = 'AntiAlias'
        $tone = Get-UiTone $v
        $sz = [System.Windows.Forms.TextRenderer]::MeasureText($v, $Ui.FontBold)
        $w = [math]::Min($e.CellBounds.Width - 12, $sz.Width + 18)
        $rect = New-Object System.Drawing.Rectangle(($e.CellBounds.X + 8), ($e.CellBounds.Y + [int](($e.CellBounds.Height - 22) / 2)), $w, 22)
        $path = New-UiRoundPath $rect 11
        $b = New-Object System.Drawing.SolidBrush($tone[0])
        $g.FillPath($b, $path)
        [System.Windows.Forms.TextRenderer]::DrawText($g, $v, $Ui.FontBold, $rect, $tone[1], [System.Windows.Forms.TextFormatFlags]'HorizontalCenter, VerticalCenter, EndEllipsis')
        $b.Dispose(); $path.Dispose()
    }
    $e.Handled = $true
})
$colSel = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn
$colSel.Name = 'Sel'; $colSel.HeaderText = ''; $colSel.Width = 32; $colSel.AutoSizeMode = 'None'
[void]$grid.Columns.Add($colSel)
foreach ($col in $ToolColumns) {
    $gc = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $gc.Name = $col.Name; $gc.HeaderText = $col.Header; $gc.ReadOnly = $true; $gc.FillWeight = $col.Weight
    [void]$grid.Columns.Add($gc)
}
$colEsito = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colEsito.Name = 'Esito'; $colEsito.HeaderText = 'Esito'; $colEsito.ReadOnly = $true; $colEsito.FillWeight = 8
[void]$grid.Columns.Add($colEsito)
$tabPro.Controls.Add($grid)
$tabPro.Controls.Add($proBar)
$grid.BringToFront()

function Update-Count {
    $sel = 0; $ok = 0
    foreach ($r in $grid.Rows) { if ($r.Tag.Selectable) { $ok++ }; if ($r.Cells['Sel'].Value -eq $true) { $sel++ } }
    $lblCount.Text = 'Selezionati {0} / {1} migrabili ({2} trovati)' -f $sel, $ok, $grid.Rows.Count
}

function Show-Items($Items) {
    $grid.Rows.Clear()
    foreach ($it in @($Items)) {
        $vals = New-Object System.Collections.Generic.List[object]
        # Preselect (facoltativo nell'elemento): la riga parte gia' spuntata
        $vals.Add([bool]($it.Selectable -and $it.Preselect))
        foreach ($col in $ToolColumns) { $vals.Add([string]$it.($col.Name)) }
        $vals.Add('')
        $idx = $grid.Rows.Add($vals.ToArray())
        $r = $grid.Rows[$idx]
        $r.Tag = $it
        if (-not $it.Selectable) {
            $r.Cells['Sel'].ReadOnly = $true
            $r.DefaultCellStyle.ForeColor = $Ui.Muted
        } elseif ($it.Stato -ne 'Pronto') {
            $r.DefaultCellStyle.ForeColor = $Ui.Warn
        }
    }
    Update-Count
}

$grid.Add_CurrentCellDirtyStateChanged({ if ($grid.IsCurrentCellDirty) { [void]$grid.CommitEdit([System.Windows.Forms.DataGridViewDataErrorContexts]::Commit) } })
$grid.Add_CellValueChanged({ Update-Count })
$btnAll.Add_Click({
    $grid.EndEdit() | Out-Null
    foreach ($r in $grid.Rows) { if ($r.Visible -and $r.Tag.Selectable) { $r.Cells['Sel'].Value = $true } }
    Update-Count
})
$btnNone.Add_Click({
    $grid.EndEdit() | Out-Null
    foreach ($r in $grid.Rows) { $r.Cells['Sel'].Value = $false }
    Update-Count
})
$txtFilter.Add_TextChanged({
    $q = $txtFilter.Text.Trim()
    $grid.CurrentCell = $null
    foreach ($r in $grid.Rows) {
        if (-not $q) { $r.Visible = $true; continue }
        $hit = $false
        foreach ($cell in $r.Cells) { if ([string]$cell.Value -like "*$q*") { $hit = $true; break } }
        $r.Visible = $hit
    }
})
$btnScan.Add_Click({
    $cfg = Get-ConfigFromForm
    $errs = @(Test-ToolConfig $cfg -Scan)
    if ($errs.Count) { Show-Err ($errs -join "`n"); return }
    $form.UseWaitCursor = $true
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $items = @(Get-ToolItems -Config $cfg)
        Show-Items $items
        Write-ToolLog ('Analisi completata: {0} {1} trovati, {2} elaborabili.' -f $items.Count, $Tool.ItemNoun, @($items | Where-Object { $_.Selectable }).Count) 'OK'
    } catch {
        Write-ToolLog "Analisi non riuscita: $($_.Exception.Message)" 'ERROR'
        Show-Err "Analisi non riuscita:`n$($_.Exception.Message)"
    } finally { $form.UseWaitCursor = $false }
})

# ---------------------------------------------------------- scheda Log
$logBox = New-Object System.Windows.Forms.RichTextBox
$logBox.Dock = 'Fill'
$logBox.ReadOnly = $true
$logBox.WordWrap = $false
$logBox.BackColor = $Ui.LogBg
$logBox.ForeColor = $Ui.LogText
$logBox.BorderStyle = 'None'
$logBox.Font = New-Object System.Drawing.Font($Ui.MonoName, 9.5)
$tabLog.Controls.Add($logBox)

function Add-LogLine([string]$Text, [string]$Level) {
    $color = switch ($Level) {
        'OK' { New-UiColor '#4ADE80' }
        'WARN' { New-UiColor '#FBBF24' }
        'ERROR' { New-UiColor '#F87171' }
        'STEP' { New-UiColor '#60A5FA' }
        default { $Ui.LogText }
    }
    $logBox.SelectionStart = $logBox.TextLength
    $logBox.SelectionLength = 0
    $logBox.SelectionColor = $color
    $logBox.AppendText($Text + "`r`n")
    $logBox.SelectionColor = $logBox.ForeColor
    $logBox.ScrollToCaret()
}

# ---------------------------------------------------------- barra inferiore
$bottom = New-Object System.Windows.Forms.Panel
$bottom.Dock = 'Bottom'
$bottom.Height = 64
$bottom.BackColor = $Ui.Surface
# barra di avanzamento sottile (stessa interfaccia Maximum/Value di una ProgressBar)
$prog = New-Object System.Windows.Forms.Panel
$prog.Dock = 'Top'
$prog.Height = 4
$prog.BackColor = $Ui.Border
$progFill = New-Object System.Windows.Forms.Panel
$progFill.Dock = 'Left'
$progFill.Width = 0
$progFill.BackColor = $Ui.Accent
$prog.Controls.Add($progFill)
$script:ProgMax = 1
function Set-UiProgress([int]$Value, [int]$Max) {
    $script:ProgMax = [math]::Max(1, $Max)
    $v = [math]::Max(0, [math]::Min($Value, $script:ProgMax))
    $progFill.Width = [int]($prog.Width * $v / $script:ProgMax)
}
$runBar = New-Object System.Windows.Forms.FlowLayoutPanel
$runBar.Dock = 'Fill'
$runBar.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 0)
$btnStart = New-Object System.Windows.Forms.Button; $btnStart.Text = $Tool.StartLabel; $btnStart.Width = 160; $btnStart.Height = 30
$btnStart.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$btnCancel = New-Object System.Windows.Forms.Button; $btnCancel.Text = 'Annulla'; $btnCancel.Width = 100; $btnCancel.Height = 30; $btnCancel.Enabled = $false
$btnOpenLog = New-Object System.Windows.Forms.Button; $btnOpenLog.Text = 'Cartella log e report'; $btnOpenLog.AutoSize = $true; $btnOpenLog.Height = 30
$lblStatus = New-Object System.Windows.Forms.Label; $lblStatus.AutoSize = $true; $lblStatus.Margin = New-Object System.Windows.Forms.Padding(12, 11, 3, 3); $lblStatus.Text = 'Pronto.'; $lblStatus.ForeColor = $Ui.Muted
$runBar.Controls.AddRange(@($btnStart, $btnCancel, $btnOpenLog, $lblStatus))
$bottom.Controls.Add($runBar)
$bottom.Controls.Add($prog)
$runBar.BringToFront()

$form.Controls.Add($tabs)
$form.Controls.Add($bottom)
$form.Controls.Add($header)
$tabs.BringToFront()
foreach ($tp in @($tabCfg, $tabPro, $tabLog)) { $tp.BackColor = $Ui.Bg; $tp.Padding = New-Object System.Windows.Forms.Padding(0) }

# stile dei pulsanti
Set-UiButton $btnStart 'Primary'
Set-UiButton $btnScan 'Primary'
Set-UiButton $btnCancel 'Danger'
foreach ($b in @($btnOpenLog, $btnAll, $btnNone, $btnSave, $btnSaveAs, $btnLoad, $btnDefaults)) { Set-UiButton $b }
foreach ($c in $tlp.Controls) {
    if ($c -is [System.Windows.Forms.Button]) { Set-UiButton $c }
    elseif ($c -is [System.Windows.Forms.TextBox]) { $c.BorderStyle = 'FixedSingle' }
}
$lblCfg.ForeColor = $Ui.Muted
$lblCount.ForeColor = $Ui.Muted
# il chip della modalita' segue la casella Simulazione
if ($Ctl.ContainsKey('DryRun')) { $Ctl['DryRun'].Add_CheckedChanged({ Update-ModeChip (Get-ConfigFromForm) }) }
if ($Ctl.ContainsKey('Mode')) { $Ctl['Mode'].Add_SelectedIndexChanged({ $c = Get-ConfigFromForm; [void](Test-ToolConfig $c -Scan); Update-ModeChip $c }) }

function Set-Running([bool]$On) {
    $script:Running = $On
    $btnStart.Enabled = -not $On
    $btnScan.Enabled = -not $On
    $btnCancel.Enabled = $On
    $tlp.Enabled = -not $On
    $cfgBar.Enabled = -not $On
}

function Receive-ToolMessage($Msg) {
    switch ($Msg.T) {
        'log' { Add-LogLine $Msg.M $Msg.L }
        'prog' {
            Set-UiProgress ([int]$Msg.C) ([int]$Msg.N)
            $lblStatus.Text = "In corso: $($Msg.M)"
        }
        'row' {
            foreach ($r in $grid.Rows) {
                if ($r.Tag.Key -eq $Msg.K) {
                    $r.Cells['Esito'].Value = $Msg.E
                    break
                }
            }
        }
        'done' { $script:LastDone = $Msg }
    }
}

function Receive-AllMessages {
    $msg = $null
    while ($State.Queue.TryDequeue([ref]$msg)) { Receive-ToolMessage $msg }
}

function Complete-Run {
    $h = $script:Handle
    $script:Handle = $null
    try { [void]$script:PS.EndInvoke($h) } catch { Write-ToolLog "Errore interno: $($_.Exception.Message)" 'ERROR' }
    foreach ($e in @($script:PS.Streams.Error)) { Write-ToolLog "Errore interno: $e" 'ERROR' }
    try { $script:PS.Dispose(); $script:Runspace.Close(); $script:Runspace.Dispose() } catch { }
    Receive-AllMessages
    Set-Running $false
    Set-UiProgress $script:ProgMax $script:ProgMax
    if ($script:LastDone) {
        $lblStatus.Text = $script:LastDone.S
        if (-not $script:CloseWhenDone) {
            $txt = "Operazione terminata.`n`n$($script:LastDone.S)"
            if ($script:LastDone.R) { $txt += "`n`nReport: $($script:LastDone.R)" }
            if ($script:LastDone.F -gt 0) { Show-Err $txt } else { Show-Info $txt }
        }
    } else {
        $lblStatus.Text = 'Terminato con errori: vedere il log.'
    }
    if ($script:CloseWhenDone) { $form.Close() }
}

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.Add_Tick({
    Receive-AllMessages
    if ($script:Handle -and $script:Handle.IsCompleted) { Complete-Run }
})

$btnStart.Add_Click({
    $cfg = Get-ConfigFromForm
    $errs = @(Test-ToolConfig $cfg)
    if ($errs.Count) { Show-Err ($errs -join "`n"); return }
    $grid.EndEdit() | Out-Null
    $items = @(foreach ($r in $grid.Rows) { if ($r.Cells['Sel'].Value -eq $true -and $r.Tag.Selectable) { $r.Tag } })
    if (-not $items.Count) { Show-Info "Nessun elemento selezionato.`nScheda $($Tool.ItemTab): premere Analizza e spuntare $($Tool.ItemNoun) da elaborare."; $tabs.SelectedTab = $tabPro; return }
    $mode = 'ESECUZIONE REALE'
    if ($cfg.DryRun) { $mode = 'SIMULAZIONE (nessuna modifica)' }
    if ($Tool.ReadOnly) { $mode = 'SOLA LETTURA (nessuna modifica)' }
    $msg = "$($Tool.ItemTab) da elaborare: $($items.Count)`n"
    foreach ($k in $Tool.ConfirmKeys) { $msg += "$k : $(@($cfg[$k]) -join '; ')`n" }
    $msg += "`nModalita': $mode`n`nProcedere?"
    Update-ModeChip $cfg
    if (-not (Confirm-UI $msg)) { return }
    Initialize-ToolLog $cfg
    $State.Cancel = $false
    $script:LastDone = $null
    foreach ($r in $grid.Rows) { $r.Cells['Esito'].Value = '' }
    Set-Running $true
    $tabs.SelectedTab = $tabLog
    $script:Runspace = [runspacefactory]::CreateRunspace()
    $script:Runspace.Open()
    $script:Runspace.SessionStateProxy.SetVariable('Config', $cfg)
    $script:Runspace.SessionStateProxy.SetVariable('Items', $items)
    $script:Runspace.SessionStateProxy.SetVariable('State', $State)
    $script:Runspace.SessionStateProxy.SetVariable('Tool', $Tool)
    $script:PS = [powershell]::Create()
    $script:PS.Runspace = $script:Runspace
    [void]$script:PS.AddScript($Engine.ToString() + "`r`nInvoke-ToolRun -Config `$Config -Items `$Items | Out-Null")
    $script:Handle = $script:PS.BeginInvoke()
})

$btnCancel.Add_Click({
    $State.Cancel = $true
    $btnCancel.Enabled = $false
    Write-ToolLog "Annullamento richiesto: termino l'elemento in corso e mi fermo." 'WARN'
})

$btnOpenLog.Add_Click({ if ($State.LogDir -and (Test-Path -LiteralPath $State.LogDir)) { Start-Process explorer.exe $State.LogDir } })

$form.Add_FormClosing({
    param($s, $e)
    if ($script:Running) {
        $e.Cancel = $true
        if ($script:CloseWhenDone) { return }
        if (Confirm-UI "$($Tool.RunningLabel).`nInterrompere dopo l'elemento in corso e chiudere?$($Tool.CloseWarning)") {
            $State.Cancel = $true
            $script:CloseWhenDone = $true
            $btnCancel.Enabled = $false
            Write-ToolLog "Chiusura richiesta: attendo la fine dell'elemento in corso." 'WARN'
        }
    }
})

$form.Add_Shown({
    Set-FormFromConfig $Config
    Update-ModeChip $Config
    $hdrMode.Location = New-Object System.Drawing.Point(($header.Width - $hdrMode.Width - 20), 20)
    Update-CfgLabel
    Update-Count
    Write-ToolLog ('{0} {1} su {2} - log: {3}' -f $Tool.Title, $Tool.Version, $env:COMPUTERNAME, $State.LogFile) 'STEP'
    foreach ($w in @(Get-ToolPrereqIssues $Config)) { Write-ToolLog $w 'WARN' }
    $timer.Start()
})

[void]$form.ShowDialog()
$timer.Stop()
$form.Dispose()
#endregion
