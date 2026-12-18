<#
.SYNOPSIS
    Crea la versione "file unico" dell'installer FispaSSPR: Install-FispaSSPR.ps1 con l'applicazione incorporata.

.DESCRIPTION
    Comprime la cartella del pacchetto (app\, schema\, ...), ne calcola lo SHA-256 e accoda allo script
    dell'installer un blocco di commento con lo zip in base64 (righe da 64 KB, intestazione con SHA-256 e
    dimensione, riga di chiusura). L'installer riconosce il blocco, lo verifica e lo estrae da solo: per
    installare basta copiare e lanciare un solo file. Usato dalla pipeline .github/workflows/sspr.yml.

.PARAMETER Installer
    Script dell'installer da usare come base (senza pacchetto incorporato).

.PARAMETER PackageDir
    Cartella del pacchetto compilato: deve contenere app\FispaSSPR.exe e schema\.

.PARAMETER OutputPath
    File .ps1 da creare.

.EXAMPLE
    .\Build-SingleFile.ps1 -Installer .\Install-FispaSSPR.ps1 -PackageDir ..\dist -OutputPath ..\dist-single\Install-FispaSSPR.ps1

.NOTES
    Versione: 1.0.0
    Repo:     fispas/tools (active-directory/sspr/installer)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$PackageDir,
    [Parameter(Mandatory = $true)][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$Installer = (Resolve-Path -LiteralPath $Installer).Path
$PackageDir = (Resolve-Path -LiteralPath $PackageDir).Path
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (-not (Test-Path -LiteralPath (Join-Path $PackageDir 'app\FispaSSPR.exe')) -and -not (Test-Path -LiteralPath (Join-Path $PackageDir 'app/FispaSSPR.exe'))) {
    throw "app\FispaSSPR.exe non trovato in $PackageDir"
}
if ($OutputPath.StartsWith($PackageDir.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Il file di uscita non puo'' stare dentro la cartella del pacchetto.'
}

$src = [IO.File]::ReadAllText($Installer)
if ($src -match '(?m)^FISPASSPR-PAYLOAD') { throw 'L''installer contiene gia'' un pacchetto incorporato.' }

$zip = Join-Path ([IO.Path]::GetTempPath()) ('FispaSSPR-single-' + [guid]::NewGuid().ToString('N') + '.zip')
try {
    [IO.Compression.ZipFile]::CreateFromDirectory($PackageDir, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    $bytes = [IO.File]::ReadAllBytes($zip)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $sha = -join ($hasher.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $hasher.Dispose() }
    $b64 = [Convert]::ToBase64String($bytes)

    $dir = Split-Path -Parent $OutputPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # UTF-8 con BOM e CRLF: PowerShell 5.1 legge correttamente il file
    $w = New-Object System.IO.StreamWriter($OutputPath, $false, (New-Object System.Text.UTF8Encoding($true)))
    try {
        $w.NewLine = "`r`n"
        foreach ($l in ($src.TrimEnd() -split "`r?`n")) { $w.WriteLine($l) }
        $w.WriteLine()
        $w.WriteLine('# ------------------------------------------------------------------ pacchetto incorporato (generato da Build-SingleFile.ps1, non modificare)')
        $w.WriteLine('<#')
        $w.WriteLine("FISPASSPR-PAYLOAD sha256=$sha bytes=$($bytes.Length)")
        for ($i = 0; $i -lt $b64.Length; $i += 65536) { $w.WriteLine($b64.Substring($i, [Math]::Min(65536, $b64.Length - $i))) }
        $w.WriteLine('FISPASSPR-PAYLOAD-END')
        $w.WriteLine('#>')
    } finally { $w.Dispose() }

    Write-Output ('File unico creato: {0} ({1:N1} MB, pacchetto {2:N1} MB, SHA-256 {3})' -f $OutputPath, ((Get-Item -LiteralPath $OutputPath).Length / 1MB), ($bytes.Length / 1MB), $sha)
} finally {
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
}
