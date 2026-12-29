# Construit l'installateur Windows de Pseudon : Pseudon-Installation.exe
#
# Messages sans accents : Windows PowerShell 5.1 lit un script sans marque
# d'ordre des octets en ANSI, ce qui abime tout caractere accentue.
#
#   .\windows\construire.ps1                          # passerelle de target\release
#   .\windows\construire.ps1 -Passerelle C:\...\pseudo-gateway.exe -Modele C:\...\model.onnx
#
# -Passerelle  un pseudo-gateway.exe x64 compile AVEC le detecteur de noms
#              (--features ner-integre) : sans lui, l'etape du modele echoue ici,
#              plutot que chez la personne qui installe.
# -Modele      un model.onnx deja telecharge. Sans ce parametre, il est
#              telecharge. Dans les deux cas son empreinte est verifiee.
# -Sortie      dossier ou ecrire l'installateur (defaut : windows\sortie).
#
# Demande Rust et Inno Setup 6.3 ou plus (winget install JRSoftware.InnoSetup).
param(
    [string]$Passerelle = '',
    [string]$Modele = '',
    [string]$Sortie = ''
)
$ErrorActionPreference = 'Stop'

$ici = $PSScriptRoot
$racine = Split-Path $ici -Parent
if (-not $Passerelle) { $Passerelle = Join-Path $racine 'target\release\pseudo-gateway.exe' }
if (-not $Sortie) { $Sortie = Join-Path $ici 'sortie' }
if (-not (Test-Path $Passerelle)) { throw "Passerelle introuvable : $Passerelle" }
$Passerelle = (Resolve-Path $Passerelle).Path
New-Item -ItemType Directory -Force $Sortie | Out-Null
$Sortie = (Resolve-Path $Sortie).Path

Write-Host '== Lanceur (pseudon.exe)'
Push-Location (Join-Path $ici 'lanceur')
try {
    cargo build --release --locked
    if ($LASTEXITCODE) { throw 'La compilation du lanceur a echoue.' }
} finally {
    Pop-Location
}

Write-Host '== Fichiers a installer'
$prep = Join-Path $ici 'preparation'
if (Test-Path $prep) { Remove-Item -Recurse -Force $prep }
$dossierModele = Join-Path $prep 'modele-ner'
New-Item -ItemType Directory -Force $dossierModele | Out-Null
Copy-Item $Passerelle (Join-Path $prep 'pseudo-gateway.exe')
Copy-Item (Join-Path $ici 'lanceur\target\release\pseudon.exe') $prep
if ($Modele) { Copy-Item $Modele (Join-Path $dossierModele 'model.onnx') }
$exe = Join-Path $prep 'pseudo-gateway.exe'

# La passerelle telecharge le modele s'il manque, verifie son empreinte, le
# charge et lui fait lire un texte temoin : l'adresse et l'empreinte ne sont
# ecrites qu'a un endroit, dans son code. NER_MODELE_DIR est impose : un .env
# de developpeur, plus haut dans l'arborescence, pourrait dire autre chose.
Write-Host '== Modele des noms (270 Mo)'
$env:NER_MODELE_DIR = $dossierModele
try {
    & $exe telecharger-modele
    if ($LASTEXITCODE) { throw 'Le modele des noms est absent ou invalide : installateur non construit.' }
} finally {
    Remove-Item Env:NER_MODELE_DIR
}

$version = ((& $exe --version) -split ' ')[-1]
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Version illisible : '$version'" }

$iss = Join-Path $ici 'pseudon.iss'
$debut = [IO.File]::ReadAllBytes($iss)[0..2]
if ($debut[0] -ne 0xEF -or $debut[1] -ne 0xBB -or $debut[2] -ne 0xBF) {
    throw 'pseudon.iss a perdu sa marque UTF-8 (EF BB BF) : Inno Setup abimerait les accents.'
}

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    $iscc = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $iscc) { throw 'Inno Setup 6 est introuvable. Installation : winget install JRSoftware.InnoSetup' }

Write-Host "== Installateur (Pseudon $version)"
& $iscc "/DVersion=$version" "/DSource=$prep" "/DSortie=$Sortie" $iss
if ($LASTEXITCODE) { throw "Inno Setup a echoue (code $LASTEXITCODE)." }

$resultat = Join-Path $Sortie 'Pseudon-Installation.exe'
$taille = [math]::Round((Get-Item $resultat).Length / 1MB)
Write-Host "Installateur : $resultat ($taille Mo)"
