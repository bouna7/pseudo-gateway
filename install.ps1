# Installe le binaire pseudo-gateway sur Windows (x64 ou ARM64).
#
# Messages sans accents : lance par "irm ... | iex", le script est decode en
# ANSI par PowerShell 5.1, ce qui abime tout caractere accentue.
#
#   irm https://github.com/bouna7/pseudo-gateway/releases/latest/download/install.ps1 | iex
#
# Variables : $env:VERSION (ex. v0.2.0, defaut : derniere release),
#             $env:INSTALL_DIR (defaut : %LOCALAPPDATA%\pseudo-gateway).
$ErrorActionPreference = 'Stop'

$repo = 'bouna7/pseudo-gateway'
$installDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'pseudo-gateway' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'x86_64' }
    'ARM64' { 'aarch64' }
    default { throw "Architecture non prise en charge : $($env:PROCESSOR_ARCHITECTURE)" }
}
$asset = "pseudo-gateway-$arch-pc-windows-msvc"
$base = if ($env:VERSION) { "https://github.com/$repo/releases/download/$($env:VERSION)" } else { "https://github.com/$repo/releases/latest/download" }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Telechargement de $asset.zip..."
    $zip = Join-Path $tmp "$asset.zip"
    $sums = Join-Path $tmp 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset.zip" -OutFile $zip
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums

    $line = Get-Content $sums | Where-Object { $_ -match " $([regex]::Escape("$asset.zip"))$" } | Select-Object -First 1
    $expected = if ($line) { ($line -split '\s+')[0] } else { '' }
    $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
    if (-not $expected -or $expected -ne $actual) { throw 'Empreinte SHA-256 invalide - installation annulee.' }

    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Copy-Item (Join-Path $tmp "$asset\pseudo-gateway.exe") $installDir -Force
    Copy-Item (Join-Path $tmp "$asset\.env.example") $installDir -Force
} finally {
    Remove-Item -Recurse -Force $tmp
}

$exe = Join-Path $installDir 'pseudo-gateway.exe'
Write-Host "Installe : $exe ($(& $exe --version))"
if (($env:Path -split ';') -notcontains $installDir) {
    Write-Host "Pour l'appeler depuis n'importe ou, ajoutez $installDir a votre PATH."
}
Write-Host @"

Demarrage rapide (dans le dossier de votre choix) :
  & '$exe' gen-keys | Out-File -Encoding ascii .env
  & '$exe'            # API sur http://localhost:8080

Noms de personnes et villes : sans Presidio, chaque texte est refuse tant que
vous n'avez pas choisi. Pour les masquer avec le detecteur integre (270 Mo) :
  & '$exe' telecharger-modele
  Add-Content .env 'NER_MOTEUR=integre'
"@
