# Essaie l'installateur de bout en bout, comme le ferait un double-clic :
# installe, verifie que Pseudon tourne et masque un nom, reinstalle par-dessus,
# arrete, relance, desinstalle, et verifie ce qui reste.
#
# A NE LANCER QUE SUR UNE MACHINE D'ESSAI (celle de GitHub, une machine
# virtuelle) : il installe puis desinstalle vraiment. Il refuse de demarrer si
# Pseudon est deja installe, pour ne pas toucher a une installation qui sert.
#
#   .\windows\essai-installateur.ps1 [-Installateur C:\...\Pseudon-Installation.exe]
#
# Messages sans accents : voir construire.ps1.
param(
    [string]$Installateur = (Join-Path $PSScriptRoot 'sortie\Pseudon-Installation.exe')
)
$ErrorActionPreference = 'Stop'

$programme = Join-Path $env:LOCALAPPDATA 'Programs\Pseudon'
$donnees = Join-Path $env:LOCALAPPDATA 'Pseudon'
$lanceur = Join-Path $programme 'pseudon.exe'
$passerelle = Join-Path $programme 'pseudo-gateway.exe'
$cleRun = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$menu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Pseudon'

if (-not (Test-Path $Installateur)) { throw "Installateur introuvable : $Installateur" }
$Installateur = (Resolve-Path $Installateur).Path
if ((Test-Path $programme) -or (Test-Path $donnees)) {
    throw "Pseudon est deja installe sur ce poste ($programme ou $donnees) : cet essai installe puis desinstalle, il n'est pas fait pour un poste qui s'en sert."
}

function Etape([string]$titre) { Write-Host "== $titre" }
function Verifier([bool]$condition, [string]$quoi) {
    if (-not $condition) { throw "ECHEC : $quoi" }
    Write-Host "   ok  $quoi"
}
# Pas de « Start-Process -Wait » : il attend aussi les processus lances par
# celui qu'on demarre. Or l'installateur et « pseudon demarrer » laissent
# justement la passerelle tourner : l'attente ne finirait jamais.
function Lancer([string]$fichier, [string[]]$arguments) {
    $processus = Start-Process -FilePath $fichier -ArgumentList $arguments -PassThru
    $null = $processus.Handle   # sans quoi le code de sortie n'est pas lisible apres coup
    if (-not $processus.WaitForExit(300000)) {
        $processus.Kill()
        throw "ECHEC : $fichier $arguments ne s'est pas termine en 5 minutes"
    }
    $processus.ExitCode
}
function Installer {
    $journal = Join-Path $env:TEMP 'pseudon-installation.log'
    $code = Lancer $Installateur @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$journal")
    if ($code -ne 0) { Get-Content $journal -Tail 40; throw "ECHEC : l'installateur a rendu le code $code" }
}
function Reglage([string]$nom) {
    $ligne = Get-Content (Join-Path $donnees '.env') | Where-Object { $_ -match "^$nom=" } | Select-Object -First 1
    if (-not $ligne) { throw "ECHEC : $nom absent du .env" }
    $ligne.Substring($nom.Length + 1)
}
function PasserellesInstallees {
    @(Get-Process pseudo-gateway -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $passerelle })
}

try {
    Etape 'Installation silencieuse'
    Installer
    foreach ($f in @($passerelle, $lanceur, (Join-Path $programme 'modele-ner\model.onnx'),
            (Join-Path $programme 'pseudon.ico'), (Join-Path $donnees '.env'),
            (Join-Path $donnees 'Bienvenue.html'))) {
        Verifier (Test-Path $f) "present : $f"
    }
    Verifier ((Lancer $lanceur @('etat', '--silencieux')) -eq 0) 'Pseudon repond des la fin de l installation'
    Verifier ((PasserellesInstallees).Count -eq 1) 'une seule passerelle tourne'

    Etape 'Reglages poses'
    $port = Reglage 'PORT'
    $cle = Reglage 'PGW_KEY'
    Verifier ((Reglage 'NER_MOTEUR') -eq 'integre') 'detecteur de noms integre'
    Verifier ((Reglage 'BIND_ADDR') -eq '127.0.0.1') 'ecoute sur cet ordinateur seulement'
    $page = Get-Content (Join-Path $donnees 'Bienvenue.html') -Raw -Encoding UTF8
    Verifier ($page.Contains("http://127.0.0.1:$port") -and $page.Contains($cle)) 'la page de bienvenue porte l adresse et la cle'
    Verifier (-not $page.Contains('{{')) 'aucun champ vide dans la page de bienvenue'

    Etape 'Masquage reel'
    $ner = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$port/health/ner"
    Verifier ($ner.StatusCode -eq 200) "le modele reconnait les noms : $("$($ner.Content)".Trim())"
    $corps = [Text.Encoding]::UTF8.GetBytes('{"text":"Ecrire a Claire Fontaine (claire.fontaine@exemple.fr), qui habite a Nantes."}')
    $reponse = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$port/v1/pseudonymize" `
        -Headers @{ 'X-Api-Key' = $cle } -ContentType 'application/json; charset=utf-8' -Body $corps
    Write-Host "   recu : $($reponse.text)"
    Verifier ($reponse.text -notmatch 'Claire|Fontaine|exemple\.fr|Nantes') 'ni nom, ni e-mail, ni ville en clair'
    Verifier ($reponse.text.Contains('[PERSON_1]') -and $reponse.text.Contains('[EMAIL_1]')) 'jetons a la place'

    Etape 'Demarrage avec Windows et raccourcis'
    $inscrit = (Get-ItemProperty $cleRun -ErrorAction SilentlyContinue).Pseudon
    Verifier ("$inscrit" -match 'pseudon\.exe" demarrer$') "inscrit au demarrage : $inscrit"
    Verifier (Test-Path (Join-Path $menu 'Pseudon.lnk')) 'raccourci Pseudon dans le menu Demarrer'
    Verifier (@(Get-ChildItem $menu -Filter '*.lnk').Count -eq 2) 'deux raccourcis (ouvrir, arreter)'

    Etape 'Reinstallation par-dessus (mise a jour) : Pseudon tourne'
    $avant = (Get-FileHash (Join-Path $donnees '.env')).Hash
    Installer
    Verifier ((Get-FileHash (Join-Path $donnees '.env')).Hash -eq $avant) 'les cles n ont pas change'
    Verifier ((Lancer $lanceur @('etat', '--silencieux')) -eq 0) 'Pseudon repond de nouveau'
    Verifier ((PasserellesInstallees).Count -eq 1) 'une seule passerelle tourne'

    Etape 'Arreter puis relancer'
    Verifier ((Lancer $lanceur @('arreter', '--silencieux')) -eq 0) 'arret demande'
    Verifier ((PasserellesInstallees).Count -eq 0) 'plus aucune passerelle'
    Verifier ((Lancer $lanceur @('etat', '--silencieux')) -eq 1) 'Pseudon ne repond plus'
    Verifier ((Lancer $lanceur @('demarrer', '--silencieux')) -eq 0) 'redemarrage'
    Verifier ((Lancer $lanceur @('etat', '--silencieux')) -eq 0) 'Pseudon repond'

    Etape 'Desinstallation silencieuse'
    $code = Lancer (Join-Path $programme 'unins000.exe') @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
    Verifier ($code -eq 0) 'desinstallateur termine'
    # Le desinstallateur finit de s'effacer lui-meme un instant apres.
    $limite = (Get-Date).AddSeconds(60)
    while ((Test-Path $programme) -and (Get-Date) -lt $limite) { Start-Sleep -Milliseconds 500 }
    Verifier ((PasserellesInstallees).Count -eq 0) 'plus aucune passerelle'
    Verifier (-not (Test-Path $programme)) 'dossier du programme supprime'
    Verifier (-not (Test-Path $menu)) 'raccourcis supprimes'
    Verifier (-not (Get-ItemProperty $cleRun -ErrorAction SilentlyContinue).Pseudon) 'plus inscrit au demarrage'
    Verifier (-not (Test-Path (Join-Path $donnees 'Bienvenue.html'))) 'page de bienvenue (avec les cles) supprimee'
    Verifier (Test-Path (Join-Path $donnees '.env')) 'cles gardees : une desinstallation silencieuse ne les efface pas'

    Write-Host ''
    Write-Host 'Installateur verifie de bout en bout.'
} catch {
    foreach ($f in @('dernier-message.txt', 'installation.txt', 'journal.txt')) {
        $chemin = Join-Path $donnees $f
        if (Test-Path $chemin) { Write-Host "--- $f"; Get-Content $chemin -Tail 30 }
    }
    throw
} finally {
    # Machine d'essai : on ne laisse rien tourner ni trainer.
    if (Test-Path $lanceur) { Lancer $lanceur @('arreter', '--silencieux') | Out-Null }
    if (Test-Path $donnees) { Remove-Item -Recurse -Force $donnees }
}
