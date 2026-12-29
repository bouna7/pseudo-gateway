# Installateur Windows de Pseudon

Pour qui n'ouvre pas de terminal : `Pseudon-Installation.exe`, un double-clic.
Ce dossier contient ce qui le fabrique et ce qui le vérifie.

| Fichier | Rôle |
|---|---|
| `lanceur/` | `pseudon.exe` : prépare les réglages, démarre la passerelle **sans fenêtre noire**, l'arrête, ouvre la page de bienvenue. Rust, sans aucune dépendance. |
| `lanceur/src/bienvenue.html` | La page ouverte après l'installation : adresse, clé, adresses pour OpenAI, Anthropic et Gemini. |
| `pseudon.iss` | Le script Inno Setup : assistant en français, raccourcis, démarrage avec Windows, désinstallation. |
| `construire.ps1` | Assemble les fichiers, vérifie le modèle des noms, compile l'installateur. |
| `essai-installateur.ps1` | Essai de bout en bout : installe, masque un vrai nom, met à jour, arrête, désinstalle. |
| `pseudon.ico`, `generer_icone.py` | L'icône, et le script qui la redessine si le logo change. |

## Ce que fait l'installation

1. Copie `pseudo-gateway.exe`, `pseudon.exe` et le modèle des noms dans
   `%LOCALAPPDATA%\Programs\Pseudon`. Aucun droit d'administrateur.
2. `pseudon preparer` : écrit `%LOCALAPPDATA%\Pseudon\.env` s'il n'existe pas
   (clés neuves, `NER_MOTEUR=integre`, `BIND_ADDR=127.0.0.1`, un port libre à
   partir de 18080), puis vérifie le modèle. Un `.env` présent n'est jamais
   réécrit : une mise à jour garde les clés.
3. `pseudon demarrer` : lance la passerelle sans fenêtre, attend `/health`, puis
   `/health/ner`. La page de bienvenue n'est écrite qu'après ces deux réponses.
4. Inscrit `pseudon demarrer` au démarrage de Windows (pour cet utilisateur) et
   pose les raccourcis « Pseudon » et « Arrêter Pseudon ».

Le lanceur retire de l'environnement de la passerelle les réglages qui
pourraient traîner sur le poste (`PORT`, `PRESIDIO_URL`, `PSEUDO_*`…) : seul le
`.env` de l'installation compte. Pour arrêter, il reconnaît la passerelle au
chemin de son programme : une autre passerelle lancée sur le même poste n'est
pas touchée.

## Construire

Il faut Rust, [Inno Setup 6.3 ou plus](https://jrsoftware.org/isinfo.php)
(`winget install JRSoftware.InnoSetup`) et un `pseudo-gateway.exe` x64 compilé
avec le détecteur de noms :

```powershell
cargo build --release --features ner-integre
.\windows\construire.ps1
```

Le résultat est `windows\sortie\Pseudon-Installation.exe`. Sans Inno Setup sur
le poste, poussez une branche `installateur/…` : le workflow `installateur`
construit l'installateur avec la passerelle de la dernière version publiée,
l'essaie, et le laisse sept jours dans les « Artifacts » de l'exécution.

## Essayer

```powershell
cd windows\lanceur; cargo test          # le lanceur seul, sur n'importe quel poste
.\windows\essai-installateur.ps1        # l'installateur : MACHINE D'ESSAI SEULEMENT
```

Le second installe puis désinstalle vraiment. Il refuse de démarrer si Pseudon
est déjà installé sur le poste.

## Publication

`release.yml` construit et essaie l'installateur dans la tâche
`installateur-windows`, puis le joint à la Release. Si cette tâche échoue, la
Release paraît quand même, sans lui : « Re-run failed jobs » l'ajoute ensuite.

## Limites connues

- **Pas de signature** : Windows affiche un avertissement au premier lancement
  (« Informations complémentaires », puis « Exécuter quand même »). Le faire
  disparaître demande un certificat de signature de code, payant.
- **x64 seulement** ; Windows ARM64 l'exécute par émulation, plus lentement.
- **Coffre en mémoire** : les jetons ne survivent pas à un redémarrage. Le proxy
  masque et restitue dans le même appel, donc cela ne le gêne pas.
- **Pas d'icône près de l'horloge** : l'état se voit en ouvrant « Pseudon »
  depuis le menu Démarrer.
