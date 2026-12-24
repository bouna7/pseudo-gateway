"""Compare trois façons de chercher les noms : Presidio, le modèle intégré, rien.

    python essais/detection/comparer_moteurs.py BINAIRE DOSSIER_DU_MODELE [SORTIE]

Pour chacune, le script lance une passerelle à lui sur un port libre (coffre en
mémoire, clés jetables), passe `mesurer.py` sur `cas.json`, chronomètre chaque
texte et relève la mémoire du processus, puis arrête la passerelle qu'il a
lancée. Il ne touche à aucune autre. Presidio doit déjà tourner (PRESIDIO_URL,
défaut http://127.0.0.1:5002). Les tableaux détaillés vont dans SORTIE (défaut :
le dossier courant). Mémoire relevée sous Windows et Linux seulement.

BINAIRE doit être compilé avec `--features ner-integre`. DOSSIER_DU_MODELE
contient deux fichiers, à télécharger une fois (licence MIT) :
  model.onnx      https://huggingface.co/cmarkea/distilcamembert-base-ner/resolve/main/model.onnx
  tokenizer.json  https://huggingface.co/Xenova/camembert-ner/resolve/main/tokenizer.json
(le second dépôt porte le même vocabulaire, déjà converti au format `tokenizer.json`).
"""
import json, os, pathlib, re, secrets, socket, statistics, subprocess, sys, tempfile, time, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
ICI = pathlib.Path(__file__).parent
BINAIRE = pathlib.Path(sys.argv[1]).resolve()
MODELE = pathlib.Path(sys.argv[2]).resolve()
SORTIE = pathlib.Path(sys.argv[3] if len(sys.argv) > 3 else ".").resolve()
PRESIDIO = os.environ.get("PRESIDIO_URL", "http://127.0.0.1:5002")
PASSES = 3  # chaque texte est envoyé trois fois ; on garde la moyenne


def port_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# Un port fermé : la passerelle s'y heurte comme chez un client sans Presidio.
MOTEURS = {
    "presidio": {"PRESIDIO_URL": PRESIDIO, "PRESIDIO_LANG": "fr"},
    "integre": {"NER_MOTEUR": "integre", "NER_MODELE_DIR": str(MODELE), "PRESIDIO_URL": "http://127.0.0.1:9"},
    "aucun": {"PRESIDIO_URL": f"http://127.0.0.1:{port_libre()}", "PRESIDIO_TIMEOUT_MS": "500"},
}


def appel(url, cle=None, corps=None):
    entetes = {"Content-Type": "application/json"}
    if cle:
        entetes["X-Api-Key"] = cle
    donnees = json.dumps(corps).encode() if corps is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, data=donnees, headers=entetes), timeout=600) as r:
        return r.read().decode()


def attendre(url, limite):
    """Secondes écoulées avant que `url` réponde 200, ou None."""
    depart = time.perf_counter()
    while time.perf_counter() - depart < limite:
        try:
            appel(url)
            return time.perf_counter() - depart
        except Exception:
            time.sleep(0.02)
    return None


def memoire_mo(pid):
    """(actuelle, maximale) en Mo."""
    if os.name == "nt":
        sortie = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"$p = Get-Process -Id {pid}; \"$($p.WorkingSet64) $($p.PeakWorkingSet64)\""],
            capture_output=True, text=True).stdout.split()
        return tuple(round(int(v) / 2**20) for v in sortie)
    statut = pathlib.Path(f"/proc/{pid}/status").read_text()
    lire = lambda nom: round(int(re.search(nom + r":\s+(\d+)", statut).group(1)) / 1024)
    return lire("VmRSS"), lire("VmHWM")


cas = json.loads((ICI / "cas.json").read_text(encoding="utf-8"))
bilans = {}
for nom, reglages in MOTEURS.items():
    port, cle = port_libre(), "pgw_essai_" + secrets.token_hex(16)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PRESIDIO_", "NER_", "PSEUDO_", "PGW_"))}
    env.update(reglages, PORT=str(port), BIND_ADDR="127.0.0.1", VAULT_STORE="memory", PGW_KEY=cle,
               PSEUDO_KEY_1=secrets.token_hex(32), PSEUDO_INDEX_KEY=secrets.token_hex(32),
               # Les limites d'un compte ne sont pas l'objet de la mesure.
               DEFAULT_RATE_PER_MIN="1000000", DEFAULT_MONTHLY_QUOTA="1000000", REQUEST_TIMEOUT_SECS="600")
    url = f"http://127.0.0.1:{port}"
    journal = open(SORTIE / f"journal-{nom}.txt", "w", encoding="utf-8")
    # Dossier vide : aucun .env du dépôt ne vient se mêler aux réglages.
    passerelle = subprocess.Popen([str(BINAIRE)], env=env, cwd=tempfile.mkdtemp(), stdout=journal, stderr=journal)
    try:
        pret = attendre(url + "/health", 30)
        if pret is None:
            sys.exit(f"{nom} : la passerelle ne démarre pas, voir journal-{nom}.txt")
        # « aucun » ne sera jamais prêt : inutile d'attendre.
        noms_prets = None if nom == "aucun" else attendre(url + "/health/ner", 120)
        repos = memoire_mo(passerelle.pid)

        # Le jeu habituel, puis des cas qui n'ont servi à régler aucun des deux moteurs.
        tableaux = {}
        for jeu in ("cas", "cas_hors_jeu"):
            tableau = subprocess.run(
                [sys.executable, str(ICI / "mesurer.py")], capture_output=True, text=True, encoding="utf-8",
                env={**os.environ, "PGW_URL": url, "PGW_KEY": cle, "PGW_TENANT": f"essai-{nom}-{jeu}",
                     "PGW_CAS": str(ICI / f"{jeu}.json")})
            (SORTIE / f"mesure-{nom}-{jeu}.md").write_text(tableau.stdout + tableau.stderr, encoding="utf-8")
            sortie = tableau.stdout.strip()
            tableaux[jeu] = sortie.splitlines()[-1] if sortie else tableau.stderr[-300:]

        durees = []
        for passe in range(PASSES):
            for c in cas:
                corps = {"text": c["texte"], "tenant_id": f"chrono-{nom}-{passe}"}
                depart = time.perf_counter()
                appel(url + "/v1/pseudonymize", cle, corps)
                durees.append((time.perf_counter() - depart) * 1000)
        # Un texte long : les 40 cas bout à bout, vingt fois (≈ 46 000 caractères).
        long = "\n\n".join(c["texte"] for c in cas) * 20
        depart = time.perf_counter()
        appel(url + "/v1/pseudonymize", cle, {"text": long, "tenant_id": "long-" + nom})
        duree_long = time.perf_counter() - depart

        bilans[nom] = {
            "bilan": tableaux["cas"],
            "bilan_hors_jeu": tableaux["cas_hors_jeu"],
            "pret_s": round(pret, 2),
            "noms_prets_s": noms_prets and round(noms_prets, 2),
            "ms_moyen": round(statistics.mean(durees), 1),
            "ms_median": round(statistics.median(durees), 1),
            "ms_max": round(max(durees), 1),
            "texte_long_s": round(duree_long, 2),
            "texte_long_caracteres": len(long),
            "memoire_repos_mo": repos[0],
            "memoire_max_mo": memoire_mo(passerelle.pid)[1],
        }
        print(nom, json.dumps(bilans[nom], ensure_ascii=False))
    finally:
        passerelle.terminate()
        passerelle.wait(10)
        journal.close()
(SORTIE / "bilan.json").write_text(json.dumps(bilans, ensure_ascii=False, indent=2), encoding="utf-8")
