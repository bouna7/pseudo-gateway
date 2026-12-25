"""Mesure le temps et la mémoire du masquage d'un texte très long.

    cargo build --release --locked --target-dir target/verif
    python essais/detection/long_texte.py target/verif/release/pseudo-gateway 50000 100000 250000

Pour chaque taille, lance le binaire donné sur un port libre (coffre en
mémoire, clés tirées au hasard, limites de débit, de taille et de durée
relevées), lui envoie un seul texte fictif de cette longueur, et relève la
durée de la requête et la mémoire la plus haute atteinte par la passerelle.
L'empreinte du texte masqué permet de vérifier, d'une version à l'autre du
binaire, que le résultat n'a pas changé. Une passerelle neuve par taille : la
mémoire la plus haute est celle de cette requête, pas de la précédente.
« Noms lisibles » compte les noms de personnes restés en clair : il doit valoir
zéro, et ne le vaut plus quand Presidio n'a pas répondu dans le délai.

Le texte est un paragraphe répété, chargé en noms. PGW_TEXTE=soins en prend un
autre, qui nomme des établissements de soins, PGW_TEXTE=contacts un troisième,
chargé en téléphones et en e-mails, PGW_TEXTE=varie un texte tiré au sort
(toujours le même) : des paragraphes de longueurs diverses, des lignes
repliées, des titres en capitales, seize prénoms et seize noms.
PGW_EN_CLAIR=HOSPITAL demande de laisser les établissements lisibles. Le délai
laissé à Presidio est levé (dix minutes) ; PRESIDIO_TIMEOUT_MS le remet à la
valeur voulue, 4000 pour celle d'origine.
PGW_TRACES=1 affiche les avertissements de la passerelle. Sans Presidio
joignable (PRESIDIO_URL, http://127.0.0.1:5002 par défaut), la passerelle est
lancée avec NER_MOTEUR=aucun : seule la détection intégrée est mesurée.
"""
import ctypes, hashlib, json, os, random, secrets, socket, subprocess, sys, tempfile, time, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
if len(sys.argv) < 3:
    sys.exit(__doc__)
PRESIDIO = os.environ.get("PRESIDIO_URL", "http://127.0.0.1:5002")
PARAGRAPHES = {
    "noms": "Madame Camille Roussel, domiciliée au 12 rue des Lilas, 69003 Lyon, a pris contact avec notre "
            "service le 4 mars. Son dossier a été confié à Karim Benali, de Nexalia Conseil, qui la rappellera. ",
    "soins": "Madame Camille Roussel a été reçue à l'hôpital Édouard Herriot le 4 mars, puis adressée au CHU de "
             "Bordeaux. Le compte rendu a été transmis à Karim Benali, de la clinique Pasteur de Toulouse. ",
    "contacts": "Joindre Camille Roussel au 06 12 34 56 78 ou à camille.roussel@exemple.fr ; son dossier est "
                "suivi par Karim Benali (karim.benali@exemple.fr, 04 72 00 00 00), de Nexalia Conseil. ",
}
PRENOMS = ["Camille", "Karim", "Élodie", "Thomas", "Inès", "Julien", "Fatou", "Hugo", "Léa", "Mathieu", "Sofia",
           "Antoine", "Nadia", "Bastien", "Clara", "Youssef"]
NOMS = ["Roussel", "Benali", "Lemoine", "Garnier", "Diallo", "Marchand", "Perrin", "Haddad", "Chevalier",
        "Fontaine", "Nguyen", "Barbier", "Renaud", "Colin", "Meunier", "Traore"]
VILLES = ["Lyon", "Bordeaux", "Toulouse", "Nantes", "Lille", "Rennes", "Dijon", "Grenoble", "Angers", "Reims"]
SOCIETES = ["Nexalia Conseil", "Orvane Logistique", "Belcourt Assurances", "Tessaly Énergie", "Maison Aubrac"]
PHRASES = [
    "Madame {a}, domiciliée au {n} rue des Lilas, 690{n} {v}, a pris contact avec notre service le {n} mars.",
    "Son dossier a été confié à {b}, de {s}, qui la rappellera avant la fin du mois.",
    "{a} travaille chez {s} depuis 20{n} et habite {v} avec sa famille.",
    "Le docteur {nb} a reçu M. {na} à {v}, puis l'a adressé à {c} pour un second avis.",
    "Étaient présents à la réunion du {n} juin : {a}, {b} et {c}.",
    "Aucune suite n'a été donnée à ce courrier, malgré deux relances.",
    "Selon {b}, la décision revient à la direction de {s}, installée à {v}.",
    "Objet : réclamation de {a} au sujet de la facture n° 20{n}-{n}",
]
TEXTE = os.environ.get("PGW_TEXTE", "noms")
EN_CLAIR = [c for c in os.environ.get("PGW_EN_CLAIR", "").split(",") if c]


def texte_varie(taille):
    """Un texte fictif d'au moins `taille` caractères, le même à chaque appel."""
    hasard = random.Random(20261224)
    personne = lambda: (hasard.choice(PRENOMS), hasard.choice(NOMS))
    morceaux, longueur, paragraphes = [], 0, 0
    while longueur < taille:
        (pa, na), (pb, nb), (pc, nc) = personne(), personne(), personne()
        valeurs = dict(a=f"{pa} {na}", b=f"{pb} {nb}", c=f"{pc} {nc}", na=na, nb=nb, v=hasard.choice(VILLES),
                       s=hasard.choice(SOCIETES), n=hasard.randint(10, 28))
        phrases = [hasard.choice(PHRASES).format(**valeurs) for _ in range(hasard.randint(1, 6))]
        paragraphe = "".join(p + hasard.choice(["\n", " ", " ", " "]) for p in phrases).rstrip()
        paragraphes += 1
        if paragraphes % 25 == 1:
            paragraphe = f"DOSSIER DE {pa} {na}".upper() + "\n\n" + paragraphe
        paragraphe += hasard.choice(["\n", "\n\n", "\n\n", "\n\n", "\n\n"])
        morceaux.append(paragraphe)
        longueur += len(paragraphe)
    return "".join(morceaux)


def port_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def memoire_au_plus_haut(processus):
    """Mémoire la plus haute du processus, en Mo. `None` si le système ne la donne pas."""
    if os.name == "nt":
        class Compteurs(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("fautes", ctypes.c_ulong)] + [
                (nom, ctypes.c_size_t) for nom in (
                    "plus_haut", "courant", "q1", "q2", "q3", "q4", "pagine", "pagine_plus_haut")]
        compteurs = Compteurs()
        compteurs.cb = ctypes.sizeof(compteurs)
        lire = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        lire.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
        if lire(int(processus._handle), ctypes.byref(compteurs), compteurs.cb):
            return compteurs.plus_haut / 2**20
        return None
    try:
        with open(f"/proc/{processus.pid}/status") as etat:
            for ligne in etat:
                if ligne.startswith("VmHWM:"):
                    return int(ligne.split()[1]) / 1024
    except OSError:
        pass
    return None


# Rempli plus bas si Presidio ne répond pas.
MOTEUR = {}


def mesurer(binaire, taille):
    if TEXTE == "varie":
        texte = texte_varie(taille)[:taille]
    else:
        texte = (PARAGRAPHES[TEXTE] * (taille // len(PARAGRAPHES[TEXTE]) + 1))[:taille]
    cle, port = "essai_" + secrets.token_hex(16), port_libre()
    base = f"http://127.0.0.1:{port}"
    environnement = dict(
        os.environ, VAULT_STORE="memory", BIND_ADDR="127.0.0.1", PORT=str(port), GATEWAY_API_KEY=cle,
        PSEUDO_KEY_1=secrets.token_hex(32), PSEUDO_CURRENT_KEY_ID="1", PSEUDO_INDEX_KEY=secrets.token_hex(32),
        PRESIDIO_URL=PRESIDIO, PRESIDIO_LANG=os.environ.get("PRESIDIO_LANG", "fr"),
        PRESIDIO_TIMEOUT_MS=os.environ.get("PRESIDIO_TIMEOUT_MS", "600000"),
        DEFAULT_RATE_PER_MIN="0", MAX_BODY_BYTES=str(64 * 2**20), REQUEST_TIMEOUT_SECS="900",
        PROXY_ALLOWED_HOSTS="none", **MOTEUR)
    # Journal dans un fichier : un tube que personne ne lit finit par bloquer la passerelle.
    with tempfile.TemporaryFile() as journal:
        passerelle = subprocess.Popen([os.path.abspath(binaire)], env=environnement, stdout=journal, stderr=journal)
        try:
            for _ in range(60):
                if passerelle.poll() is not None:
                    journal.seek(0)
                    sys.exit("la passerelle s'est arrêtée :\n" + journal.read().decode("utf-8", "replace")[-2000:])
                try:
                    urllib.request.urlopen(base + "/health", timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.25)
            else:
                sys.exit("la passerelle ne répond pas")
            requete = urllib.request.Request(
                base + "/v1/pseudonymize",
                data=json.dumps({"text": texte, "tenant_id": "essai-long", "unmasked_types": EN_CLAIR}).encode(),
                headers={"Content-Type": "application/json", "X-Api-Key": cle})
            debut = time.perf_counter()
            with urllib.request.urlopen(requete, timeout=900) as reponse:
                rendu = json.load(reponse)
            duree = time.perf_counter() - debut
            memoire = memoire_au_plus_haut(passerelle)
        finally:
            passerelle.terminate()
            passerelle.wait(timeout=10)
        if os.environ.get("PGW_TRACES"):
            journal.seek(0)
            for ligne in journal.read().decode("utf-8", "replace").splitlines():
                if "WARN" in ligne or "ERROR" in ligne:
                    print("    " + ligne.strip())
    empreinte = hashlib.sha256(json.dumps(rendu, sort_keys=True).encode()).hexdigest()[:12]
    memoire = "—" if memoire is None else f"{memoire:.0f} Mo"
    lisibles = sum(rendu["text"].count(nom) for nom in NOMS)
    print(f"| {taille} | {duree:.1f} s | {memoire} | {len(rendu['tokens'])} | {lisibles} | {empreinte} |", flush=True)


try:
    urllib.request.urlopen(PRESIDIO + "/health", timeout=5).close()
    print(f"Presidio joignable sur {PRESIDIO}")
except OSError as erreur:
    # Sans ce réglage, la passerelle refuserait chaque texte.
    MOTEUR["NER_MOTEUR"] = "aucun"
    print(f"Presidio injoignable sur {PRESIDIO} ({erreur}) : détection intégrée seule")
print("\n| Caractères | Durée | Mémoire au plus haut | Jetons | Noms lisibles | Empreinte du résultat |")
print("|---|---|---|---|---|---|")
for taille in sys.argv[2:]:
    mesurer(sys.argv[1], int(taille))
