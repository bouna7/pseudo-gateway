"""Temps du détecteur de noms intégré sur de longs documents, selon le nombre de cœurs.

    python essais/detection/longs_documents.py BINAIRE DOSSIER_DU_MODELE [SORTIE]

Fabrique des documents fictifs de plusieurs tailles (courrier, contrat, compte
rendu, CV : aucun nom réel), puis, pour 1, 2 et 4 cœurs, lance une passerelle à
lui (port libre, coffre en mémoire, clés jetables), l'épingle sur ces cœurs et
chronomètre `/v1/pseudonymize` sur chaque document. Deux séries :

  - « brut » : limites relevées, pour connaître le vrai temps de calcul ;
  - « défaut » : réglages d'origine (30 s par requête), pour voir ce que reçoit
    l'appelant quand le texte est trop long.

Une dernière passerelle, branchée sur Presidio (PRESIDIO_URL, défaut
http://127.0.0.1:5002), sert de repère. BINAIRE doit être compilé avec
`--features ner-integre`. Épinglage des cœurs : Windows et Linux.
"""
import json, os, pathlib, random, secrets, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
BINAIRE = pathlib.Path(sys.argv[1]).resolve()
MODELE = pathlib.Path(sys.argv[2]).resolve()
SORTIE = pathlib.Path(sys.argv[3] if len(sys.argv) > 3 else ".").resolve()
PRESIDIO = os.environ.get("PRESIDIO_URL", "http://127.0.0.1:5002")
# Caractères ; 500 000 ≈ un PDF de 200 pages. PGW_TAILLES et PGW_COEURS (listes
# séparées par des virgules) restreignent la mesure.
liste = lambda nom, defaut: [int(v) for v in os.environ[nom].split(",")] if os.environ.get(nom) else defaut
TAILLES = liste("PGW_TAILLES", [2_000, 10_000, 50_000, 100_000, 250_000, 500_000])
COEURS = liste("PGW_COEURS", [1, 2, 4])

PRENOMS = "Camille Karim Awa Lucas Inès Julien Nadia Thomas Fatou Hélène Olivier Sophie Mohamed Léa Yasmine Bertrand Clara Antoine".split()
NOMS = "Roussel Benali Diallo Petit Moreau Faure Cherif Garnier Ndiaye Dupuis Lemoine Bernard Lambert Marchetti Kowalski Nguyen Fontaine Leroux".split()
VILLES = "Lyon Bordeaux Quimper Montauban Grenoble Roubaix Nantes Toulouse Lille Annecy Bayonne Dijon Reims Poitiers".split()
SOCIETES = "Nexalia Conseil|Dubreuil Logistique|Sogetram|Altiplan|Atelier Morel SAS|Durand & Fils SARL|Brightwood Consulting|Immo Sud SCI".split("|")
VOIES = "rue des Lilas|avenue Victor Hugo|quai des Chartrons|boulevard Carnot|impasse du Moulin|place de la Halle".split("|")
PARAGRAPHES = [
    "Madame {p1} {n1}, domiciliée au {no} {voie}, {cp} {v1}, a pris contact avec notre service le {jour} mars afin de signaler un retard de livraison. Son dossier a été confié à {p2} {n2}, qui la rappellera au {tel}.",
    "Article {no}. La société {s1}, représentée par Monsieur {p1} {n1}, s'engage à livrer les prestations décrites en annexe au plus tard le {jour} juin. En cas de retard, des pénalités de {no} % du montant hors taxes seront dues par jour ouvré, dans la limite de dix pour cent du total.",
    "Compte rendu de la réunion du {jour} avril, tenue à {v1}. Présents : {p1} {n1}, {p2} {n2} et {p3} {n3}. Le budget de l'exercice a été présenté puis adopté. La prochaine séance aura lieu à {v2}, dans les locaux de {s1}.",
    "EXPÉRIENCE PROFESSIONNELLE\n{s1}, {v1} — Chef de projet, de 2019 à 2024. Pilotage d'une équipe de {no} personnes, suivi des fournisseurs et des délais.\nFORMATION\nMaster Gestion de projet, Université de {v2}.",
    "Bonjour {p1},\nMerci pour votre message. Je transmets votre demande à {p2} {n2}, de {s1}, qui suit ce dossier depuis {v1}. Vous pouvez lui écrire à {mail} ou l'appeler au {tel}.\nBien cordialement,\n{p3} {n3}",
    "Les conditions générales s'appliquent à toute commande. Le client dispose d'un délai de quatorze jours pour se rétracter, sans avoir à motiver sa décision. Les frais de retour restent à sa charge, sauf erreur de préparation. Aucune donnée n'est cédée à des tiers à des fins commerciales.",
    "Désignation : prestation de conseil, {no} jours. Prix unitaire : 650,00 EUR. Total HT : 7 800,00 EUR. TVA 20 % : 1 560,00 EUR. Total TTC : 9 360,00 EUR. Règlement à trente jours, par virement sur le compte {iban}.",
    "Le salarié, {p1} {n1}, né à {v1}, est engagé en qualité de technicien de maintenance à compter du {jour} septembre. Lieu de travail : {v2}. La période d'essai est de deux mois, renouvelable une fois.",
]


def document(taille, graine=7):
    """Un texte d'au moins `taille` caractères, coupé net à cette taille."""
    hasard, morceaux, longueur = random.Random(graine), [], 0
    while longueur < taille:
        p, n = hasard.sample(PRENOMS, 3), hasard.sample(NOMS, 3)
        v = hasard.sample(VILLES, 2)
        texte = hasard.choice(PARAGRAPHES).format(
            p1=p[0], p2=p[1], p3=p[2], n1=n[0], n2=n[1], n3=n[2], v1=v[0], v2=v[1],
            s1=hasard.choice(SOCIETES), voie=hasard.choice(VOIES), no=hasard.randint(2, 48),
            cp=hasard.randint(10, 95) * 1000 + hasard.randint(0, 9) * 10, jour=hasard.randint(1, 28),
            tel="06 " + " ".join(f"{hasard.randint(10, 99)}" for _ in range(4)),
            mail=f"{p[1].lower()}.{n[1].lower()}@exemple.fr",
            iban="FR76 3000 6000 0112 3456 7890 189")
        morceaux.append(texte)
        longueur += len(texte) + 2
    return "\n\n".join(morceaux)[:taille]


def port_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def epingler(pid, coeurs):
    """Restreint le processus à `coeurs` cœurs physiques (un fil sur deux).

    Les derniers de la machine, pas les premiers : le cœur 0 sert à tout le
    reste du système, et une passerelle épinglée dessus s'est trouvée figée
    plusieurs secondes sans que son propre calcul y soit pour rien.
    """
    dernier = os.cpu_count() - 1
    retenus = [dernier - 2 * i for i in range(coeurs)]
    if os.name == "nt":
        masque = sum(1 << c for c in retenus)
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        f"(Get-Process -Id {pid}).ProcessorAffinity = {masque}"], check=True)
    else:
        os.sched_setaffinity(pid, retenus)


def lancer(nom, reglages, coeurs=None):
    port, cle = port_libre(), "pgw_essai_" + secrets.token_hex(16)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PRESIDIO_", "NER_", "PSEUDO_", "PGW_"))}
    env.update(reglages, PORT=str(port), BIND_ADDR="127.0.0.1", VAULT_STORE="memory", PGW_KEY=cle,
               PSEUDO_KEY_1=secrets.token_hex(32), PSEUDO_INDEX_KEY=secrets.token_hex(32),
               DEFAULT_RATE_PER_MIN="1000000", DEFAULT_MONTHLY_QUOTA="1000000",
               # Le détecteur y écrit le temps passé sur chaque texte (des nombres seulement).
               RUST_LOG="info,pseudo_gateway=debug", NO_COLOR="1")
    journal = open(SORTIE / f"journal-{nom.replace(',', '').replace(' ', '-')}.txt", "w", encoding="utf-8")
    passerelle = subprocess.Popen([str(BINAIRE)], env=env, cwd=tempfile.mkdtemp(), stdout=journal, stderr=journal)
    if coeurs:
        epingler(passerelle.pid, coeurs)
    url = f"http://127.0.0.1:{port}"
    for _ in range(600):
        try:
            urllib.request.urlopen(url + "/health", timeout=2)
            return passerelle, url, cle
        except Exception:
            time.sleep(0.05)
    passerelle.terminate()
    sys.exit("la passerelle ne démarre pas")


def masquer(url, cle, texte, espace):
    """(secondes, verdict) : « ok, N jetons » ou le code et le message d'erreur."""
    requete = urllib.request.Request(
        url + "/v1/pseudonymize", data=json.dumps({"text": texte, "tenant_id": espace}).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": cle})
    depart = time.perf_counter()
    try:
        with urllib.request.urlopen(requete, timeout=900) as reponse:
            verdict = f"ok, {len(json.load(reponse)['tokens'])} jetons"
    except urllib.error.HTTPError as e:
        corps = e.read().decode("utf-8", "replace")
        try:
            corps = json.loads(corps).get("message", corps)
        except ValueError:
            pass
        verdict = f"{e.code} — {corps[:230]}"
    except Exception as e:
        verdict = f"coupure — {e}"
    return time.perf_counter() - depart, verdict


documents = {t: document(t) for t in TAILLES}
integre = {"NER_MOTEUR": "integre", "NER_MODELE_DIR": str(MODELE)}
series = [(f"intégré, {c} cœur(s), brut", {**integre, "NER_FILS": str(c), "NER_DELAI_S": "100000",
                                            "REQUEST_TIMEOUT_SECS": "900"}, c) for c in COEURS]
series += [(f"intégré, {c} cœur(s), défaut", {**integre, "NER_FILS": str(c)}, c) for c in COEURS]
series += [("Presidio, repère", {"PRESIDIO_URL": PRESIDIO, "PRESIDIO_LANG": "fr", "PRESIDIO_TIMEOUT_MS": "600000",
                                 "REQUEST_TIMEOUT_SECS": "900"}, None)]
resultats = {}
for nom, reglages, coeurs in series:
    passerelle, url, cle = lancer(nom, reglages, coeurs)
    try:
        masquer(url, cle, documents[TAILLES[0]], "chauffe")  # premier appel hors mesure
        for taille, texte in documents.items():
            secondes, verdict = masquer(url, cle, texte, f"long-{taille}")
            resultats.setdefault(nom, {})[taille] = (round(secondes, 1), verdict)
            print(f"{nom} | {taille} caractères | {secondes:.1f} s | {verdict}", flush=True)
    finally:
        passerelle.terminate()
        passerelle.wait(10)

lignes = ["| Réglage | " + " | ".join(f"{t:,}".replace(",", " ") for t in TAILLES) + " |", "|---" * (len(TAILLES) + 1) + "|"]
for nom, mesures in resultats.items():
    cases = [f"{s} s" if v.startswith("ok") else f"{s} s, refus {v[:3]}" for s, v in mesures.values()]
    lignes.append(f"| {nom} | " + " | ".join(cases) + " |")
(SORTIE / "longs-documents.md").write_text("\n".join(lignes) + "\n", encoding="utf-8")
(SORTIE / "longs-documents.json").write_text(json.dumps(resultats, ensure_ascii=False, indent=2), encoding="utf-8")
print("\n".join(lignes))
