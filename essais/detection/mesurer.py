"""Mesure ce qui part en clair sur un jeu de cas fictifs.

    PGW_URL=http://127.0.0.1:8080 PGW_KEY=pgw_... python essais/detection/mesurer.py

Chaque cas du fichier cas.json donne un texte et les fragments sensibles qu'il
contient. Le script envoie le texte à /v1/pseudonymize et relève les fragments
encore lisibles dans le texte masqué. Un cas peut aussi lister des fragments
qui doivent rester lisibles (« lisibles ») : une étiquette ou un métier pris
pour un nom ne fuient pas, mais le modèle ne sait plus ce qu'il lit. « en_clair »
donne les catégories à laisser lisibles (COUNTRY, BANK, HOSPITAL). Aucune donnée
réelle : les noms et les adresses sont inventés. Utiliser un espace de jetons jetable (PGW_TENANT).
"""
import json, os, pathlib, re, sys, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
URL = os.environ.get("PGW_URL", "http://127.0.0.1:8080").rstrip("/")
CLE = os.environ.get("PGW_KEY") or sys.exit("PGW_KEY manquante (variable d'environnement)")
ESPACE = os.environ.get("PGW_TENANT", "essai-detection")


def masquer(texte, en_clair):
    requete = urllib.request.Request(
        URL + "/v1/pseudonymize",
        data=json.dumps({"text": texte, "tenant_id": ESPACE, "unmasked_types": en_clair}).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": CLE},
    )
    with urllib.request.urlopen(requete, timeout=60) as reponse:
        return json.load(reponse)["text"]


def lisible(fragment, masque):
    """Le fragment est-il encore là, en mot entier, hors du nom d'un jeton ?"""
    sans_jetons = re.sub(r"\[[A-Z]+_\d+\]", " ", masque)
    return re.search(r"(?<!\w)" + re.escape(fragment) + r"(?!\w)", sans_jetons, re.IGNORECASE) is not None


# PGW_CAS : un autre jeu de cas que cas.json (cas_hors_jeu.json, par exemple).
FICHIER = os.environ.get("PGW_CAS") or pathlib.Path(__file__).parent / "cas.json"
cas = json.loads(pathlib.Path(FICHIER).read_text(encoding="utf-8"))
bilan = {"masqué": 0, "partiel": 0, "en clair": 0, "trop masqué": 0}
print("| Catégorie | Cas | Verdict | Resté lisible | Texte masqué |")
print("|---|---|---|---|---|")
for c in cas:
    masque = masquer(c["texte"], c.get("en_clair", []))
    restes = [f for f in c["sensibles"] if lisible(f, masque)]
    perdus = [f for f in c.get("lisibles", []) if not lisible(f, masque)]
    if restes:
        verdict = "en clair" if len(restes) == len(c["sensibles"]) else "partiel"
    else:
        verdict = "trop masqué" if perdus else "masqué"
    bilan[verdict] += 1
    detail = ", ".join(restes) or "—"
    if perdus:
        detail += " ; masqué à tort : " + ", ".join(perdus)
    print(f"| {c['categorie']} | {c['cas']} | {verdict} | {detail} | {masque.replace(chr(10), ' ⏎ ')} |")
print(f"\n{len(cas)} cas : " + ", ".join(f"{n} {v}" for v, n in bilan.items() if n or v == "masqué"))
