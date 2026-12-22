"""Mesure ce qui part en clair sur un jeu de cas fictifs.

    PGW_URL=http://127.0.0.1:8080 PGW_KEY=pgw_... python essais/detection/mesurer.py

Chaque cas du fichier cas.json donne un texte et les fragments sensibles qu'il
contient. Le script envoie le texte à /v1/pseudonymize et relève les fragments
encore lisibles dans le texte masqué. Aucune donnée réelle : les noms et les
adresses sont inventés. Utiliser un espace de jetons jetable (PGW_TENANT).
"""
import json, os, pathlib, re, sys, urllib.request

sys.stdout.reconfigure(encoding="utf-8")
URL = os.environ.get("PGW_URL", "http://127.0.0.1:8080").rstrip("/")
CLE = os.environ.get("PGW_KEY") or sys.exit("PGW_KEY manquante (variable d'environnement)")
ESPACE = os.environ.get("PGW_TENANT", "essai-detection")


def masquer(texte):
    requete = urllib.request.Request(
        URL + "/v1/pseudonymize",
        data=json.dumps({"text": texte, "tenant_id": ESPACE}).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": CLE},
    )
    with urllib.request.urlopen(requete, timeout=60) as reponse:
        return json.load(reponse)["text"]


def lisible(fragment, masque):
    """Le fragment est-il encore là, en mot entier, hors du nom d'un jeton ?"""
    sans_jetons = re.sub(r"\[[A-Z]+_\d+\]", " ", masque)
    return re.search(r"(?<!\w)" + re.escape(fragment) + r"(?!\w)", sans_jetons, re.IGNORECASE) is not None


cas = json.loads((pathlib.Path(__file__).parent / "cas.json").read_text(encoding="utf-8"))
bilan = {"masqué": 0, "partiel": 0, "en clair": 0}
print("| Catégorie | Cas | Verdict | Resté lisible | Texte masqué |")
print("|---|---|---|---|---|")
for c in cas:
    masque = masquer(c["texte"])
    restes = [f for f in c["sensibles"] if lisible(f, masque)]
    verdict = "masqué" if not restes else ("en clair" if len(restes) == len(c["sensibles"]) else "partiel")
    bilan[verdict] += 1
    print(f"| {c['categorie']} | {c['cas']} | {verdict} | {', '.join(restes) or '—'} | {masque.replace(chr(10), ' ⏎ ')} |")
print(f"\n{len(cas)} cas : " + ", ".join(f"{n} {v}" for v, n in bilan.items()))
