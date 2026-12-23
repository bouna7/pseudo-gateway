"""Essai du proxy contre une passerelle déployée et le vrai OpenAI.

    PGW_URL=https://votre-passerelle PGW_KEY=pgw_... OPENAI_API_KEY=sk-... \\
        python essais/proxy/reel.py

Quatre essais : flux de texte, arguments d'appel d'outil (réponse entière et
flux), JSON rangé dans ces arguments, et masquage à l'aller. Cinq requêtes
facturées à votre compte OpenAI (OPENAI_MODEL, gpt-4o-mini par défaut).

Données inventées, mais les jetons créés restent dans le coffre de la
passerelle : ils vont dans un espace à part (PGW_TENANT, « essai-proxy »).
Code de sortie : 0 si tout est conforme, 1 sinon. Un essai où le modèle n'a pas
suivi la demande est « non concluant » et compte comme un échec : relancer.
"""
import json, os, re, sys, urllib.error, urllib.request

sys.stdout.reconfigure(encoding="utf-8")


def variable(nom):
    return os.environ.get(nom) or sys.exit(f"{nom} manquante (variable d'environnement)\n\n{__doc__}")


URL, CLE, CLE_OPENAI = variable("PGW_URL").rstrip("/"), variable("PGW_KEY"), variable("OPENAI_API_KEY")
MODELE = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
ESPACE = os.environ.get("PGW_TENANT", "essai-proxy")
ADRESSE = "12 rue des Lilas\n75011 Paris Cedex"
COURRIEL = "marie.dupont@exemple.fr"
JETON = re.compile(r"\[[A-Z]+_\d+\]")
echecs = 0


def verifier(nom, ok, detail=""):
    global echecs
    echecs += not ok
    print(f"{'OK   ' if ok else 'ÉCHEC'} {nom}" + (f" : {detail}" if detail and not ok else ""))


def appeler(**corps):
    requete = urllib.request.Request(
        URL + "/proxy/api.openai.com/v1/chat/completions",
        data=json.dumps({"model": MODELE, "temperature": 0, **corps}).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": CLE, "X-Tenant-Id": ESPACE,
                 "Authorization": "Bearer " + CLE_OPENAI})
    try:
        with urllib.request.urlopen(requete, timeout=120) as reponse:
            return reponse.read().decode("utf-8")
    except urllib.error.HTTPError as erreur:
        sys.exit(f"HTTP {erreur.code} : {erreur.read(400).decode('utf-8', 'replace')}")


def deltas(brut):
    """Les deltas d'un flux. Une ligne illisible compte comme un échec."""
    lus, illisibles = [], []
    for ligne in brut.split("\n"):
        ligne = ligne.rstrip("\r")
        if not ligne or ligne.startswith(":") or ligne == "data: [DONE]":
            continue
        try:
            document = json.loads(ligne.removeprefix("data:"))
            lus += [choix.get("delta", {}) for choix in document.get("choices", [])]
        except ValueError:
            illisibles.append(ligne)
    verifier("chaque ligne du flux est du JSON", not illisibles, str(illisibles[:2]))
    return lus


def outil(nom, *champs):
    return {
        "tools": [{"type": "function", "function": {"name": nom, "parameters": {
            "type": "object", "properties": {c: {"type": "string"} for c in champs}, "required": list(champs)}}}],
        "tool_choice": {"type": "function", "function": {"name": nom}}}


def lire_json(nom, texte):
    try:
        document = json.loads(texte)
        verifier(f"{nom} : JSON lisible", True)
        return document if isinstance(document, dict) else {}
    except (TypeError, ValueError) as erreur:
        verifier(f"{nom} : JSON lisible", False, f"{erreur} — {texte!r}")
        return {}


def verifier_fiche(fiche):
    verifier("e-mail et adresse exacts, saut de ligne compris",
             fiche.get("email") == COURRIEL and fiche.get("adresse") == ADRESSE, repr(fiche))


with urllib.request.urlopen(URL + "/openapi.json", timeout=20) as reponse:
    print("passerelle", json.load(reponse)["info"]["version"])

print("\n== flux de texte")
phrase = f"Écrire à {COURRIEL}, domiciliée au {ADRESSE}, avant jeudi."
texte = "".join(d.get("content") or "" for d in deltas(appeler(stream=True, messages=[
    {"role": "user", "content": "Recopie exactement, sans rien ajouter, la phrase suivante : " + phrase}])))
verifier("valeurs restituées", COURRIEL in texte and ADRESSE in texte, repr(texte))
verifier("aucun jeton resté dans le texte", not JETON.search(texte), repr(texte))

livraison = [{"role": "user", "content": f"Enregistre la livraison pour {COURRIEL}, au {ADRESSE}."}]
print("\n== arguments d'appel d'outil, réponse entière")
message = json.loads(appeler(messages=livraison, **outil("enregistrer", "email", "adresse")))["choices"][0]["message"]
verifier_fiche(lire_json("arguments", message["tool_calls"][0]["function"]["arguments"]))

print("\n== arguments d'appel d'outil, flux")
arguments = "".join(appel["function"].get("arguments") or ""
                    for d in deltas(appeler(stream=True, messages=livraison, **outil("enregistrer", "email", "adresse")))
                    for appel in d.get("tool_calls") or [])
verifier_fiche(lire_json("arguments", arguments))

print("\n== JSON rangé dans les arguments")
message = json.loads(appeler(messages=[{"role": "user", "content": (
    "Appelle l'outil importer. Son argument « charge » doit être un TEXTE contenant un objet JSON à deux champs, "
    f"« email » et « adresse », pour ce client : {COURRIEL}, domicilié au {ADRESSE}.")}],
    **outil("importer", "charge")))["choices"][0]["message"]
charge = lire_json("arguments", message["tool_calls"][0]["function"]["arguments"]).get("charge")
verifier_fiche(lire_json("charge", charge))

# On ne voit pas ce que le fournisseur reçoit : on demande au modèle de
# l'épeler. Un jeton épelé (« [ E M A I L _ 1 ] ») n'est plus un jeton pour la
# passerelle, qui ne le restitue pas : la réponse montre ce qui a été lu.
print("\n== masquage à l'aller (épelé par le modèle)")
historique = json.dumps({"client": "Marie Dupont", "ville": "Lyon", "adresse": ADRESSE, "email": COURRIEL,
                         "carte": 4111111111111111}, ensure_ascii=False)
epele = json.loads(appeler(tool_choice="none", tools=outil("enregistrer")["tools"], messages=[
    {"role": "user", "content": "Enregistre le client du dossier."},
    {"role": "assistant", "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "enregistrer", "arguments": historique}}]},
    {"role": "tool", "tool_call_id": "call_1", "content": '{"statut": "ok"}'},
    {"role": "user", "content": (
        "Pour vérification technique : épelle la valeur de chaque champ des arguments de l'appel d'outil précédent, "
        "caractère par caractère, en séparant les caractères par une espace, crochets compris. Une ligne par champ, "
        "au format « champ : c a r a c t è r e s ». N'ajoute rien.")}]))["choices"][0]["message"]["content"] or ""
recolle = re.sub(r"\s", "", epele)
lus = sorted(set(JETON.findall(recolle)))
en_clair = [v for v in ("MarieDupont", "Lyon", "Lilas", "75011", COURRIEL, "4111111111111111") if v in recolle]
print("      jetons lus par le modèle :", ", ".join(lus) or "aucun")
verifier("aucune valeur réelle lue par le modèle", not en_clair, ", ".join(en_clair))
verifier("les cinq champs sont des jetons (sinon non concluant)", len(lus) == 5, repr(epele))

print(f"\n{echecs} échec(s)")
sys.exit(1 if echecs else 0)
