"""Essai du proxy en local : ce que voit le fournisseur, ce qui en revient.

    cargo build --locked --target-dir target/verif
    python essais/proxy/local.py target/verif/debug/pseudo-gateway

Lance le binaire donné sur un port libre (coffre en mémoire, clés tirées au
hasard) devant un faux fournisseur, qui note ce qu'il reçoit et renvoie les
arguments d'appel d'outil tels qu'il les a lus : en réponse entière, puis en
flux découpé tous les cinq caractères, jetons coupés compris. Rien ne sort de
la machine, les données sont inventées.

Demande un Presidio joignable (PRESIDIO_URL, http://127.0.0.1:5002 par défaut).
Code de sortie : 0 si tout est conforme, 1 sinon.
"""
import json, os, secrets, socket, subprocess, sys, tempfile, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.stdout.reconfigure(encoding="utf-8")
if len(sys.argv) != 2:
    sys.exit(__doc__)
PRESIDIO = os.environ.get("PRESIDIO_URL", "http://127.0.0.1:5002")
ADRESSE = "12 rue des Lilas\n75011 Paris Cedex"


def texte_json(valeur):
    return json.dumps(valeur, ensure_ascii=False)


# (nom, arguments envoyés, fragments sensibles, écarts connus au retour)
# Un écart connu est une limite documentée dans le README, pas un échec.
CAS = [
    ("appel d'outil",
     '{ "client": "Marie Dupont", "ville": "Lyon",\n  "note": "Rappeler\\nPaul Martin au 06 12 34 56 78", "Jean Durand": "absent" }',
     ["Marie Dupont", "Lyon", "Paul Martin", "06 12 34 56 78", "Jean Durand"], {}),
    ("fiche client",
     texte_json({"nom": "Durand", "prenom": "Sophie", "adresse": "8 avenue Foch", "ville": "Bordeaux",
                 "employeur": "Acme Conseil", "commentaire": "Vue avec M. Bernard Petit à Nantes le 3 mars."}),
     ["Durand", "Sophie", "avenue Foch", "Bordeaux", "Acme Conseil", "Bernard Petit", "Nantes"], {}),
    ("liste de noms",
     texte_json({"participants": ["Alice Moreau", "Karim Benali", "Lucie Faure"], "lieu": "Marseille"}),
     ["Alice Moreau", "Karim Benali", "Lucie Faure", "Marseille"], {}),
    ("adresse sur deux lignes",
     texte_json({"adresse": ADRESSE, "email": "marie.dupont@exemple.fr", "iban": "FR76 3000 6000 0112 3456 7890 189"}),
     ["Lilas", "75011", "marie.dupont@exemple.fr", "FR76 3000"], {}),
    ("carte écrite en nombre",
     '{"carte": 4111111111111111}', ["4111111111111111"],
     {"entière": "le nombre revient entre guillemets", "flux": "le nombre revient entre guillemets"}),
    ("guillemets et barre oblique",
     texte_json({"societe": 'SCI "Les Lilas" \\ Nord', "gerant": "Paul Martin"}), ["Paul Martin"], {}),
    ("JSON rangé dans un JSON",
     texte_json({"charge": texte_json({"contact": "Marie Dupont", "tel": "06 12 34 56 78", "adresse": ADRESSE}),
                 "source": "crm"}),
     ["Marie Dupont", "06 12 34 56 78", "Lilas", "75011"],
     {"flux": "seul le premier niveau est restitué échappé"}),
    ("document de 301 champs",
     json.dumps({f"champ_{i}": "valeur" for i in range(300)} | {"email": "marie.dupont@exemple.fr"}),
     ["marie.dupont@exemple.fr"], {}),
]

recus = []


class Fournisseur(BaseHTTPRequestHandler):
    def do_POST(self):
        vu = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        arguments = vu["messages"][-1]["tool_calls"][0]["function"]["arguments"]
        recus.append(arguments)

        def appel(morceau):
            return [{"index": 0, "function": {"name": "noter", "arguments": morceau}}]

        if vu["stream"]:
            morceaux = [arguments[i:i + 5] for i in range(0, len(arguments), 5)]
            corps = "".join("data: " + json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": appel(m)}}]}) + "\n\n"
                            for m in morceaux) + "data: [DONE]\n\n"
            genre = "text/event-stream"
        else:
            corps = json.dumps({"choices": [{"message": {"role": "assistant", "tool_calls": appel(arguments)}}]})
            genre = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", genre)
        self.send_header("Content-Length", str(len(corps.encode())))
        self.end_headers()
        self.wfile.write(corps.encode())

    def log_message(self, *_):
        pass


def port_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def appeler(base, cle, port_fournisseur, arguments, flux, espace):
    """Rend (arguments vus par le fournisseur, arguments rendus à l'appelant)."""
    corps = {"stream": flux, "messages": [
        {"role": "user", "content": "Suite du dossier."},
        {"role": "assistant", "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": "noter", "arguments": arguments}}]}]}
    requete = urllib.request.Request(
        f"{base}/proxy/127.0.0.1:{port_fournisseur}/v1/chat/completions", data=json.dumps(corps).encode(),
        headers={"Content-Type": "application/json", "X-Api-Key": cle, "X-Tenant-Id": espace})
    with urllib.request.urlopen(requete, timeout=60) as reponse:
        brut = reponse.read().decode("utf-8")
    if not flux:
        return recus[-1], json.loads(brut)["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    rendu = ""
    for ligne in brut.split("\n"):
        if ligne.startswith("data:") and ligne[5:].strip() != "[DONE]":
            rendu += json.loads(ligne[5:])["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
    return recus[-1], rendu


def est_json(texte):
    try:
        json.loads(texte)
        return True
    except ValueError:
        return False


# Sans Presidio, les noms partent en clair : l'essai accuserait le proxy à tort.
try:
    urllib.request.urlopen(PRESIDIO + "/health", timeout=5).close()
except OSError as erreur:
    sys.exit(f"Presidio injoignable sur {PRESIDIO} : {erreur}")

serveur = HTTPServer(("127.0.0.1", 0), Fournisseur)
threading.Thread(target=serveur.serve_forever, daemon=True).start()
cle, port = "essai_" + secrets.token_hex(16), port_libre()
base = f"http://127.0.0.1:{port}"
environnement = dict(
    os.environ, VAULT_STORE="memory", BIND_ADDR="127.0.0.1", PORT=str(port), GATEWAY_API_KEY=cle,
    PSEUDO_KEY_1=secrets.token_hex(32), PSEUDO_CURRENT_KEY_ID="1", PSEUDO_INDEX_KEY=secrets.token_hex(32),
    PRESIDIO_URL=PRESIDIO, PROXY_ALLOWED_HOSTS="127.0.0.1")
echecs = 0
# Journal dans un fichier : un tube que personne ne lit finit par bloquer la passerelle.
with tempfile.TemporaryFile() as journal:
    passerelle = subprocess.Popen([os.path.abspath(sys.argv[1])], env=environnement, stdout=journal, stderr=journal)
    try:
        for _ in range(60):
            if passerelle.poll() is not None:
                journal.seek(0)
                sys.exit("la passerelle s'est arrêtée :\n" + journal.read().decode("utf-8", "replace")[-2000:])
            try:
                with urllib.request.urlopen(base + "/openapi.json", timeout=1) as reponse:
                    print("passerelle", json.load(reponse)["info"]["version"], "\n")
                break
            except OSError:
                time.sleep(0.5)
        else:
            sys.exit("la passerelle n'a pas répondu en 30 s")

        for n, (nom, arguments, sensibles, ecarts) in enumerate(CAS):
            for flux in (False, True):
                mode = "flux" if flux else "entière"
                vu, rendu = appeler(base, cle, serveur.server_port, arguments, flux, f"cas-{n}")
                defauts = [f"en clair chez le fournisseur : {s}" for s in sensibles if s in vu]
                if not est_json(vu):
                    defauts.append("le fournisseur reçoit un JSON cassé")
                if not est_json(rendu):
                    defauts.append("l'appelant reçoit un JSON cassé")
                elif rendu != arguments and mode not in ecarts:
                    defauts.append(f"aller-retour infidèle : {rendu[:200]}")
                echecs += bool(defauts)
                note = f" (limite connue : {ecarts[mode]})" if rendu != arguments and mode in ecarts else ""
                print(f"{'ÉCHEC' if defauts else 'OK   '} {nom}, {mode}{note}")
                for defaut in defauts:
                    print("        ", defaut)
            print("         vu :", vu if len(vu) < 300 else vu[:140] + " … " + vu[-100:])
    finally:
        passerelle.terminate()
        passerelle.wait(10)
        serveur.shutdown()
    journal.seek(0)
    pannes = journal.read().decode("utf-8", "replace").count("détection des noms interrompue")

if pannes:
    print(f"\nPresidio en panne pendant l'essai ({pannes} appels) : résultats non concluants")
print(f"\n{2 * len(CAS)} passages, {echecs} échec(s)")
sys.exit(1 if echecs or pannes else 0)
