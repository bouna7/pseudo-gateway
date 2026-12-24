"""Régénère `tokenizer.json`, le vocabulaire du détecteur de noms intégré.

    pip install transformers sentencepiece protobuf
    python modele-ner/generer_vocabulaire.py

Le dépôt du modèle (`cmarkea/distilcamembert-base-ner`, licence MIT) fournit son
vocabulaire au format SentencePiece (`sentencepiece.bpe.model`). La passerelle
le lit au format `tokenizer.json` : ce script fait la conversion, depuis une
révision figée du dépôt, et écrit le fichier à côté de lui. Rien n'est pris
ailleurs. À relancer seulement si l'on change de modèle ou de révision.
"""
import hashlib, pathlib, sys

from transformers import AutoTokenizer

DEPOT = "cmarkea/distilcamembert-base-ner"
REVISION = "e539d952f70088b450c300c28ba455da87f2dc4b"  # la même que le modèle téléchargé
SORTIE = pathlib.Path(__file__).parent / "tokenizer.json"

decoupeur = AutoTokenizer.from_pretrained(DEPOT, revision=REVISION, use_fast=True)
if not getattr(decoupeur, "is_fast", False):
    sys.exit("conversion impossible : la version rapide du découpeur n'est pas disponible")
# Une ligne par entrée : le fichier se compare d'une révision à l'autre.
SORTIE.write_text(decoupeur.backend_tokenizer.to_str(pretty=True) + "\n", encoding="utf-8", newline="\n")
print(SORTIE, SORTIE.stat().st_size, "octets", hashlib.sha256(SORTIE.read_bytes()).hexdigest())
