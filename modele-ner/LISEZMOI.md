# Modèle du détecteur de noms intégré

Ce dossier ne contient que le **vocabulaire** du modèle. Le modèle lui-même
(`model.onnx`, 270 Mo) n'est pas dans le dépôt : `pseudo-gateway
telecharger-modele` le pose à côté du programme et vérifie son empreinte.

| Fichier | Rôle | Origine |
|---|---|---|
| `tokenizer.json` | découpe le texte en jetons ; compilé dans le binaire avec l'option `ner-integre` | produit par `generer_vocabulaire.py` |
| `generer_vocabulaire.py` | régénère `tokenizer.json` | écrit pour ce dépôt |
| `model.onnx` (absent) | le modèle | téléchargé chez le client |

## Origine et licence

- Modèle : [`cmarkea/distilcamembert-base-ner`](https://huggingface.co/cmarkea/distilcamembert-base-ner),
  de Crédit Mutuel Arkéa, **licence MIT** (fiche du modèle), révision
  `e539d952f70088b450c300c28ba455da87f2dc4b`.
  `model.onnx` : 270 089 674 octets, SHA-256
  `666ce15c968ca49874d2449aa9b83164dbb1126090d012dda7c35b2ef3672e1d`.
- Il dérive de DistilCamemBERT et de CamemBERT (licence MIT), et a été entraîné
  sur `Jean-Baptiste/wikiner_fr`, tiré de Wikipédia.
- `tokenizer.json` est la conversion du fichier `sentencepiece.bpe.model` de ce
  même dépôt, à cette même révision. Rien n'est pris ailleurs.

La licence MIT permet de redistribuer le modèle et son vocabulaire, à condition
de garder la mention de licence et d'auteur : c'est l'objet de ce fichier, à
joindre à toute copie du modèle que l'on hébergerait soi-même.
