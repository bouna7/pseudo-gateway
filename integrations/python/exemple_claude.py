"""Interroger Claude sans lui confier de données personnelles.

    masquer (passerelle) → interroger (Claude) → filtrer → restituer (passerelle)

    pip install anthropic

Variables attendues : PGW_URL, PGW_KEY (passerelle) et ANTHROPIC_API_KEY (Claude).
"""

import os
import re
import sys

import anthropic

from pseudo_gateway import PseudoGateway

# Les exemples s'écrivent [PERSON_n], jamais avec un vrai numéro : le modèle le recopierait.
CONSIGNE = """\
Les éléments entre crochets, de la forme [PERSON_n] ou [EMAIL_n], remplacent des \
données personnelles. Recopie-les exactement, crochets compris, quand tu en as \
besoin. N'en invente jamais et ne change jamais leur numéro.
Les crochets leur sont réservés : n'écris aucun autre texte entre crochets.
Si une information te manque, ne l'invente pas : dis en toutes lettres qu'elle \
reste à préciser."""

# Un jeton, y compris recopié de travers : [person_1], [PERSON 1], \[PERSON\_1\].
# La passerelle restitue aussi ces écritures : le filtre doit toutes les connaître.
JETON = re.compile(r"\\?\[([A-Za-z]+)(?:\\?_|[ \u00a0\u202f])([0-9]+)\\?\]")


def appeler_claude(texte: str) -> str:
    """Envoie le texte MASQUÉ à Claude et rend sa réponse."""
    reponse = claude.beta.messages.create(
        model="claude-opus-5-5",
        max_tokens=16000,
        system=CONSIGNE,
        messages=[{"role": "user", "content": texte}],
        # Si Claude décline à tort une demande, un autre modèle prend le relais.
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    )
    if reponse.stop_reason == "refusal":
        raise RuntimeError("Claude a refusé de répondre à cette demande.")
    if reponse.stop_reason == "max_tokens":
        raise RuntimeError("Réponse coupée : augmentez max_tokens.")
    return "".join(bloc.text for bloc in reponse.content if bloc.type == "text")


def garder_nos_jetons(texte: str, jetons: list[str]) -> str:
    """Écarte les jetons que le modèle aurait inventés.

    Un numéro inventé peut exister dans le coffre et désigner quelqu'un d'autre :
    on ne restitue que les jetons qu'on a soi-même envoyés.
    """
    return JETON.sub(
        lambda m: m.group() if f"{m.group(1).upper()}_{m.group(2)}" in jetons else "[inconnu]",
        texte,
    )


sys.stdout.reconfigure(encoding="utf-8")  # accents et emojis, même sous Windows
gw = PseudoGateway(os.environ["PGW_URL"], os.environ["PGW_KEY"])
claude = anthropic.Anthropic()  # lit ANTHROPIC_API_KEY

question = (
    "Rédige un court e-mail à Marie Dupont (marie@exemple.fr, 06 12 34 56 78) "
    "pour lui confirmer son rendez-vous de jeudi à 14 h à Lyon. "
    "Signe : Claire Martin, cabinet Morel."
)

propre = gw.pseudonymize(question)
print("── Ce que Claude reçoit ──", propre.text, sep="\n")

brut = appeler_claude(propre.text)
print("\n── Ce que Claude répond ──", brut, sep="\n")

print("\n── Ce que vous lisez ──", gw.depseudonymize(garder_nos_jetons(brut, propre.tokens)), sep="\n")
