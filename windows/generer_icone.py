"""Dessine `pseudon.ico`, l'icône de l'installateur et des raccourcis Windows.

Même dessin que l'icône du site (un « p » entre crochets sur fond bleu),
retracé ici parce qu'un fichier .ico ne se déduit pas d'un .svg sans outil
de plus. À relancer seulement si le logo change :

    python windows/generer_icone.py        (demande Pillow)
"""
from pathlib import Path

from PIL import Image, ImageDraw

BLEU, OR, BLANC = "#2457c5", "#ffd27a", "#ffffff"
GRILLE = 64          # le dessin d'origine tient dans 64 x 64
ECHELLE = 16         # tracé en 1024 px, puis réduit : bords lisses
TRAIT = 5.5


def trait(dessin, points, couleur):
    """Ligne brisée à bouts et angles ronds, comme dans le .svg."""
    pts = [(x * ECHELLE, y * ECHELLE) for x, y in points]
    largeur = round(TRAIT * ECHELLE)
    dessin.line(pts, fill=couleur, width=largeur, joint="curve")
    r = largeur / 2
    for x, y in pts:
        dessin.ellipse([x - r, y - r, x + r, y + r], fill=couleur)


def dessiner():
    cote = GRILLE * ECHELLE
    image = Image.new("RGBA", (cote, cote), (0, 0, 0, 0))
    d = ImageDraw.Draw(image)
    d.rounded_rectangle([0, 0, cote - 1, cote - 1], radius=14 * ECHELLE, fill=BLEU)
    trait(d, [(18, 13), (11, 13), (11, 51), (18, 51)], OR)
    trait(d, [(46, 13), (53, 13), (53, 51), (46, 51)], OR)
    trait(d, [(25, 23), (25, 46)], BLANC)
    cx, cy, r, demi = 32 * ECHELLE, 30 * ECHELLE, 7 * ECHELLE, TRAIT * ECHELLE / 2
    d.ellipse([cx - r - demi, cy - r - demi, cx + r + demi, cy + r + demi], fill=BLANC)
    d.ellipse([cx - r + demi, cy - r + demi, cx + r - demi, cy + r - demi], fill=BLEU)
    return image


if __name__ == "__main__":
    sortie = Path(__file__).with_name("pseudon.ico")
    tailles = [256, 128, 64, 48, 32, 24, 16]
    dessiner().resize((256, 256), Image.LANCZOS).save(sortie, sizes=[(t, t) for t in tailles])
    print(f"{sortie} : {sortie.stat().st_size} octets, tailles {tailles}")
