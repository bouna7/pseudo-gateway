/**
 * Interroger Claude sans lui confier de données personnelles.
 *
 *     masquer (passerelle) → interroger (Claude) → filtrer → restituer (passerelle)
 *
 *     npm install @anthropic-ai/sdk
 *
 * Variables attendues : PGW_URL, PGW_KEY (passerelle) et ANTHROPIC_API_KEY (Claude).
 */

import Anthropic from '@anthropic-ai/sdk';

import { PseudoGateway } from './pseudo-gateway.mjs';

// Les exemples s'écrivent [PERSON_n], jamais avec un vrai numéro : le modèle le recopierait.
const CONSIGNE = `\
Les éléments entre crochets, de la forme [PERSON_n] ou [EMAIL_n], remplacent des \
données personnelles. Recopie-les exactement, crochets compris, quand tu en as \
besoin. N'en invente jamais et ne change jamais leur numéro.
Les crochets leur sont réservés : n'écris aucun autre texte entre crochets.
Si une information te manque, ne l'invente pas : dis en toutes lettres qu'elle \
reste à préciser.`;

// Un jeton, y compris recopié de travers : [person_1], [PERSON 1], \[PERSON\_1\].
// La passerelle restitue aussi ces écritures : le filtre doit toutes les connaître.
const JETON = /\\?\[([A-Za-z]+)(?:\\?_|[ \u00a0\u202f])([0-9]+)\\?\]/g;

/** Envoie le texte MASQUÉ à Claude et rend sa réponse. */
async function appelerClaude(texte) {
  const reponse = await claude.beta.messages.create({
    model: 'claude-opus-5-5',
    max_tokens: 16000,
    system: CONSIGNE,
    messages: [{ role: 'user', content: texte }],
    // Si Claude décline à tort une demande, un autre modèle prend le relais.
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
  });
  if (reponse.stop_reason === 'refusal') {
    throw new Error('Claude a refusé de répondre à cette demande.');
  }
  if (reponse.stop_reason === 'max_tokens') {
    throw new Error('Réponse coupée : augmentez max_tokens.');
  }
  return reponse.content
    .filter((bloc) => bloc.type === 'text')
    .map((bloc) => bloc.text)
    .join('');
}

/**
 * Écarte les jetons que le modèle aurait inventés.
 *
 * Un numéro inventé peut exister dans le coffre et désigner quelqu'un d'autre :
 * on ne restitue que les jetons qu'on a soi-même envoyés.
 */
function garderNosJetons(texte, jetons) {
  return texte.replace(JETON, (entier, type, numero) =>
    jetons.includes(`${type.toUpperCase()}_${numero}`) ? entier : '[inconnu]',
  );
}

const gw = new PseudoGateway(process.env.PGW_URL, process.env.PGW_KEY);
const claude = new Anthropic(); // lit ANTHROPIC_API_KEY

const question =
  'Rédige un court e-mail à Marie Dupont (marie@exemple.fr, 06 12 34 56 78) ' +
  'pour lui confirmer son rendez-vous de jeudi à 14 h à Lyon. ' +
  'Signe : Claire Martin, cabinet Morel.';

const propre = await gw.pseudonymize(question);
console.log(`── Ce que Claude reçoit ──\n${propre.text}`);

const brut = await appelerClaude(propre.text);
console.log(`\n── Ce que Claude répond ──\n${brut}`);

const lisible = await gw.depseudonymize(garderNosJetons(brut, propre.tokens));
console.log(`\n── Ce que vous lisez ──\n${lisible}`);
