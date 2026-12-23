<?php

/**
 * Interroger Claude sans lui confier de données personnelles.
 *
 *     masquer (passerelle) → interroger (Claude) → filtrer → restituer (passerelle)
 *
 *     composer require anthropic-ai/sdk "guzzlehttp/guzzle:^7"
 *
 * PHP 8.2+. Variables attendues : PGW_URL, PGW_KEY (passerelle) et
 * ANTHROPIC_API_KEY (Claude).
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';
require __DIR__ . '/PseudoGateway.php';

use Anthropic\Client;
use GuzzleHttp\Client as GuzzleClient;

// Les exemples s'écrivent [PERSON_n], jamais avec un vrai numéro : le modèle le recopierait.
const CONSIGNE = <<<'TEXTE'
    Les éléments entre crochets, de la forme [PERSON_n] ou [EMAIL_n], remplacent des données personnelles. Recopie-les exactement, crochets compris, quand tu en as besoin. N'en invente jamais et ne change jamais leur numéro.
    Les crochets leur sont réservés : n'écris aucun autre texte entre crochets.
    Si une information te manque, ne l'invente pas : dis en toutes lettres qu'elle reste à préciser.
    TEXTE;

// Un jeton, y compris recopié de travers : [person_1], [PERSON 1], \[PERSON\_1\].
// La passerelle restitue aussi ces écritures : le filtre doit toutes les connaître.
const JETON = '/\\\\?\[([A-Za-z]+)(?:\\\\?_|[ \x{00a0}\x{202f}])([0-9]+)\\\\?\]/u';

/** Lit un réglage obligatoire, avec un message clair s'il manque. */
function reglage(string $nom): string
{
    return getenv($nom) ?: throw new RuntimeException("$nom n'est pas défini.");
}

/** Envoie le texte MASQUÉ à Claude et rend sa réponse. */
function appelerClaude(Client $claude, string $texte): string
{
    $reponse = $claude->beta->messages->create(
        model: 'claude-opus-5-5',
        maxTokens: 16000,
        system: CONSIGNE,
        messages: [['role' => 'user', 'content' => $texte]],
        // Si Claude décline à tort une demande, un autre modèle prend le relais.
        betas: ['server-side-fallback-2026-07-01'],
        fallbacks: 'default',
    );
    if ($reponse->stopReason === 'refusal') {
        throw new RuntimeException('Claude a refusé de répondre à cette demande.');
    }
    if ($reponse->stopReason === 'max_tokens') {
        throw new RuntimeException('Réponse coupée : augmentez maxTokens.');
    }
    $sortie = '';
    foreach ($reponse->content as $bloc) {
        if ($bloc->type === 'text') {
            $sortie .= $bloc->text;
        }
    }

    return $sortie;
}

/**
 * Écarte les jetons que le modèle aurait inventés.
 *
 * Un numéro inventé peut exister dans le coffre et désigner quelqu'un d'autre :
 * on ne restitue que les jetons qu'on a soi-même envoyés.
 *
 * @param list<string> $jetons
 */
function garderNosJetons(string $texte, array $jetons): string
{
    return preg_replace_callback(
        JETON,
        static fn (array $m): string => in_array(strtoupper($m[1]) . "_$m[2]", $jetons, true)
            ? $m[0]
            : '[inconnu]',
        $texte,
    );
}

if (PHP_OS_FAMILY === 'Windows') {
    @sapi_windows_cp_set(65001); // accents lisibles dans le terminal
}

$gw = new PseudoGateway(reglage('PGW_URL'), reglage('PGW_KEY'));

// Sous WAMP, PHP n'a pas de certificats configurés : on prend ceux de Windows.
$reseau = ['timeout' => 120.0];
if (PHP_OS_FAMILY === 'Windows' && !ini_get('curl.cainfo')) {
    $reseau['curl'] = [CURLOPT_SSL_OPTIONS => CURLSSLOPT_NATIVE_CA];
}
$claude = new Client(
    apiKey: reglage('ANTHROPIC_API_KEY'),
    requestOptions: ['transporter' => new GuzzleClient($reseau)],
);

$question = 'Rédige un court e-mail à Marie Dupont (marie@exemple.fr, 06 12 34 56 78) '
    . 'pour lui confirmer son rendez-vous de jeudi à 14 h à Lyon. '
    . 'Signe : Claire Martin, cabinet Morel.';

$propre = $gw->pseudonymize($question);
echo "── Ce que Claude reçoit ──\n{$propre->text}\n";

$brut = appelerClaude($claude, $propre->text);
echo "\n── Ce que Claude répond ──\n$brut\n";

$lisible = $gw->depseudonymize(garderNosJetons($brut, $propre->tokens));
echo "\n── Ce que vous lisez ──\n$lisible\n";
