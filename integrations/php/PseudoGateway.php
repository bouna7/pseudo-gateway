<?php

declare(strict_types=1);

/**
 * Client PHP pour la passerelle de pseudonymisation.
 *
 * PHP 8.1+ et l'extension curl, présente dans presque toutes les installations.
 * Rien à installer avec Composer.
 *
 *     require 'PseudoGateway.php';
 *
 *     $gw = new PseudoGateway(getenv('PGW_URL'), getenv('PGW_KEY'));
 *
 *     $propre = $gw->pseudonymize('Marie Dupont (marie@exemple.fr) a signé.');
 *     echo $propre->text;        // [PERSON_1] ([EMAIL_1]) a signé.
 *
 *     $reponse = appelerVotreIA($propre->text);
 *     echo $gw->depseudonymize($reponse);
 */

/**
 * Erreur renvoyée par la passerelle.
 *
 * `errorCode` reprend le champ `error` de la réponse (`unauthorized`,
 * `quota_exceeded`…) : c'est lui qu'il faut tester, pas le message, qui est
 * destiné aux humains. `status` vaut 0 quand la passerelle n'a pas répondu.
 */
final class PseudoGatewayException extends RuntimeException
{
    public function __construct(
        public readonly int $status,
        public readonly string $errorCode,
        string $message,
    ) {
        parent::__construct("[$status $errorCode] $message", $status);
    }
}

/**
 * Texte prêt à partir vers le modèle, et jetons qu'il contient.
 *
 * `tokens` liste les jetons SANS crochets (`EMAIL_1`), alors que le texte les
 * écrit entre crochets (`[EMAIL_1]`) ; `bracketed()` donne cette seconde forme.
 */
final class Pseudonymized
{
    /** @param list<string> $tokens */
    public function __construct(
        public readonly string $text,
        public readonly array $tokens = [],
    ) {
    }

    /** @return list<string> */
    public function bracketed(): array
    {
        return array_map(static fn (string $t): string => "[$t]", $this->tokens);
    }
}

final class PseudoGateway
{
    private readonly string $baseUrl;

    /**
     * @param ?string $tenantId cloisonne les jetons à l'intérieur de votre
     *   compte, par exemple un espace par dossier client. Les jetons créés sous
     *   un tenant ne sont restituables que sous le même tenant.
     */
    public function __construct(
        string $baseUrl,
        private readonly string $apiKey,
        private readonly ?string $tenantId = null,
        private readonly int $timeout = 30,
        private readonly int $maxRetries = 2,
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    /**
     * Remplace les données sensibles par des jetons réversibles.
     *
     * @param list<array{type: string, value: string}> $customTerms termes que la
     *   détection automatique ignore, par exemple
     *   `[['type' => 'PROJET', 'value' => 'Horizon']]`
     * @param ?list<string> $unmaskedTypes catégories laissées en clair, parmi
     *   `'COUNTRY'` (pays), `'BANK'` (banques) et `'HOSPITAL'` (hôpitaux et
     *   cliniques). Tout le reste est toujours masqué ; ce qui est listé est
     *   envoyé tel quel au modèle. Sans lui, le réglage du compte s'applique ;
     *   `[]` masque tout.
     */
    public function pseudonymize(string $text, array $customTerms = [], ?array $unmaskedTypes = null): Pseudonymized
    {
        $payload = ['text' => $text];
        if ($customTerms !== []) {
            $payload['custom_terms'] = $customTerms;
        }
        if ($unmaskedTypes !== null) {
            $payload['unmasked_types'] = $unmaskedTypes;
        }
        $data = $this->post('/v1/pseudonymize', $payload);

        return new Pseudonymized($data['text'], $data['tokens'] ?? []);
    }

    /**
     * Restitue les valeurs réelles d'un texte contenant des jetons. Un jeton
     * inconnu est laissé tel quel : la méthode ne lève pas d'exception.
     */
    public function depseudonymize(string $text): string
    {
        return $this->post('/v1/depseudonymize', ['text' => $text])['text'];
    }

    /**
     * Compte associé à la clé et consommation du mois.
     *
     * @return array<string, mixed>
     */
    public function me(): array
    {
        return $this->request('GET', '/v1/me');
    }

    // ── interne ──────────────────────────────────────────────────────────

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function post(string $path, array $payload): array
    {
        if ($this->tenantId !== null) {
            $payload['tenant_id'] = $this->tenantId;
        }

        return $this->request('POST', $path, $payload);
    }

    /**
     * @param ?array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null): array
    {
        $headers = ['X-Api-Key: ' . $this->apiKey];
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
        ];
        // Sous Windows (WAMP, XAMPP), PHP n'a souvent aucun certificat racine
        // configuré et refuse toute adresse https : on prend ceux du système.
        // Possible depuis PHP 8.2 ; avant, renseignez `curl.cainfo` dans php.ini.
        if (PHP_OS_FAMILY === 'Windows' && !ini_get('curl.cainfo') && defined('CURLSSLOPT_NATIVE_CA')) {
            $options[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA;
        }
        if ($payload !== null) {
            $headers[] = 'Content-Type: application/json; charset=utf-8';
            $options[CURLOPT_POSTFIELDS] = json_encode(
                $payload,
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE,
            );
        }

        for ($essai = 0; ; $essai++) {
            $attente = 0;
            $curl = curl_init($this->baseUrl . $path);
            curl_setopt_array($curl, $options + [
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_HEADERFUNCTION => static function ($_, string $ligne) use (&$attente): int {
                    if (stripos($ligne, 'retry-after:') === 0) {
                        $attente = (int) trim(substr($ligne, 12));
                    }

                    return strlen($ligne);
                },
            ]);
            $corps = curl_exec($curl);
            if ($corps === false) {
                throw new PseudoGatewayException(0, 'unreachable', curl_error($curl));
            }
            $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
            if ($status >= 200 && $status < 300) {
                return json_decode($corps, true, flags: JSON_THROW_ON_ERROR);
            }
            // 429 : quota mensuel épuisé (inutile de réessayer) ou limite par
            // minute (Retry-After dit quand revenir).
            if ($status === 429 && $attente > 0 && $essai < $this->maxRetries) {
                sleep(min($attente, 60));
                continue;
            }
            // Pas du JSON : un proxy a répondu à la place de la passerelle.
            $erreur = json_decode($corps, true);
            $erreur = is_array($erreur) ? $erreur : [];
            throw new PseudoGatewayException(
                $status,
                $erreur['error'] ?? '',
                $erreur['message'] ?? $corps,
            );
        }
    }
}
