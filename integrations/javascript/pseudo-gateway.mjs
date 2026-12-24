/**
 * Client JavaScript pour la passerelle de pseudonymisation.
 *
 * Sans dépendance : `fetch` est intégré à Node.js 18+, Deno et Bun.
 *
 * À utiliser CÔTÉ SERVEUR uniquement. Dans une page web, votre clé d'API serait
 * lisible par n'importe quel visiteur.
 *
 *     import { PseudoGateway } from './pseudo-gateway.mjs';
 *
 *     const gw = new PseudoGateway(process.env.PGW_URL, process.env.PGW_KEY);
 *
 *     const propre = await gw.pseudonymize('Marie Dupont (marie@exemple.fr) a signé.');
 *     console.log(propre.text);      // [PERSON_1] ([EMAIL_1]) a signé.
 *
 *     const reponse = await appelerVotreIA(propre.text);
 *     console.log(await gw.depseudonymize(reponse));
 */

/**
 * Erreur renvoyée par la passerelle.
 *
 * `code` reprend le champ `error` de la réponse (`unauthorized`,
 * `quota_exceeded`…) : c'est lui qu'il faut tester, pas le message, qui est
 * destiné aux humains.
 */
export class PseudoGatewayError extends Error {
  constructor(status, code, message) {
    super(`[${status} ${code}] ${message}`);
    this.name = 'PseudoGatewayError';
    this.status = status;
    this.code = code;
  }
}

export class PseudoGateway {
  #baseUrl;
  #apiKey;
  #tenantId;
  #timeoutMs;
  #maxRetries;

  /**
   * @param {string} baseUrl
   * @param {string} apiKey
   * @param {{tenantId?: string, timeoutMs?: number, maxRetries?: number}} [options]
   *   `tenantId` cloisonne les jetons à l'intérieur de votre compte, par exemple
   *   un espace par dossier client. Les jetons créés sous un tenant ne sont
   *   restituables que sous le même tenant.
   */
  constructor(baseUrl, apiKey, { tenantId, timeoutMs = 30_000, maxRetries = 2 } = {}) {
    if (!baseUrl || !apiKey) {
      throw new TypeError("L'adresse de la passerelle et la clé d'API sont obligatoires.");
    }
    this.#baseUrl = baseUrl.replace(/\/+$/, '');
    this.#apiKey = apiKey;
    this.#tenantId = tenantId;
    this.#timeoutMs = timeoutMs;
    this.#maxRetries = maxRetries;
  }

  /**
   * Remplace les données sensibles par des jetons réversibles.
   *
   * `tokens` liste les jetons SANS crochets (`EMAIL_1`), alors que le texte les
   * écrit entre crochets (`[EMAIL_1]`) ; `bracketed` donne cette seconde forme.
   *
   * @param {string} text
   * @param {{type: string, value: string}[]} [customTerms] termes que la détection
   *   automatique ignore, par exemple `[{ type: 'PROJET', value: 'Horizon' }]`
   * @param {{unmaskedTypes?: string[]}} [options] `unmaskedTypes` laisse en clair
   *   les catégories choisies parmi `'COUNTRY'` (pays), `'BANK'` (banques) et
   *   `'HOSPITAL'` (hôpitaux et cliniques). Tout le reste est toujours masqué ;
   *   ce qui est listé est envoyé tel quel au modèle. Sans lui, le réglage du
   *   compte s'applique ; `[]` masque tout.
   * @returns {Promise<{text: string, tokens: string[], bracketed: string[]}>}
   */
  async pseudonymize(text, customTerms = [], { unmaskedTypes } = {}) {
    const payload = { text };
    if (customTerms.length > 0) payload.custom_terms = customTerms;
    if (unmaskedTypes) payload.unmasked_types = unmaskedTypes;
    const data = await this.#post('/v1/pseudonymize', payload);
    const tokens = data.tokens ?? [];
    return { text: data.text, tokens, bracketed: tokens.map((t) => `[${t}]`) };
  }

  /**
   * Restitue les valeurs réelles d'un texte contenant des jetons. Un jeton
   * inconnu est laissé tel quel : la méthode ne lève pas d'erreur.
   *
   * @param {string} text
   * @returns {Promise<string>}
   */
  async depseudonymize(text) {
    return (await this.#post('/v1/depseudonymize', { text })).text;
  }

  /** Compte associé à la clé et consommation du mois. */
  me() {
    return this.#request('GET', '/v1/me');
  }

  // ── interne ────────────────────────────────────────────────────────────

  #post(path, payload) {
    return this.#request(
      'POST',
      path,
      this.#tenantId ? { ...payload, tenant_id: this.#tenantId } : payload,
    );
  }

  async #request(method, path, payload) {
    const headers = { 'X-Api-Key': this.#apiKey };
    if (payload) headers['Content-Type'] = 'application/json; charset=utf-8';

    for (let essai = 0; ; essai++) {
      const reponse = await fetch(this.#baseUrl + path, {
        method,
        headers,
        body: payload && JSON.stringify(payload),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
      if (reponse.ok) return reponse.json();

      const detail = await reponse.text();
      // 429 : quota mensuel épuisé (inutile de réessayer) ou limite par minute
      // (Retry-After dit quand revenir).
      const attente = Number(reponse.headers.get('Retry-After'));
      if (reponse.status === 429 && attente > 0 && essai < this.#maxRetries) {
        await new Promise((r) => setTimeout(r, Math.min(attente, 60) * 1000));
        continue;
      }
      let erreur = {};
      try {
        erreur = JSON.parse(detail) ?? {};
      } catch {
        // Pas du JSON : un proxy a répondu à la place de la passerelle.
      }
      throw new PseudoGatewayError(reponse.status, erreur.error ?? '', erreur.message ?? detail);
    }
  }
}
