<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use RuntimeException;

/** Verifies the short-lived Symfony session proof, not a CRM API token. */
final class OidcBrowserProof
{
    public function __construct(private readonly Config $config)
    {
    }

    private function origin(): string
    {
        return 'https://'.parse_url($this->config->oauthIssuer, PHP_URL_HOST);
    }

    public function authorizeUrl(string $state): string
    {
        $this->requireKey();

        return $this->origin().'/oidc/mcp-approval?'.http_build_query([
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public function subject(string $code, string $state): string
    {
        return $this->identity($code, $state)['subject'];
    }

    /** @return array{subject: string, system_admin: bool} */
    public function identity(string $code, string $state): array
    {
        $key = $this->requireKey();
        try {
            if (strlen($code) > 4096 || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $state)) {
                throw new RuntimeException('Invalid browser proof');
            }
            $claims = JWT::decode($code, new Key(base64_encode($key), 'EdDSA'));
            $now = time();
            if (($claims->iss ?? null) !== $this->origin()
                || ($claims->aud ?? null) !== $this->config->oauthIssuer.'/callback'
                || ($claims->purpose ?? null) !== 'suitecrm-mcp-browser-approval-v1'
                || !is_string($claims->state ?? null) || !hash_equals($state, $claims->state)
                || !is_int($claims->iat ?? null) || !is_int($claims->exp ?? null)
                || $claims->iat > $now || $claims->exp <= $now
                || $claims->exp <= $claims->iat || $claims->exp - $claims->iat > 60
                || !is_string($claims->sub ?? null)) {
                throw new RuntimeException('Invalid browser proof');
            }

            // Old signers have no administrator assertion; strings/integers
            // must never be coerced into an authority grant.
            return ['subject' => Policy::userId($claims->sub), 'system_admin' => ($claims->system_admin ?? false) === true];
        } catch (\Throwable) {
            // Never include signed identity material or callback parameters.
            throw new BrowserApprovalFormError('approval_proof_invalid_or_expired');
        }
    }

    private function requireKey(): string
    {
        $key = $this->config->browserApprovalPublicKey;
        if ($key === null || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new BrowserApprovalFormError('approval_not_configured');
        }

        return $key;
    }
}
