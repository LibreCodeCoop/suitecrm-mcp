<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp;

use RuntimeException;

final readonly class Config
{
    public function __construct(
        public string $suiteCrmBaseUrl,
        public string $suiteCrmClientId,
        public string $suiteCrmClientSecret,
        public string $oauthIssuer,
        public string $mcpResourceUri,
        public string $dataDir,
        public string $encryptionKey,
        public ?string $approverPublicKey,
        public bool $allowWrites,
        public bool $workflowsReviewed,
        public array $allowedHosts,
        public ?string $browserApprovalPublicKey = null,
        public bool $delegatedAdminApproval = false,
        public ?string $publicResourceUri = null,
        /** @var array<string,string> client ID => exact redirect URI, bound to $publicResourceUri. */
        public array $publicClients = [],
        /** @var list<string> HTTPS prefixes a registered (RFC 7591) redirect URI must start with. */
        public array $registrationPrefixes = [],
    ) {
    }

    public static function fromEnvironment(): self
    {
        $base = rtrim(self::required('SUITECRM_BASE_URL'), '/');
        $parts = parse_url($base);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
            || !is_string($parts['host'] ?? null)
            || !preg_match('~^[a-z0-9.-]+$~iD', $parts['host'])
            || !preg_match('~^(?:/[A-Za-z0-9_-]+)*$~D', $parts['path'] ?? '')
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
            || (isset($parts['port']) && $parts['port'] !== 443)) {
            throw new RuntimeException('SUITECRM_BASE_URL must be an HTTPS SuiteCRM origin with an optional path');
        }
        $resource = self::required('MCP_RESOURCE_URI');
        $issuer = rtrim(self::required('MCP_OAUTH_ISSUER'), '/');
        $issuerParts = parse_url($issuer);
        if (!is_array($issuerParts) || ($issuerParts['scheme'] ?? '') !== 'https'
            || ($issuerParts['host'] ?? null) !== $parts['host']
            || !preg_match('~^/[a-z0-9-]+$~iD', $issuerParts['path'] ?? '')
            || $issuerParts['path'] === '/oauth'
            || isset($issuerParts['user']) || isset($issuerParts['pass'])
            || isset($issuerParts['query']) || isset($issuerParts['fragment'])
            || (isset($issuerParts['port']) && $issuerParts['port'] !== 443)) {
            throw new RuntimeException('OAuth issuer must use the SuiteCRM HTTPS origin and a single dedicated path');
        }
        if (!filter_var($resource, FILTER_VALIDATE_URL) || !str_starts_with($resource, 'https://')) {
            throw new RuntimeException('MCP resource must be an HTTPS URI');
        }
        if ((getenv('APP_ENV') ?: '') === 'production') {
            $tunnelId = getenv('OPENAI_TUNNEL_ID');
            if (!is_string($tunnelId) || !preg_match('/^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$/D', $tunnelId)
                || $resource !== 'https://api.openai.com/v1/mcp/'.$tunnelId) {
                throw new RuntimeException('Production MCP resource must exactly match the configured OpenAI tunnel');
            }
        }
        [$publicResource, $publicClients] = self::publicProfile(
            $issuer,
            $resource,
            (string) (getenv('MCP_OAUTH_CLIENT_ID') ?: '')
        );
        $dir = self::required('MCP_DATA_DIR');
        $key = base64_decode(trim(self::secret('MCP_TOKEN_ENCRYPTION_KEY_FILE')), true);
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('Token encryption secret must contain 32 base64-decoded bytes');
        }
        $keyFile = getenv('MCP_APPROVER_PUBLIC_KEY_FILE') ?: '';
        $pub = $keyFile !== '' && is_file($keyFile) ? trim((string) file_get_contents($keyFile)) : null;
        $publicKey = $pub ? base64_decode($pub, true) : null;
        if ($publicKey !== null && (strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES)) {
            throw new RuntimeException('Approval public key is not an Ed25519 32-byte key');
        }
        $browserKeyValue = getenv('MCP_OIDC_APPROVAL_PUBLIC_KEY') ?: '';
        $browserKey = $browserKeyValue === '' ? null : base64_decode($browserKeyValue, true);
        if ($browserKey !== null && (!is_string($browserKey) || strlen($browserKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES)) {
            throw new RuntimeException('OIDC browser approval public key must be an Ed25519 32-byte key');
        }
        return new self(
            $base,
            self::required('SUITECRM_AUTH_CLIENT_ID'),
            self::secret('SUITECRM_AUTH_CLIENT_SECRET_FILE'),
            $issuer,
            $resource,
            $dir,
            $key,
            $publicKey,
            (getenv('MCP_ALLOW_WRITES') ?: 'false') === 'true',
            (getenv('MCP_WORKFLOWS_REVIEWED') ?: 'false') === 'true',
            array_values(array_filter(array_map('trim', explode(',', getenv('MCP_ALLOWED_HOSTS') ?: 'nginx,localhost,127.0.0.1')))),
            $browserKey,
            (getenv('MCP_DELEGATED_ADMIN_APPROVAL') ?: 'false') === 'true',
            $publicResource,
            $publicClients,
            self::registrationPrefixes($publicResource),
        );
    }

    /**
     * Optional dynamic registration for clients whose redirect URI is per user,
     * such as Gemini (https://oauth-redirect.googleusercontent.com/r/).
     *
     * @return list<string>
     */
    private static function registrationPrefixes(?string $publicResource): array
    {
        $value = trim((string) getenv('MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES'));
        if ($value === '') {
            return [];
        }
        if ($publicResource === null) {
            throw new RuntimeException('Dynamic registration needs the public MCP resource');
        }
        $prefixes = array_map('trim', explode(',', $value));
        foreach ($prefixes as $prefix) {
            $parts = parse_url($prefix);
            if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
                || !preg_match('/^[a-z0-9.-]+$/D', (string) ($parts['host'] ?? ''))
                || isset($parts['port']) || isset($parts['user']) || isset($parts['pass'])
                || isset($parts['query']) || isset($parts['fragment'])
                || !preg_match('~^/(?:[A-Za-z0-9._-]+/)+$~D', (string) ($parts['path'] ?? ''))) {
                throw new RuntimeException('Registration prefixes must be https://host/path/');
            }
        }
        return $prefixes;
    }

    /**
     * Optional public resource; each client is bound to it only.
     *
     * @return array{0:?string,1:array<string,string>}
     */
    private static function publicProfile(string $issuer, string $tunnelResource, string $tunnelClient): array
    {
        $resource = trim((string) getenv('MCP_PUBLIC_RESOURCE_URI'));
        $clients = trim((string) getenv('MCP_PUBLIC_OAUTH_CLIENTS'));
        if ($resource === '' && $clients === '') {
            return [null, []];
        }
        if ($resource === '' || $clients === '') {
            throw new RuntimeException('Public MCP resource and its OAuth clients must be configured together');
        }
        $parts = parse_url($resource);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
            || ($parts['host'] ?? null) !== parse_url($issuer, PHP_URL_HOST)
            || isset($parts['port']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
            || !preg_match('~^/[a-z0-9-]+/mcp$~D', (string) ($parts['path'] ?? ''))
            || $parts['path'] === parse_url($issuer, PHP_URL_PATH).'/mcp'
            || $resource === $tunnelResource) {
            throw new RuntimeException('Public MCP resource must be /<segment>/mcp on the issuer HTTPS host');
        }
        $map = [];
        foreach (explode(',', $clients) as $entry) {
            $pair = explode('=', trim($entry), 2);
            if (count($pair) !== 2) {
                throw new RuntimeException('Public OAuth clients use client_id=redirect_uri entries');
            }
            [$id, $redirect] = array_map('trim', $pair);
            if (!preg_match('/^[A-Za-z0-9._-]{8,128}$/D', $id) || $id === $tunnelClient || isset($map[$id])) {
                throw new RuntimeException('Invalid or duplicate public OAuth client ID');
            }
            if (!self::validPublicRedirect($redirect)) {
                throw new RuntimeException('Public OAuth redirect must be exact HTTPS or loopback with a fixed port');
            }
            $map[$id] = $redirect;
        }
        return [$resource, $map];
    }

    private static function validPublicRedirect(string $redirect): bool
    {
        $parts = parse_url($redirect);
        if (!is_array($parts) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment']) || !is_string($parts['host'] ?? null)
            || !str_starts_with((string) ($parts['path'] ?? ''), '/')) {
            return false;
        }
        if (($parts['scheme'] ?? '') === 'https') {
            return preg_match('/^[a-z0-9.-]+$/D', $parts['host']) === 1;
        }
        // RFC 8252 loopback redirect with a fixed port (Claude Code, Gemini CLI).
        return ($parts['scheme'] ?? '') === 'http'
            && in_array($parts['host'], ['localhost', '127.0.0.1'], true)
            && is_int($parts['port'] ?? null) && $parts['port'] >= 1024
            && in_array($parts['path'], ['/callback', '/oauth/callback'], true);
    }

    private static function required(string $key): string
    {
        $value = getenv($key);
        if (!is_string($value) || trim($value) === '') {
            throw new RuntimeException('Missing configuration variable ' . $key);
        }
        return trim($value);
    }

    private static function secret(string $key): string
    {
        $path = self::required($key);
        $value = @file_get_contents($path);
        if (!is_string($value) || trim($value) === '') {
            throw new RuntimeException('Missing required secret file for ' . $key);
        }
        return trim($value);
    }
}
