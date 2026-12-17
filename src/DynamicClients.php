<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp;

use RuntimeException;

/**
 * Stateless RFC 7591 registration for clients with a per-user redirect URI,
 * such as Gemini. The client ID carries one allowed redirect URI and an HMAC
 * over it, so nothing is stored and nothing can be altered.
 */
final class DynamicClients
{
    /**
     * @param array<mixed> $metadata
     * @return array<string,mixed>
     */
    public static function register(Config $config, array $metadata): array
    {
        $uris = $metadata['redirect_uris'] ?? null;
        foreach (is_array($uris) ? $uris : [] as $uri) {
            if (is_string($uri) && self::registrable($config, $uri)) {
                $encoded = rtrim(strtr(base64_encode($uri), '+/', '-_'), '=');
                return [
                    'client_id' => 'dcr.'.$encoded.'.'.self::mac($config, $encoded),
                    'client_id_issued_at' => time(),
                    'redirect_uris' => [$uri],
                    'token_endpoint_auth_method' => 'none',
                    'grant_types' => ['authorization_code', 'refresh_token'],
                    'response_types' => ['code'],
                    'scope' => 'mcp:read',
                ];
            }
        }
        throw new RuntimeException('invalid_redirect_uri');
    }

    /** The redirect URI a registered client ID carries, or null. */
    public static function redirect(Config $config, string $clientId): ?string
    {
        $parts = explode('.', $clientId);
        if (count($parts) !== 3 || $parts[0] !== 'dcr' || $config->registrationPrefixes === []
            || !hash_equals(self::mac($config, $parts[1]), $parts[2])) {
            return null;
        }
        $uri = base64_decode(strtr($parts[1], '-_', '+/'), true);
        return is_string($uri) && self::registrable($config, $uri) ? $uri : null;
    }

    private static function registrable(Config $config, string $uri): bool
    {
        if (strlen($uri) > 512 || preg_match('/[\s#?\\\\]|\.\./', $uri)) {
            return false;
        }
        foreach ($config->registrationPrefixes as $prefix) {
            if (str_starts_with($uri, $prefix) && strlen($uri) > strlen($prefix)) {
                return true;
            }
        }
        return false;
    }

    private static function mac(Config $config, string $encoded): string
    {
        $key = hash_hkdf('sha256', $config->encryptionKey, 32, 'librecode-mcp-dcr-v1');
        return rtrim(strtr(base64_encode(substr(hash_hmac('sha256', $encoded, $key, true), 0, 16)), '+/', '-_'), '=');
    }
}
