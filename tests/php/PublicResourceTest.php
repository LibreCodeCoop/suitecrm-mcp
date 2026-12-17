<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SuiteCrmMcp\ApiClient;
use SuiteCrmMcp\Config;
use SuiteCrmMcp\DynamicClients;
use SuiteCrmMcp\LocalAuthorizationServer;
use SuiteCrmMcp\LocalTokenValidator;
use SuiteCrmMcp\TokenVault;

/** Synthetic CRM: the authorization code names the person who signed in. */
final class PublicResourceCrm implements ApiClient
{
    public function currentUserId(string $token): string
    {
        return match ($token) {
            'access-a' => 'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa',
            'access-b' => 'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb',
            default => throw new RuntimeException('unexpected bearer'),
        };
    }
    public function request(
        string $method,
        string $path,
        ?string $bearer = null,
        ?array $payload = null,
        array $query = []
    ): array {
        if ($method !== 'POST' || $path !== '/Api/access_token'
            || ($payload['redirect_uri'] ?? null) !== 'https://crm.example.com/suitecrm-mcp-auth/callback') {
            throw new RuntimeException('unexpected CRM API operation');
        }
        $who = ($payload['code'] ?? '') === 'code-b' ? 'b' : 'a';
        return ['access_token' => 'access-'.$who, 'refresh_token' => 'refresh-'.$who, 'expires_in' => 600];
    }
    public function refresh(string $refreshToken): array
    {
        throw new RuntimeException('Unexpected refresh');
    }
}

/**
 * The optional direct HTTPS resource (for example Claude and Claude Code)
 * shares the personal OAuth broker and token vault with the private tunnel,
 * but every client is bound to exactly one audience.
 */
final class PublicResourceTest extends TestCase
{
    private const TUNNEL = 'https://api.openai.com/v1/mcp/tunnel_0123456789abcdef0123456789abcdef';
    private const PUBLIC = 'https://crm.example.com/suitecrm-mcp/mcp';
    private const CHATGPT = 'chatgpt-client';
    private const CHATGPT_REDIRECT = 'https://chatgpt.com/connector/oauth/synthetic';
    private const WEB = 'claude-web-synthetic';
    private const WEB_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
    private const CODE = 'claude-code-synthetic';
    private const CODE_REDIRECT = 'http://localhost:33418/callback';
    private const GEMINI_PREFIX = 'https://oauth-redirect.googleusercontent.com/r/';
    private const GEMINI_REDIRECT = self::GEMINI_PREFIX.'user_bound_custom-mcp-0123456789abcdef';

    private string $dir;
    private string $key;
    private Config $config;
    private LocalAuthorizationServer $server;
    /** @var array<string, string|false> */
    private array $previous = [];

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/suitecrm-public-'.bin2hex(random_bytes(6));
        mkdir($this->dir, 0700, true);
        $this->key = random_bytes(32);
        $this->config = $this->config([self::WEB => self::WEB_REDIRECT, self::CODE => self::CODE_REDIRECT]);
        $this->server = new LocalAuthorizationServer($this->config, self::CHATGPT, self::CHATGPT_REDIRECT);
    }

    protected function tearDown(): void
    {
        foreach ($this->previous as $name => $old) {
            $old === false ? putenv($name) : putenv($name.'='.$old);
        }
        foreach (glob($this->dir.'/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir);
    }

    /** @param array<string,string> $clients */
    private function config(array $clients, array $prefixes = [self::GEMINI_PREFIX], ?string $key = null): Config
    {
        return new Config(
            'https://crm.example.com/legacy',
            'crm-client',
            'crm-secret',
            'https://crm.example.com/suitecrm-mcp-auth',
            self::TUNNEL,
            $this->dir,
            $key ?? $this->key,
            null,
            false,
            false,
            ['nginx'],
            null,
            false,
            $clients === [] ? null : self::PUBLIC,
            $clients,
            $clients === [] ? [] : $prefixes,
        );
    }

    private static function challenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    /** @return array<string,mixed> */
    private function issue(string $client, string $redirect, ?string $resource, string $person = 'a'): array
    {
        $verifier = str_repeat('V', 50);
        $query = array_filter([
            'response_type' => 'code', 'client_id' => $client, 'redirect_uri' => $redirect,
            'scope' => 'mcp:read', 'code_challenge' => self::challenge($verifier),
            'code_challenge_method' => 'S256', 'resource' => $resource,
            'state' => 'client-generated-state-123456',
        ], static fn (mixed $value): bool => $value !== null);
        parse_str((string) parse_url($this->server->start($query), PHP_URL_QUERY), $crm);
        $back = $this->server->complete($crm['state'], 'code-'.$person, new PublicResourceCrm());
        self::assertStringStartsWith($redirect.'?', $back);
        parse_str((string) parse_url($back, PHP_URL_QUERY), $result);
        return $this->server->token(array_filter([
            'grant_type' => 'authorization_code', 'client_id' => $client, 'redirect_uri' => $redirect,
            'resource' => $resource, 'code' => $result['code'], 'code_verifier' => $verifier,
        ], static fn (mixed $value): bool => $value !== null));
    }

    private static function claims(string $jwt): array
    {
        return json_decode((string) base64_decode(strtr(explode('.', $jwt)[1], '-_', '+/')), true);
    }

    /** @return array<string, array{string, string}> */
    public static function directClients(): array
    {
        return [
            'Claude web/desktop' => [self::WEB, self::WEB_REDIRECT],
            'Claude Code loopback' => [self::CODE, self::CODE_REDIRECT],
        ];
    }

    #[DataProvider('directClients')]
    public function testDirectClientTokensWorkOnlyOnThePublicResource(string $client, string $redirect): void
    {
        $tokens = $this->issue($client, $redirect, self::PUBLIC);
        self::assertSame(self::PUBLIC, self::claims($tokens['access_token'])['aud']);
        self::assertTrue((new LocalTokenValidator($this->config, self::PUBLIC))->validate($tokens['access_token'])->isAllowed());
        self::assertFalse((new LocalTokenValidator($this->config))->validate($tokens['access_token'])->isAllowed());
        self::assertFalse((new LocalTokenValidator($this->config, self::TUNNEL))->validate($tokens['access_token'])->isAllowed());
    }

    public function testChatGptTunnelFlowIsUnchangedAndCannotReachThePublicResource(): void
    {
        $tokens = $this->issue(self::CHATGPT, self::CHATGPT_REDIRECT, self::TUNNEL);
        self::assertSame(self::TUNNEL, self::claims($tokens['access_token'])['aud']);
        self::assertTrue((new LocalTokenValidator($this->config))->validate($tokens['access_token'])->isAllowed());
        self::assertFalse((new LocalTokenValidator($this->config, self::PUBLIC))->validate($tokens['access_token'])->isAllowed());
        // The tunnel client still requires its resource indicator.
        $this->expectException(RuntimeException::class);
        $this->issue(self::CHATGPT, self::CHATGPT_REDIRECT, null);
    }

    public function testDirectClientMayOmitButNeverRetargetTheResource(): void
    {
        $tokens = $this->issue(self::WEB, self::WEB_REDIRECT, null);
        self::assertSame(self::PUBLIC, self::claims($tokens['access_token'])['aud']);
        $this->expectException(RuntimeException::class);
        $this->issue(self::WEB, self::WEB_REDIRECT, self::TUNNEL);
    }

    /** @return array<string, array{array<string,string>}> */
    public static function rejectedStarts(): array
    {
        return [
            'web client with loopback callback' => [['client_id' => self::WEB, 'redirect_uri' => self::CODE_REDIRECT]],
            'code client with another port' => [['client_id' => self::CODE, 'redirect_uri' => 'http://localhost:40000/callback']],
            'web client with ChatGPT callback' => [['client_id' => self::WEB, 'redirect_uri' => self::CHATGPT_REDIRECT]],
            'ChatGPT client with Claude callback' => [['client_id' => self::CHATGPT, 'redirect_uri' => self::WEB_REDIRECT, 'resource' => self::TUNNEL]],
            'unregistered client' => [['client_id' => 'dynamic-client-0001', 'redirect_uri' => self::WEB_REDIRECT]],
            'write scope' => [['client_id' => self::WEB, 'redirect_uri' => self::WEB_REDIRECT, 'scope' => 'mcp:write']],
        ];
    }

    /** @param array<string,string> $override */
    #[DataProvider('rejectedStarts')]
    public function testUnregisteredClientRedirectOrScopeCannotStartLogin(array $override): void
    {
        $this->expectException(RuntimeException::class);
        $this->server->start(array_replace([
            'response_type' => 'code', 'scope' => 'mcp:read', 'resource' => self::PUBLIC,
            'code_challenge' => self::challenge(str_repeat('V', 50)), 'code_challenge_method' => 'S256',
            'state' => 'client-generated-state-123456',
        ], $override));
    }

    public function testRefreshTokensAreBoundToTheIssuingClient(): void
    {
        $tokens = $this->issue(self::WEB, self::WEB_REDIRECT, self::PUBLIC);
        foreach ([[self::CODE, self::PUBLIC], [self::CHATGPT, self::TUNNEL]] as [$other, $resource]) {
            try {
                $this->server->token(['grant_type' => 'refresh_token', 'client_id' => $other,
                    'resource' => $resource, 'refresh_token' => $tokens['refresh_token']]);
                self::fail('Another client must not use the refresh token');
            } catch (RuntimeException) {
                self::assertTrue(true);
            }
        }
        $next = $this->server->token(['grant_type' => 'refresh_token', 'client_id' => self::WEB,
            'refresh_token' => $tokens['refresh_token']]);
        self::assertSame(self::PUBLIC, self::claims($next['access_token'])['aud']);
    }

    public function testPeopleStayIsolatedAndRevocationIsPersonal(): void
    {
        $first = $this->issue(self::WEB, self::WEB_REDIRECT, self::PUBLIC, 'a');
        $second = $this->issue(self::WEB, self::WEB_REDIRECT, self::PUBLIC, 'b');
        $validator = new LocalTokenValidator($this->config, self::PUBLIC);
        self::assertSame('aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa', $validator->validate($first['access_token'])->getAccessToken()?->getSubject());
        self::assertSame('bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb', $validator->validate($second['access_token'])->getAccessToken()?->getSubject());
        (new TokenVault($this->config))->revoke('bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb');
        self::assertTrue($validator->validate($first['access_token'])->isAllowed());
        self::assertFalse($validator->validate($second['access_token'])->isAllowed());
    }

    public function testRemovingThePublicProfileInvalidatesItsTokens(): void
    {
        $tokens = $this->issue(self::WEB, self::WEB_REDIRECT, self::PUBLIC);
        $without = $this->config([]);
        self::assertFalse((new LocalTokenValidator($without, self::PUBLIC))->validate($tokens['access_token'])->isAllowed());
        self::assertFalse((new LocalTokenValidator($without))->validate($tokens['access_token'])->isAllowed());
        $this->expectException(RuntimeException::class);
        (new LocalAuthorizationServer($without, self::CHATGPT, self::CHATGPT_REDIRECT))->token([
            'grant_type' => 'refresh_token', 'client_id' => self::WEB, 'refresh_token' => $tokens['refresh_token'],
        ]);
    }

    /** @param array<string,string> $values */
    private function environment(array $values): void
    {
        file_put_contents($this->dir.'/encryption', base64_encode(random_bytes(32)));
        file_put_contents($this->dir.'/oauth-client-secret', 'synthetic-only');
        $values = array_replace([
            'APP_ENV' => 'production',
            'SUITECRM_BASE_URL' => 'https://crm.example.com/legacy',
            'SUITECRM_AUTH_CLIENT_ID' => 'synthetic-client',
            'SUITECRM_AUTH_CLIENT_SECRET_FILE' => $this->dir.'/oauth-client-secret',
            'MCP_OAUTH_ISSUER' => 'https://crm.example.com/suitecrm-mcp-auth',
            'MCP_OAUTH_CLIENT_ID' => self::CHATGPT,
            'MCP_RESOURCE_URI' => self::TUNNEL,
            'OPENAI_TUNNEL_ID' => 'tunnel_0123456789abcdef0123456789abcdef',
            'MCP_DATA_DIR' => $this->dir,
            'MCP_TOKEN_ENCRYPTION_KEY_FILE' => $this->dir.'/encryption',
            'MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => '',
            'MCP_APPROVER_PUBLIC_KEY_FILE' => '',
            'MCP_PUBLIC_RESOURCE_URI' => '',
            'MCP_PUBLIC_OAUTH_CLIENTS' => '',
        ], $values);
        foreach ($values as $name => $value) {
            if (!array_key_exists($name, $this->previous)) {
                $this->previous[$name] = getenv($name);
            }
            putenv($name.'='.$value);
        }
    }

    public function testPublicProfileIsOptionalAndParsedFromTheEnvironment(): void
    {
        $this->environment([]);
        self::assertNull(Config::fromEnvironment()->publicResourceUri);
        $this->environment([
            'MCP_PUBLIC_RESOURCE_URI' => self::PUBLIC,
            'MCP_PUBLIC_OAUTH_CLIENTS' => self::WEB.'='.self::WEB_REDIRECT.', '.self::CODE.'='.self::CODE_REDIRECT
                .',gemini-cli-synthetic=http://127.0.0.1:33418/oauth/callback',
        ]);
        $config = Config::fromEnvironment();
        self::assertSame(self::TUNNEL, $config->mcpResourceUri);
        self::assertSame(self::PUBLIC, $config->publicResourceUri);
        self::assertSame([
            self::WEB => self::WEB_REDIRECT,
            self::CODE => self::CODE_REDIRECT,
            'gemini-cli-synthetic' => 'http://127.0.0.1:33418/oauth/callback',
        ], $config->publicClients);
    }

    /** @return array<string, array{string, string}> */
    public static function invalidProfiles(): array
    {
        $client = self::WEB.'='.self::WEB_REDIRECT;
        return [
            'resource without clients' => [self::PUBLIC, ''],
            'clients without resource' => ['', $client],
            'insecure resource' => ['http://crm.example.com/suitecrm-mcp/mcp', $client],
            'foreign host' => ['https://other.example.com/suitecrm-mcp/mcp', $client],
            'resource with port' => ['https://crm.example.com:8443/suitecrm-mcp/mcp', $client],
            'private path' => ['https://crm.example.com/mcp', $client],
            'under issuer path' => ['https://crm.example.com/suitecrm-mcp-auth/mcp', $client],
            'reused ChatGPT client' => [self::PUBLIC, self::CHATGPT.'='.self::WEB_REDIRECT],
            'duplicate client' => [self::PUBLIC, $client.','.$client],
            'plain HTTP remote redirect' => [self::PUBLIC, self::WEB.'=http://claude.ai/api/mcp/auth_callback'],
            'loopback without port' => [self::PUBLIC, self::CODE.'=http://localhost/callback'],
            'loopback other path' => [self::PUBLIC, self::CODE.'=http://localhost:33418/other'],
            'non-loopback HTTP' => [self::PUBLIC, self::CODE.'=http://192.0.2.1:33418/callback'],
            'custom scheme' => [self::PUBLIC, 'cursor-synthetic=cursor://anysphere.cursor-mcp/oauth/callback'],
        ];
    }

    #[DataProvider('invalidProfiles')]
    public function testUnsafePublicProfileFailsClosed(string $resource, string $clients): void
    {
        $this->environment(['MCP_PUBLIC_RESOURCE_URI' => $resource, 'MCP_PUBLIC_OAUTH_CLIENTS' => $clients]);
        $this->expectException(RuntimeException::class);
        Config::fromEnvironment();
    }

    public function testRegisteredGeminiClientGetsPublicTokens(): void
    {
        self::assertSame('https://crm.example.com/suitecrm-mcp-auth/register', $this->server->metadata()['registration_endpoint']);
        $client = DynamicClients::register($this->config, ['redirect_uris' => [
            'https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-0123456789abcdef',
            self::GEMINI_REDIRECT,
        ]]);
        self::assertSame([self::GEMINI_REDIRECT], $client['redirect_uris']);
        $tokens = $this->issue($client['client_id'], self::GEMINI_REDIRECT, self::PUBLIC);
        self::assertSame(self::PUBLIC, self::claims($tokens['access_token'])['aud']);
        self::assertTrue((new LocalTokenValidator($this->config, self::PUBLIC))->validate($tokens['access_token'])->isAllowed());
        self::assertFalse((new LocalTokenValidator($this->config))->validate($tokens['access_token'])->isAllowed());
        // Turning registration off also stops the tokens already issued to it.
        $off = $this->config([self::WEB => self::WEB_REDIRECT], []);
        self::assertFalse((new LocalTokenValidator($off, self::PUBLIC))->validate($tokens['access_token'])->isAllowed());
    }

    /** @return array<string, array{array<string,mixed>}> */
    public static function unsafeRegistrations(): array
    {
        return [
            'foreign host' => [['redirect_uris' => ['https://attacker.example.invalid/r/x']]],
            'prefix only' => [['redirect_uris' => [self::GEMINI_PREFIX]]],
            'query' => [['redirect_uris' => [self::GEMINI_REDIRECT.'?next=https://attacker.example.invalid']]],
            'dot segment' => [['redirect_uris' => [self::GEMINI_PREFIX.'../../attacker']]],
            'no list' => [['redirect_uris' => self::GEMINI_REDIRECT]],
        ];
    }

    /** @param array<string,mixed> $metadata */
    #[DataProvider('unsafeRegistrations')]
    public function testRegistrationRefusesRedirectsOutsideTheConfiguredPrefixes(array $metadata): void
    {
        $this->expectException(RuntimeException::class);
        DynamicClients::register($this->config, $metadata);
    }

    public function testRegisteredClientIdCannotBeForgedOrReusedWhenDisabled(): void
    {
        $id = DynamicClients::register($this->config, ['redirect_uris' => [self::GEMINI_REDIRECT]])['client_id'];
        $forged = explode('.', $id);
        $forged[1] = rtrim(strtr(base64_encode(self::GEMINI_PREFIX.'other'), '+/', '-_'), '=');
        self::assertNull(DynamicClients::redirect($this->config, implode('.', $forged)));
        self::assertNull(DynamicClients::redirect($this->config([self::WEB => self::WEB_REDIRECT], []), $id));
        self::assertNull(DynamicClients::redirect($this->config([self::WEB => self::WEB_REDIRECT], key: random_bytes(32)), $id));
        self::assertSame(self::GEMINI_REDIRECT, DynamicClients::redirect($this->config, $id));
        self::assertArrayNotHasKey('registration_endpoint', (new LocalAuthorizationServer(
            $this->config([self::WEB => self::WEB_REDIRECT], []),
            self::CHATGPT,
            self::CHATGPT_REDIRECT
        ))->metadata());
    }

    public function testRegistrationPrefixesNeedThePublicResourceAndAnHttpsPath(): void
    {
        $public = ['MCP_PUBLIC_RESOURCE_URI' => self::PUBLIC, 'MCP_PUBLIC_OAUTH_CLIENTS' => self::WEB.'='.self::WEB_REDIRECT];
        $this->environment($public + ['MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => self::GEMINI_PREFIX]);
        self::assertSame([self::GEMINI_PREFIX], Config::fromEnvironment()->registrationPrefixes);
        foreach ([
            ['MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => self::GEMINI_PREFIX],
            $public + ['MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => 'http://oauth-redirect.googleusercontent.com/r/'],
            $public + ['MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => 'https://googleusercontent.com'],
            $public + ['MCP_PUBLIC_OAUTH_REGISTRATION_PREFIXES' => 'https://oauth-redirect.googleusercontent.com/r'],
        ] as $environment) {
            $this->environment($environment + ['MCP_PUBLIC_RESOURCE_URI' => '', 'MCP_PUBLIC_OAUTH_CLIENTS' => '']);
            try {
                Config::fromEnvironment();
                self::fail('Unsafe registration prefix accepted');
            } catch (RuntimeException $e) {
                self::assertNotSame('Unsafe registration prefix accepted', $e->getMessage());
            }
        }
    }
}
