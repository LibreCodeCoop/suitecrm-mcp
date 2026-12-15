<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp\Tests;

use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SuiteCrmMcp\ApprovalGate;
use SuiteCrmMcp\BrowserApproval;
use SuiteCrmMcp\BrowserApprovalFormError;
use SuiteCrmMcp\Config;
use SuiteCrmMcp\CrmGateway;

final class BrowserApprovalTest extends TestCase
{
    private string $dir;
    private Config $config;
    private CrmGateway $gateway;
    private const SUBJECT = 'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa';
    private string $secretKey;
    private string $binding;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/mcp-approval-test-'.bin2hex(random_bytes(8));
        mkdir($this->dir, 0700, true);
        $keypair = sodium_crypto_sign_keypair();
        $this->secretKey = sodium_crypto_sign_secretkey($keypair);
        $this->binding = BrowserApproval::browserBinding();
        $this->config = new Config(
            'https://crm.example.com/legacy',
            'synthetic-client',
            'synthetic-secret',
            'https://crm.example.com/suitecrm-mcp-auth',
            'https://mcp.example.test',
            $this->dir,
            random_bytes(32),
            null,
            true,
            true,
            ['nginx'],
            sodium_crypto_sign_publickey($keypair)
        );
        $this->gateway = $this->createStub(CrmGateway::class);
        $this->gateway->method('writeApproved')->willReturn(['record_id' => '11111111-2222-4333-a444-555555555555']);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir.'/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir);
    }

    private function setupReview(string $subject = self::SUBJECT): array
    {
        $gate = new ApprovalGate($this->config, $this->gateway);
        $browser = new BrowserApproval($this->config, $gate);
        $plan = $gate->prepare(
            $subject,
            'create',
            'Accounts',
            null,
            ['name' => 'SYNTHETIC BROWSER APPROVAL TEST'],
            'Synthetic browser test only'
        );
        $url = $browser->begin($plan['proposal']['id'], $this->binding);
        self::assertStringStartsWith('https://crm.example.com/oidc/mcp-approval?', $url);
        self::assertStringNotContainsString('/legacy', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        return [$gate, $browser, $plan['proposal']['id'], $query['state']];
    }

    private function proof(string $state, array $overrides = [], ?string $secret = null): string
    {
        $now = time();

        return JWT::encode(array_replace([
            'iss' => 'https://crm.example.com',
            'aud' => $this->config->oauthIssuer.'/callback',
            'sub' => self::SUBJECT,
            'iat' => $now,
            'exp' => $now + 60,
            'state' => $state,
            'purpose' => 'suitecrm-mcp-browser-approval-v1',
        ], $overrides), base64_encode($secret ?? $this->secretKey), 'EdDSA');
    }

    public function testProofRejectsWrongStateAudienceIssuerPurposeExpiryAndSignature(): void
    {
        $cases = [
            ['state' => str_repeat('b', 43)],
            ['aud' => 'https://attacker.example/callback'],
            ['iss' => 'https://attacker.example'],
            ['purpose' => 'other'],
            ['iat' => time() - 61, 'exp' => time() - 1],
            ['exp' => time() + 600],
        ];
        foreach ($cases as $claims) {
            [$gate, $browser, $id, $state] = $this->setupReview();
            try {
                $browser->complete($state, $this->proof($state, $claims), $this->binding);
                self::fail('Invalid proof accepted');
            } catch (BrowserApprovalFormError $error) {
                self::assertSame('approval_proof_invalid_or_expired', $error->reason);
                self::assertSame('pending', $gate->status(self::SUBJECT, $id)['status']);
                self::assertFalse($browser->hasState($state));
            }
        }
        [$gate, $browser, $id, $state] = $this->setupReview();
        $this->expectException(RuntimeException::class);
        try {
            $browser->complete($state, $this->proof($state, [], sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair())), $this->binding);
        } finally {
            self::assertSame('pending', $gate->status(self::SUBJECT, $id)['status']);
        }
    }

    public function testBrowserOAuthBindsRealUserToReviewAndRequiresCsrf(): void
    {
        [$gate, $browser, $id, $state] = $this->setupReview();
        self::assertTrue($browser->hasState($state));
        $review = $browser->complete($state, $this->proof($state), $this->binding);
        self::assertFalse($browser->hasState($state));
        self::assertSame($id, $review['proposal']['proposal']['id']);
        try {
            $browser->approve($review['ticket'], 'invalid-csrf');
            self::fail('Browser CSRF check bypassed');
        } catch (RuntimeException) {
            self::assertSame('pending', $gate->status(self::SUBJECT, $id)['status']);
        }
        self::assertSame($id, $browser->approve($review['ticket'], $review['csrf']));
        self::assertSame('approved', $gate->status(self::SUBJECT, $id)['status']);
        self::assertSame('applied', $gate->applyBrowserApproved(self::SUBJECT, $id)['status']);
        $this->expectException(RuntimeException::class);
        $browser->approve($review['ticket'], $review['csrf']);
    }

    public function testProofCannotBeRedeemedInAnotherBrowser(): void
    {
        [$gate, $browser, $id, $state] = $this->setupReview();
        $proof = $this->proof($state);
        try {
            $browser->complete($state, $proof, BrowserApproval::browserBinding());
            self::fail('Proof accepted in another browser');
        } catch (BrowserApprovalFormError $error) {
            self::assertSame('approval_login_cookie_invalid', $error->reason);
            self::assertSame('pending', $gate->status(self::SUBJECT, $id)['status']);
            self::assertTrue($browser->hasState($state));
        }
        $review = $browser->complete($state, $proof, $this->binding);
        self::assertSame($id, $review['proposal']['proposal']['id']);
    }

    public function testWrongCrmIdentityCannotApproveSomeoneElsesProposal(): void
    {
        [$gate, $browser, $id, $state] = $this->setupReview();
        try {
            $browser->complete($state, $this->proof($state, ['sub' => 'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb']), $this->binding);
            self::fail('Wrong identity was accepted');
        } catch (BrowserApprovalFormError $error) {
            self::assertSame('approval_account_mismatch', $error->reason);
            self::assertFalse($browser->hasState($state));
            self::assertSame('pending', $gate->status(self::SUBJECT, $id)['status']);
        }
    }

    public function testApprovalStartRejectsNonexistentProposalBeforeAllocatingSession(): void
    {
        $browser = new BrowserApproval($this->config, new ApprovalGate($this->config, $this->gateway));
        $this->expectException(RuntimeException::class);
        $browser->begin('11111111-2222-4333-a444-555555555555', $this->binding);
    }

    public function testCallbackStateIsOneTimeEvenWhenAuthenticationFails(): void
    {
        [, $browser, , $state] = $this->setupReview();
        $browser->complete($state, $this->proof($state), $this->binding);
        try {
            $browser->complete($state, $this->proof($state), $this->binding);
            self::fail('Consumed state was accepted');
        } catch (BrowserApprovalFormError $error) {
            self::assertSame('approval_login_state_expired_or_used', $error->reason);
        }
    }
    public function testNativePersonalIdentityAndParallelReviewCookies(): void
    {
        [$gate, $browser, $first, $firstState] = $this->setupReview('1');
        [, , $second, $secondState] = $this->setupReview('1');
        $review1 = $browser->complete($firstState, $this->proof($firstState, ['sub' => '1']), $this->binding);
        $review2 = $browser->complete($secondState, $this->proof($secondState, ['sub' => '1']), $this->binding);
        self::assertNotSame(
            \SuiteCrmMcp\BrowserApprovalForm::cookieName('login', $firstState),
            \SuiteCrmMcp\BrowserApprovalForm::cookieName('login', $secondState)
        );
        self::assertNotSame(
            \SuiteCrmMcp\BrowserApprovalForm::cookieName('review', $review1['csrf']),
            \SuiteCrmMcp\BrowserApprovalForm::cookieName('review', $review2['csrf'])
        );
        self::assertSame($second, $browser->approve($review2['ticket'], $review2['csrf']));
        self::assertSame($first, $browser->approve($review1['ticket'], $review1['csrf']));
        self::assertSame('approved', $gate->status('1', $first)['status']);
        self::assertSame('approved', $gate->status('1', $second)['status']);
    }
}
