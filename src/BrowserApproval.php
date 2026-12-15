<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

namespace SuiteCrmMcp;

use PDO;

/** Independent human approval through a signed Symfony browser identity proof. */
final class BrowserApproval
{
    private PDO $db;

    public function __construct(
        private readonly Config $config,
        private readonly ApprovalGate $gate,
    ) {
        $this->db = new PDO('sqlite:'.$config->dataDir.'/browser-approval.sqlite3', options: [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        @chmod($config->dataDir.'/browser-approval.sqlite3', 0600);
        $this->db->exec('PRAGMA busy_timeout=3000');
        $this->db->exec('CREATE TABLE IF NOT EXISTS browser_logins_v2 (
            digest TEXT PRIMARY KEY, proposal_id TEXT NOT NULL, browser_digest TEXT NOT NULL, expires INTEGER NOT NULL
        )');
        $this->db->exec('CREATE TABLE IF NOT EXISTS browser_sessions (
            digest TEXT PRIMARY KEY, csrf_digest TEXT NOT NULL, proposal_id TEXT NOT NULL,
            subject TEXT NOT NULL, expires INTEGER NOT NULL
        )');
    }

    private static function nonce(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    private function requireEnabled(): void
    {
        if (!$this->config->allowWrites || !$this->config->workflowsReviewed) {
            throw new BrowserApprovalFormError('approval_disabled');
        }
    }

    public static function validBinding(mixed $binding): bool
    {
        return is_string($binding) && preg_match('/^[A-Za-z0-9_-]{43}$/D', $binding) === 1;
    }

    public static function browserBinding(): string
    {
        return self::nonce();
    }

    public function begin(string $proposalId, string $binding): string
    {
        $this->requireEnabled();
        $proposalId = Policy::recordId($proposalId);
        if (!self::validBinding($binding)) {
            throw new BrowserApprovalFormError('approval_login_cookie_invalid');
        }
        if (!$this->gate->isPending($proposalId)) {
            throw new BrowserApprovalFormError('approval_proposal_unavailable');
        }
        $state = self::nonce();
        $destination = (new OidcBrowserProof($this->config))->authorizeUrl($state);
        $this->db->prepare('DELETE FROM browser_logins_v2 WHERE expires<?')->execute([time()]);
        $this->db->prepare('DELETE FROM browser_sessions WHERE expires<?')->execute([time()]);
        // No proposal data is displayed until a matching personal CRM login.
        $this->db->prepare('INSERT INTO browser_logins_v2 VALUES (?, ?, ?, ?)')
            ->execute([hash('sha256', $state), $proposalId, hash('sha256', $binding), time() + 300]);
        return $destination;
    }

    public function hasState(string $state): bool
    {
        $q = $this->db->prepare('SELECT 1 FROM browser_logins_v2 WHERE digest=? AND expires>?');
        $q->execute([hash('sha256', $state), time()]);
        return $q->fetchColumn() !== false;
    }

    /** Consume state, verify the signed Symfony user proof, then issue a browser-only review session. */
    public function complete(string $state, string $code, string $binding): array
    {
        $this->requireEnabled();
        $this->db->beginTransaction();
        try {
            $digest = hash('sha256', $state);
            $q = $this->db->prepare('SELECT proposal_id, browser_digest FROM browser_logins_v2 WHERE digest=? AND expires>?');
            $q->execute([$digest, time()]);
            $row = $q->fetch();
            if (!is_array($row)) {
                throw new BrowserApprovalFormError('approval_login_state_expired_or_used');
            }
            if (!self::validBinding($binding)
                || !hash_equals($row['browser_digest'], hash('sha256', $binding))) {
                throw new BrowserApprovalFormError('approval_login_cookie_invalid');
            }
            $this->db->prepare('DELETE FROM browser_logins_v2 WHERE digest=?')->execute([$digest]);
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        $subject = (new OidcBrowserProof($this->config))->subject($code, $state);
        try {
            $proposal = $this->gate->status($subject, $row['proposal_id']);
        } catch (ProposalAccessDenied) {
            throw new BrowserApprovalFormError('approval_account_mismatch');
        }
        if ($proposal['status'] !== 'pending') {
            throw new BrowserApprovalFormError('approval_proposal_unavailable');
        }
        $ticket = self::nonce();
        $csrf = self::nonce();
        $this->db->prepare('INSERT INTO browser_sessions VALUES (?, ?, ?, ?, ?)')
            ->execute([hash('sha256', $ticket), hash('sha256', $csrf),
                $row['proposal_id'], $subject, time() + 300]);
        return ['ticket' => $ticket, 'csrf' => $csrf, 'proposal' => $proposal];
    }

    public function approve(string $ticket, string $csrf): string
    {
        $this->requireEnabled();
        $this->db->beginTransaction();
        try {
            $digest = hash('sha256', $ticket);
            $q = $this->db->prepare('SELECT * FROM browser_sessions WHERE digest=? AND expires>?');
            $q->execute([$digest, time()]);
            $row = $q->fetch();
            if (!is_array($row)) {
                throw new BrowserApprovalFormError('session_expired_or_used');
            }
            if (!hash_equals($row['csrf_digest'], hash('sha256', $csrf))) {
                throw new BrowserApprovalFormError('csrf_invalid');
            }
            $this->db->prepare('DELETE FROM browser_sessions WHERE digest=?')->execute([$digest]);
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        $this->gate->markBrowserApproved($row['subject'], $row['proposal_id']);
        return $row['proposal_id'];
    }
}
