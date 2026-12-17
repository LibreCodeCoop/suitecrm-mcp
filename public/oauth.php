<?php

// SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);

use SuiteCrmMcp\ApprovalGate;
use SuiteCrmMcp\BrowserApproval;
use SuiteCrmMcp\BrowserApprovalForm;
use SuiteCrmMcp\BrowserApprovalFormError;
use SuiteCrmMcp\Config;
use SuiteCrmMcp\DynamicClients;
use SuiteCrmMcp\LocalAuthorizationServer;
use SuiteCrmMcp\SuiteCrmHttp;
use SuiteCrmMcp\SuiteCrmRepository;
use SuiteCrmMcp\TokenVault;

require dirname(__DIR__).'/vendor/autoload.php';

function approvalSuccess(string $id): never
{
    header('Content-Type: text/html; charset=utf-8');
    header("Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    echo '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>SuiteCRM</title><body>';
    echo '<h1>Aprovação registrada</h1><p>Retorne ao ChatGPT e solicite a execução da proposta ';
    echo htmlspecialchars($id, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '.</p></body></html>';
    exit;
}
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
try {
    $config = Config::fromEnvironment();
    $client = getenv('MCP_OAUTH_CLIENT_ID') ?: '';
    $redirect = getenv('MCP_OAUTH_REDIRECT_URI') ?: '';
    $server = new LocalAuthorizationServer($config, $client, $redirect);
    $http = new SuiteCrmHttp($config);
    $gateway = new SuiteCrmRepository($http, new TokenVault($config));
    $approvals = new BrowserApproval($config, new ApprovalGate($config, $gateway));
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    $issuerPath = parse_url($config->oauthIssuer, PHP_URL_PATH);
    $issuerHost = parse_url($config->oauthIssuer, PHP_URL_HOST);
    // Browser-facing endpoints must use the configured issuer host.
    // Private internal metadata discovery is intentionally exempt.
    if ($path !== '/oauth/token' && $path !== '/.well-known/oauth-authorization-server'.$issuerPath
        && !hash_equals((string) $issuerHost, strtolower((string) ($_SERVER['HTTP_HOST'] ?? '')))) {
        http_response_code(421);
        exit;
    }
    if ($path === $issuerPath.'/approve' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        $id = $_GET['proposal_id'] ?? null;
        if (!is_string($id)) {
            throw new RuntimeException('Missing proposal ID');
        }
        $binding = BrowserApproval::browserBinding();
        $destination = $approvals->begin($id, $binding);
        parse_str((string) parse_url($destination, PHP_URL_QUERY), $approvalQuery);
        $loginCookie = BrowserApprovalForm::cookieName('login', $approvalQuery['state'] ?? null);
        setcookie($loginCookie, $binding, [
            'expires' => time() + 300, 'path' => $issuerPath,
            'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
        ]);
        header('Location: '.$destination, true, 303);
        exit;
    }
    if ($path === $issuerPath.'/approve' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        $expectedOrigin = parse_url($config->oauthIssuer, PHP_URL_SCHEME).'://'.parse_url($config->oauthIssuer, PHP_URL_HOST);
        $reviewCookie = BrowserApprovalForm::cookieName('review', $_POST['csrf'] ?? null);
        [$ticket, $csrf] = BrowserApprovalForm::validate(
            $expectedOrigin,
            isset($_SERVER['HTTP_ORIGIN']) ? (string) $_SERVER['HTTP_ORIGIN'] : null,
            isset($_SERVER['HTTP_SEC_FETCH_SITE']) ? (string) $_SERVER['HTTP_SEC_FETCH_SITE'] : null,
            $_COOKIE[$reviewCookie] ?? null,
            $_POST['csrf'] ?? null
        );
        $result = $approvals->approve($ticket, $csrf);
        setcookie($reviewCookie, '', [
            'expires' => time() - 3600, 'path' => $issuerPath,
            'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
        ]);
        if (is_array($result)) {
            $loginCookie = BrowserApprovalForm::cookieName('login', $result['state']);
            setcookie($loginCookie, $result['binding'], [
                'expires' => time() + 300, 'path' => $issuerPath,
                'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
            ]);
            header('Location: '.$result['destination'], true, 303);
            exit;
        }
        approvalSuccess($result);
    }
    if ($path === '/.well-known/oauth-authorization-server'.$issuerPath
        && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        header('Content-Type: application/json');
        echo json_encode($server->metadata(), JSON_THROW_ON_ERROR);
        exit;
    }
    if ($path === $issuerPath.'/authorize' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        $destination = $server->start($_GET);
    } elseif ($path === $issuerPath.'/callback' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        $state = $_GET['state'] ?? null;
        $code = $_GET['code'] ?? null;
        if (!is_string($state) || !is_string($code) || strlen($state) > 128 ||
            strlen($code) > 4096 || $code === '') {
            throw new RuntimeException('Invalid CRM OAuth callback');
        }
        if ($approvals->hasState($state)) {
            $browserApprovalCallback = true;
            $loginCookie = BrowserApprovalForm::cookieName('login', $state);
            $binding = $_COOKIE[$loginCookie] ?? null;
            if (!is_string($binding)) {
                throw new BrowserApprovalFormError('approval_login_cookie_missing');
            }
            $review = $approvals->complete($state, $code, $binding);
            setcookie($loginCookie, '', [
                'expires' => time() - 3600, 'path' => $issuerPath,
                'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
            ]);
            if (isset($review['approved_id'])) {
                approvalSuccess($review['approved_id']);
            }
            // A no-referrer policy on the review document causes browsers to
            // send Origin: null for its HTML form POST. Send only the origin,
            // never the OAuth callback path, code or state in Referer.
            header('Referrer-Policy: '.BrowserApprovalForm::REVIEW_REFERRER_POLICY);
            $reviewCookie = BrowserApprovalForm::cookieName('review', $review['csrf']);
            setcookie($reviewCookie, $review['ticket'], [
                'expires' => time() + 300, 'path' => $issuerPath,
                'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
            ]);
            $proposal = $review['proposal']['proposal'];
            $summary = json_encode([
                'requester' => $proposal['actor_sub'],
                'approver' => $review['approver'],
                'operation' => $proposal['operation'],
                'module' => $proposal['module'],
                'record_id' => $proposal['record_id'],
                'before' => $proposal['before'],
                'after' => $proposal['after'],
                'reason' => $proposal['reason'],
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            header('Content-Type: text/html; charset=utf-8');
            header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
            echo '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Revisar alteração no SuiteCRM</title>';
            echo '<body style="max-width:55rem;margin:3rem auto;font:1rem system-ui;padding:1rem">';
            echo '<h1>Confirmar alteração no SuiteCRM</h1><p>Revise os dados antes de autorizar esta operação.</p><pre style="white-space:pre-wrap">';
            echo htmlspecialchars($summary, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            echo '</pre><form method="post" action="'.htmlspecialchars($issuerPath.'/approve', ENT_QUOTES, 'UTF-8').'">';
            echo '<input type="hidden" name="csrf" value="'.htmlspecialchars($review['csrf'], ENT_QUOTES, 'UTF-8').'">';
            echo '<button type="submit">Aprovar esta operação</button></form></body></html>';
            exit;
        }
        $destination = $server->complete($state, $code);
    } elseif ($path === $issuerPath.'/register' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST'
        && $config->registrationPrefixes !== []) {
        $body = file_get_contents('php://input', false, null, 0, 8193);
        if (!is_string($body) || strlen($body) > 8192) {
            throw new RuntimeException('OAuth request too large');
        }
        $registered = DynamicClients::register($config, (array) json_decode($body, true, 8, JSON_THROW_ON_ERROR));
        header('Content-Type: application/json');
        http_response_code(201);
        echo json_encode($registered, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        exit;
    } elseif (in_array($path, ['/oauth/token', $issuerPath.'/token'], true)
        && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 8192) {
            throw new RuntimeException('OAuth request too large');
        }
        header('Content-Type: application/json');
        $payload = $server->token($_POST);
        echo json_encode($payload, JSON_THROW_ON_ERROR);
        exit;
    } else {
        http_response_code(404);
        exit;
    }
    header('Location: '.$destination, true, 303);
} catch (Throwable $error) {
    // Human browser approvals must not return a cryptic OAuth JSON error.
    // Only emit fixed, non-sensitive reason codes: never tokens, cookies,
    // authorization codes, CSRF values, subjects, or exception messages.
    if (isset($issuerPath, $path) && ($path === $issuerPath.'/approve' || ($browserApprovalCallback ?? false))) {
        $reason = $error instanceof BrowserApprovalFormError ? $error->reason : 'approval_session_rejected';
        error_log('Browser approval rejected: '.$reason.' ('.get_class($error).')');
        http_response_code(400);
        header('Content-Type: text/html; charset=utf-8');
        header("Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        echo '<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>SuiteCRM: aprovação não concluída</title>';
        echo '<body><h1>Não foi possível concluir a aprovação</h1>';
        $guidance = match ($reason) {
            'approval_account_mismatch' => 'A conta autenticada não é a solicitante nem possui autorização de administrador para esta aprovação delegada. Verifique a conta, a política de aprovação e sua sessão.',
            'approval_login_cookie_missing', 'approval_login_cookie_invalid' => 'O navegador não apresentou a sessão de aprovação original. Abra o link diretamente em uma única janela do navegador e permita cookies do domínio do CRM.',
            'approval_login_state_expired_or_used', 'session_expired_or_used', 'approval_proof_invalid_or_expired' => 'A tentativa de autenticação expirou, já foi utilizada ou não pôde ser validada. Abra novamente o link original para iniciar outra tentativa.',
            'approval_proposal_unavailable' => 'A proposta não está disponível para aprovação. Confira seu status no ChatGPT e solicite uma nova proposta apenas se necessário.',
            'approval_disabled', 'approval_not_configured' => 'O fluxo de aprovação não está habilitado ou configurado. Solicite verificação ao administrador.',
            default => 'Abra novamente a proposta no ChatGPT e faça a autenticação e a aprovação no mesmo navegador.',
        };
        echo '<p>Nenhuma alteração foi executada. '.htmlspecialchars($guidance, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</p>';
        echo '<p>Código de diagnóstico: <code>'.htmlspecialchars($reason, ENT_QUOTES, 'UTF-8').'</code></p>';
        echo '</body></html>';
        exit;
    }

    error_log('Local OAuth broker rejected request: '.get_class($error));
    header('Content-Type: application/json');
    http_response_code(400);
    echo '{"error":"invalid_request"}';
}
