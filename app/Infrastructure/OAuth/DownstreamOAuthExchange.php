<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Support\OperationTiming;
use Closure;
use Exception;

/**
 * Exactly one explicit OAuth form exchange. No retries, no credential
 * discovery, no automatic consent, and no replay of MCP tool operations.
 * The caller supplies the provider's client authentication and the current
 * grant/route dispatch fence after durably claiming the operation.
 */
final readonly class DownstreamOAuthExchange
{
    public function __construct(private SafeHttpClient $http) {}

    public function forWebEndpoint(string $url, bool $verifyCertificate = true): self
    {
        return new self($this->http->forWebEndpoint($url, $verifyCertificate));
    }

    /**
     * @param  array<string,scalar|null>  $form
     * @param  Closure(): array{form:array<string,scalar|null>,headers:array<string,string>}  $authenticate
     */
    public function postForm(
        string|OAuthEndpoint $url, array $form, Closure $authenticate, ?LocalSocks5Route $relay, Closure $beforeDispatch,
        string $authenticationFailureMessage, string $destinationFailureMessage, ?OutboundHttpBudget $budget = null, ?OperationTiming $timing = null,
    ): SafeHttpResponse {
        try {
            $authentication = $authenticate();
        } catch (Exception) {
            throw new OutboundRequestException('client_assertion_unavailable', $authenticationFailureMessage, [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
            ], true);
        }

        try {
            $payload = [...$form, ...$authentication['form']];

            return $url instanceof OAuthEndpoint
                ? $this->http->postOAuthForm($url, $payload, $beforeDispatch, headers: $authentication['headers'], relay: $relay, budget: $budget, timing: $timing)
                : $this->http->postForm($url, $payload, headers: $authentication['headers'], relay: $relay, beforeDispatch: $beforeDispatch);
        } catch (UnsafeOutboundTarget $exception) {
            throw new OutboundRequestException('unsafe_target', $destinationFailureMessage, $exception->diagnostics(), true);
        }
    }
}
