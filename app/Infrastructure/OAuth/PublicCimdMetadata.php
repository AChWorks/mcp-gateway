<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use Illuminate\Support\Facades\Cache;
use Throwable;

/** Remote metadata can narrow the administrator's callback list, never expand it. */
final readonly class PublicCimdMetadata
{
    public function __construct(private SafeHttpClient $http, private ClientProfileRegistry $profiles) {}

    /** @param array<string,mixed> $profile */
    public function accepts(array $profile, ?string $redirect): bool
    {
        if ($redirect === null || ! in_array($redirect, $profile['redirect_uris'], true)) {
            return false;
        }
        $id = $profile['client_id'];
        $key = 'oauth:public-cimd:'.hash('sha256', $id);
        try {
            $callbacks = Cache::get($key);
            if (! is_array($callbacks)) {
                $timeout = max(1, (int) config('oauth.client.request_timeout_seconds'));
                $callbacks = Cache::lock($key.':fetch', $timeout + 4)->block($timeout + 1, function () use ($key, $id, $profile, $timeout): array {
                    $cached = Cache::get($key);
                    if (is_array($cached)) {
                        return $cached;
                    }
                    $budget = new OutboundHttpBudget(
                        min($timeout, max(1, (int) config('oauth.client.connect_timeout_seconds'))),
                        $timeout, (int) config('oauth.client.max_response_bytes'),
                    );
                    $response = $this->http->getOAuth(OAuthEndpoint::fromUrl($id), function () use ($profile, $id): void {
                        if (! $this->profiles->authorizes($id, $profile['key'], $profile['generation'])) {
                            throw new OAuthClientMetadataUnavailable;
                        }
                    }, budget: $budget);
                    $uris = $this->validate($response, $id);
                    $seconds = $this->lifetime($response);
                    if ($uris !== [] && $seconds > 0) {
                        Cache::put($key, $uris, $seconds);
                    }

                    return $uris;
                });
            }

            return in_array($redirect, $callbacks, true);
        } catch (UnsafeOutboundTarget) {
            return false;
        } catch (OutboundRequestException $failure) {
            if (in_array($failure->reason, ['response_too_large', 'unsafe_redirect'], true)) {
                return false;
            }
            throw new OAuthClientMetadataUnavailable(previous: $failure);
        } catch (OAuthClientMetadataUnavailable $failure) {
            throw $failure;
        } catch (Throwable $failure) {
            throw new OAuthClientMetadataUnavailable(previous: $failure);
        }
    }

    /** @return list<string> */
    private function validate(SafeHttpResponse $response, string $id): array
    {
        if ($response->status >= 500 || in_array($response->status, [408, 429], true)) {
            throw new OAuthClientMetadataUnavailable($response->status);
        }
        $type = strtolower(trim(explode(';', $response->header('Content-Type') ?? '')[0]));
        if ($response->status !== 200 || ($type !== 'application/json' && ! preg_match('~^application/[a-z0-9._+-]+\+json$~D', $type))) {
            return [];
        }
        $document = json_decode($response->body, false, 32);
        $name = $document->client_name ?? null;
        $uris = $document->redirect_uris ?? null;
        if (! is_object($document) || ($document->client_id ?? null) !== $id
            || ! is_string($name) || trim($name) === '' || ! is_array($uris) || $uris === []
            || ! $this->supportsPublicClient($document)
            || property_exists($document, 'client_secret') || property_exists($document, 'client_secret_expires_at')) {
            return [];
        }
        foreach (['grant_types' => 'authorization_code', 'response_types' => 'code'] as $field => $required) {
            if (property_exists($document, $field) && (! is_array($document->$field)
                || ! in_array($required, $document->$field, true) || ! array_all($document->$field, static fn (mixed $value): bool => is_string($value)))) {
                return [];
            }
        }
        foreach ($uris as $uri) {
            if (! is_string($uri) || ! filter_var($uri, FILTER_VALIDATE_URL) || str_contains($uri, '#')) {
                return [];
            }
        }

        return $uris;
    }

    private function supportsPublicClient(object $document): bool
    {
        // The CIMD default is none. Explicit null is invalid.
        if (property_exists($document, 'token_endpoint_auth_method') && $document->token_endpoint_auth_method !== 'none') {
            return false;
        }
        if (property_exists($document, 'jwks') && property_exists($document, 'jwks_uri')) {
            return false;
        }
        if (! property_exists($document, 'token_endpoint_auth_methods_supported')) {
            return true;
        }

        $methods = $document->token_endpoint_auth_methods_supported;
        if (! is_array($methods) || ! in_array('none', $methods, true)) {
            return false;
        }
        foreach ($methods as $method) {
            // Signing keys belong only to the separate reviewed JWT profiles.
            if (! is_string($method) || trim($method) === '' || str_starts_with($method, 'client_secret')
                || $method === 'private_key_jwt') {
                return false;
            }
        }

        return true;
    }

    private function lifetime(SafeHttpResponse $response): int
    {
        $seconds = (int) config('oauth.client.metadata_cache_seconds');
        $control = '';
        foreach ($response->headers as $header => $values) {
            if (strcasecmp($header, 'Cache-Control') === 0) {
                $control .= ','.implode(',', $values);
            }
        }
        if (preg_match('/\b(no-store|no-cache|private)\b/i', $control)) {
            return 0;
        }
        if (preg_match('/\bmax-age\s*=\s*"?(\d+)/i', $control, $match)) {
            $seconds = min($seconds, (int) $match[1]);
        }

        return $seconds - max(0, (int) $response->header('Age'));
    }
}
