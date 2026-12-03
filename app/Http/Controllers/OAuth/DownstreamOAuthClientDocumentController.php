<?php

namespace App\Http\Controllers\OAuth;

use App\Http\Controllers\Controller;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use Illuminate\Http\JsonResponse;

final class DownstreamOAuthClientDocumentController extends Controller
{
    public function __invoke(string $issuerKey): JsonResponse
    {
        $profile = DownstreamOAuthProfile::query()->where('callback_key', $issuerKey)->first();
        $data = $profile->encrypted_profile ?? [];
        abort_unless(($data['state'] ?? null) === 'ready' && ($data['mode'] ?? null) === 'cimd'
            && in_array($data['method'] ?? null, ['none', 'private_key_jwt'], true), 404);

        return response()->json([
            'client_id' => DownstreamOAuthClientDocument::clientId($issuerKey),
            ...DownstreamOAuthClientDocument::metadata($issuerKey, $data['method'], in_array('refresh_token', $data['provider']['grant_types_supported'], true)),
        ], 200, ['Cache-Control' => 'no-store'], JSON_UNESCAPED_SLASHES);
    }
}
