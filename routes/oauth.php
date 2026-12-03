<?php

use App\Http\Controllers\OAuth\AuthorizationController;
use App\Http\Controllers\OAuth\DownstreamOAuthClientDocumentController;
use App\Http\Controllers\OAuth\GatewayBridgeClientJwksController;
use App\Http\Controllers\OAuth\GatewayBridgeClientMetadataController;
use App\Http\Controllers\OAuth\TargetOAuthCallbackController;
use App\Http\Middleware\CorrelatedAdminFeedback;
use App\Http\Middleware\EnsureLocalUserAccessEnabled;
use Illuminate\Support\Facades\Route;

Route::get('/oauth/client.json', GatewayBridgeClientMetadataController::class)
    ->name('bridge.client.metadata');
Route::get('/oauth/jwks.json', GatewayBridgeClientJwksController::class)
    ->name('bridge.client.jwks');
// Downstream Target OAuth callbacks are routed by persisted state.
Route::get('/oauth/targets/callback', TargetOAuthCallbackController::class)
    ->middleware(['throttle:oauth-browser', CorrelatedAdminFeedback::class])
    ->name('bridge.target.callback');
Route::get('/oauth/targets/callback/{issuerKey}', TargetOAuthCallbackController::class)
    ->where('issuerKey', '[a-f0-9]{64}')
    ->middleware([EnsureLocalUserAccessEnabled::class, 'throttle:oauth-browser', CorrelatedAdminFeedback::class])
    ->name('downstream.oauth.callback');
Route::get('/oauth/targets/callback/{issuerKey}/client.json', DownstreamOAuthClientDocumentController::class)
    ->where('issuerKey', '[a-f0-9]{64}')
    ->name('downstream.oauth.client-metadata');

Route::get('/oauth/authorize', [AuthorizationController::class, 'show'])
    ->middleware([EnsureLocalUserAccessEnabled::class, 'throttle:oauth-browser']);
Route::post('/oauth/authorize', [AuthorizationController::class, 'complete'])
    ->middleware([EnsureLocalUserAccessEnabled::class, 'throttle:oauth-browser']);
