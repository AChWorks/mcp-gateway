<?php

use App\Http\Controllers\Admin\AccessBatchController;
use App\Http\Controllers\Admin\ActivityController;
use App\Http\Controllers\Admin\AdministrationAccessController;
use App\Http\Controllers\Admin\AuthenticatedSessionController;
use App\Http\Controllers\Admin\ConnectionRelayController;
use App\Http\Controllers\Admin\DashboardController;
use App\Http\Controllers\Admin\DiscoveryController;
use App\Http\Controllers\Admin\GenericMcpOAuthController;
use App\Http\Controllers\Admin\ImportedRelayController;
use App\Http\Controllers\Admin\OAuthClientAuthorizationsController;
use App\Http\Controllers\Admin\OperationalSettingsController;
use App\Http\Controllers\Admin\PersonalTokenController;
use App\Http\Controllers\Admin\RestOAuthController;
use App\Http\Controllers\Admin\SshBrowserFileController;
use App\Http\Controllers\Admin\SshManagedReverseController;
use App\Http\Controllers\Admin\SshManagedReverseRevocationController;
use App\Http\Controllers\Admin\SshManagedReverseTargetController;
use App\Http\Controllers\Admin\TargetBatchController;
use App\Http\Controllers\Admin\TargetConfigurationController;
use App\Http\Controllers\Admin\TargetConnectionController;
use App\Http\Controllers\Admin\TargetConnectionRelayController;
use App\Http\Controllers\Admin\TargetController;
use App\Http\Controllers\Admin\TargetGroupController;
use App\Http\Controllers\Admin\TargetGroupTargetController;
use App\Http\Controllers\Admin\TargetGroupUserController;
use App\Http\Controllers\Admin\TargetOperationsController;
use App\Http\Controllers\Admin\UserController;
use App\Http\Controllers\Admin\UserTargetAccessController;
use App\Http\Controllers\Admin\UserWordpressPublishGrantController;
use App\Http\Controllers\Admin\WordpressBridgeInfoController;
use App\Http\Controllers\Admin\WordpressTargetRecoveryController;
use App\Http\Middleware\CorrelatedAdminFeedback;
use App\Http\Middleware\EnsureLocalUserAccessEnabled;
use Illuminate\Support\Facades\Route;

Route::get('/admin/login', static fn () => view('admin.login'))
    ->middleware('guest')
    ->name('login');
Route::post('/admin/login', [AuthenticatedSessionController::class, 'store'])
    ->middleware(['guest', 'throttle:admin-login'])
    ->name('admin.login.store');

Route::middleware(['auth', EnsureLocalUserAccessEnabled::class, 'throttle:admin-mutation', CorrelatedAdminFeedback::class])->prefix('admin')->name('admin.')->group(function (): void {
    Route::get('/', DashboardController::class)->name('dashboard');
    Route::get('/access', AdministrationAccessController::class)->name('access');

    // Trusted Human/Web Batch adapter: session+CSRF and the same shared
    // per-Target authorization/core as MCP. No arbitrary tools/URL execution.
    Route::get('/target-batches', [TargetBatchController::class, 'index'])->name('target-batches.index');
    Route::post('/target-batches/preview', [TargetBatchController::class, 'preview'])
        ->name('target-batches.preview');
    Route::post('/target-batches', [TargetBatchController::class, 'create'])->name('target-batches.create');
    Route::get('/target-batches/{batch}', [TargetBatchController::class, 'show'])
        ->where('batch', '[0-9A-HJKMNP-TV-Z]{26}')->name('target-batches.show');
    Route::post('/target-batches/{batch}/cancel', [TargetBatchController::class, 'cancel'])
        ->where('batch', '[0-9A-HJKMNP-TV-Z]{26}')->name('target-batches.cancel');

    Route::get('/discovery', [DiscoveryController::class, 'index'])->name('discovery.index');
    Route::get('/discovery/detail', [DiscoveryController::class, 'detail'])->name('discovery.detail');
    Route::get('/discovery/profiles', [DiscoveryController::class, 'profiles'])->name('discovery.profiles');
    Route::get('/discovery/profiles/create', [DiscoveryController::class, 'create'])->name('discovery.profiles.create');
    Route::post('/discovery/profiles', [DiscoveryController::class, 'store'])->name('discovery.profiles.store');
    Route::get('/discovery/profiles/{profile}/edit', [DiscoveryController::class, 'edit'])->name('discovery.profiles.edit');
    Route::put('/discovery/profiles/{profile}', [DiscoveryController::class, 'update'])->name('discovery.profiles.update');
    Route::post('/discovery/profiles/{profile}/members', [DiscoveryController::class, 'members'])->name('discovery.profiles.members');
    Route::delete('/discovery/profiles/{profile}', [DiscoveryController::class, 'destroy'])->name('discovery.profiles.destroy');

    Route::get('/targets', [TargetController::class, 'index'])->name('targets.index');
    Route::get('/targets/create', [TargetController::class, 'create'])->name('targets.create');
    Route::post('/targets', [TargetController::class, 'store'])->name('targets.store');
    // Numeric Laravel throttles need explicit resource prefixes: without
    // one, unrelated routes share the same authenticated-user counter.
    Route::post('/targets/preflight', [TargetController::class, 'preflight'])
        ->middleware('throttle:10,1,admin-target-preflight')->name('targets.preflight');
    Route::get('/targets/{target:target_id}', [TargetController::class, 'show'])->name('targets.show');
    Route::get('/targets/{target:target_id}/edit', [TargetController::class, 'edit'])->name('targets.edit');
    Route::post('/targets/{target}/wordpress/bridge-info', WordpressBridgeInfoController::class)
        ->middleware('throttle:20,1,admin-wordpress-bridge-info')->name('targets.wordpress.bridge-info');
    Route::post('/targets/{target:target_id}/operations', [TargetOperationsController::class, 'update'])->name('targets.operations.update');
    Route::put('/targets/{target:target_id}', [TargetController::class, 'update'])->name('targets.update');
    Route::put('/targets/{target:target_id}/configuration', [TargetConfigurationController::class, 'update'])->name('targets.configuration.update');
    Route::put('/targets/{target:target_id}/relay-route', [TargetConnectionRelayController::class, 'update'])->name('targets.relay-route.update');
    Route::delete('/targets/{target:target_id}', [TargetController::class, 'destroy'])->name('targets.destroy');
    Route::delete('/targets/{target:target_id}/forget', [TargetController::class, 'forget'])->name('targets.forget');
    Route::post('/targets/{target:target_id}/connect', [TargetConnectionController::class, 'connect'])->name('targets.connect');
    Route::get('/targets/{target:target_id}/external-authorization/{handoff}', [TargetConnectionController::class, 'externalAuthorization'])
        ->where('handoff', '[a-f0-9]{32}')->name('targets.external-authorization');
    Route::post('/targets/{target:target_id}/reconnect', [TargetConnectionController::class, 'reconnect'])->name('targets.reconnect');
    Route::post('/targets/{target:target_id}/disconnect', [TargetConnectionController::class, 'disconnect'])->name('targets.disconnect');
    Route::post('/targets/{target:target_id}/finish-disconnect', [WordpressTargetRecoveryController::class, 'finishDisconnect'])->name('targets.finish-disconnect');
    Route::post('/targets/{target:target_id}/cancel-disconnect', [WordpressTargetRecoveryController::class, 'cancelDisconnect'])->name('targets.cancel-disconnect');
    Route::post('/targets/{target:target_id}/reconcile-disconnect', [WordpressTargetRecoveryController::class, 'reconcileDisconnect'])->name('targets.reconcile-disconnect');
    Route::post('/targets/{target:target_id}/reconcile-refresh', [WordpressTargetRecoveryController::class, 'reconcileRefresh'])->name('targets.reconcile-refresh');
    Route::post('/targets/{target:target_id}/test', [TargetConnectionController::class, 'test'])->name('targets.test');
    Route::get('/targets/{target:target_id}/oauth-provider', [GenericMcpOAuthController::class, 'provider'])->name('targets.oauth-provider');
    Route::post('/targets/{target:target_id}/oauth-provider/discover', [GenericMcpOAuthController::class, 'discover'])->name('targets.oauth-provider.discover');
    Route::post('/targets/{target:target_id}/oauth-provider/approve', [GenericMcpOAuthController::class, 'approve'])->name('targets.oauth-provider.approve');
    Route::get('/targets/{target:target_id}/rest-oauth-provider', [RestOAuthController::class, 'provider'])->name('targets.rest-oauth-provider');
    Route::post('/targets/{target:target_id}/rest-oauth-provider/discover', [RestOAuthController::class, 'discover'])->name('targets.rest-oauth-provider.discover');
    Route::post('/targets/{target:target_id}/rest-oauth-provider/approve', [RestOAuthController::class, 'approve'])->name('targets.rest-oauth-provider.approve');
    Route::get('/targets/{target:target_id}/oauth-account', [GenericMcpOAuthController::class, 'account'])->name('targets.oauth-account');
    Route::post('/targets/{target:target_id}/oauth-account/link', [TargetConnectionController::class, 'personalLink'])->name('targets.oauth-account.link');
    Route::post('/targets/{target:target_id}/oauth-account/test', [GenericMcpOAuthController::class, 'test'])->name('targets.oauth-account.test');
    Route::post('/targets/{target:target_id}/oauth-account/disconnect', [GenericMcpOAuthController::class, 'disconnect'])->name('targets.oauth-account.disconnect');

    // Explicit session+CSRF browser fallback, not a new OAuth/MCP transport.
    // The feature flag and exact user/Target SSH permission remain mandatory.
    Route::post('/targets/{target:target_id}/ssh-files/upload', [SshBrowserFileController::class, 'upload'])
        ->middleware('throttle:20,1,admin-ssh-file-exchange')->name('targets.ssh-files.upload');
    Route::post('/targets/{target:target_id}/ssh-files/download', [SshBrowserFileController::class, 'download'])
        ->middleware('throttle:20,1,admin-ssh-file-exchange')->name('targets.ssh-files.download');

    Route::get('/users', [UserController::class, 'index'])->name('users.index');
    Route::get('/users/create', [UserController::class, 'create'])->name('users.create');
    Route::post('/users', [UserController::class, 'store'])->name('users.store');
    Route::get('/users/{user}/edit', [UserController::class, 'edit'])->name('users.edit');
    Route::put('/users/{user}', [UserController::class, 'update'])->name('users.update');
    Route::get('/users/{user}/publishing', [UserWordpressPublishGrantController::class, 'index'])->name('users.publishing.index');
    Route::post('/users/{user}/publishing', [UserWordpressPublishGrantController::class, 'store'])->name('users.publishing.store');
    Route::delete('/users/{user}/publishing/{grant}', [UserWordpressPublishGrantController::class, 'destroy'])->name('users.publishing.destroy');
    Route::get('/users/{user}/groups', [AccessBatchController::class, 'userGroups'])->name('users.groups.index');
    Route::get('/users/{user}/targets', [AccessBatchController::class, 'userTargets'])->name('users.targets.index');
    Route::get('/users/{user}/targets/{target:target_id}/edit', [UserTargetAccessController::class, 'edit'])
        ->withoutScopedBindings()
        ->name('users.targets.edit');
    Route::put('/users/{user}/targets/{target:target_id}', [UserTargetAccessController::class, 'update'])
        ->withoutScopedBindings()
        ->name('users.targets.update');

    Route::get('/target-groups', [TargetGroupController::class, 'index'])->name('target-groups.index');
    Route::get('/target-groups/create', [TargetGroupController::class, 'create'])->name('target-groups.create');
    Route::post('/target-groups', [TargetGroupController::class, 'store'])->name('target-groups.store');
    Route::get('/target-groups/{targetGroup}/edit', [TargetGroupController::class, 'edit'])->name('target-groups.edit');
    Route::put('/target-groups/{targetGroup}', [TargetGroupController::class, 'update'])->name('target-groups.update');
    Route::delete('/target-groups/{targetGroup}', [TargetGroupController::class, 'destroy'])->name('target-groups.destroy');

    Route::get('/target-groups/{targetGroup}/targets', [AccessBatchController::class, 'groupTargets'])->name('target-groups.targets.index');
    Route::get('/target-groups/{targetGroup}/targets/{target:target_id}/edit', [TargetGroupTargetController::class, 'edit'])
        ->withoutScopedBindings()
        ->name('target-groups.targets.edit');
    Route::put('/target-groups/{targetGroup}/targets/{target:target_id}', [TargetGroupTargetController::class, 'update'])
        ->withoutScopedBindings()
        ->name('target-groups.targets.update');

    Route::get('/target-groups/{targetGroup}/users', [AccessBatchController::class, 'groupUsers'])->name('target-groups.users.index');
    Route::get('/target-groups/{targetGroup}/users/{user}/edit', [TargetGroupUserController::class, 'edit'])->name('target-groups.users.edit');
    Route::put('/target-groups/{targetGroup}/users/{user}', [TargetGroupUserController::class, 'update'])->name('target-groups.users.update');

    // Contexts are finite; draft selection never changes permissions or memberships.
    Route::prefix('access-changes/{context}/{subject}')
        ->where(['context' => 'group-targets|group-users|user-groups|user-targets', 'subject' => '[A-Za-z0-9]{1,26}'])
        ->name('access-batches.')->group(function (): void {
            Route::post('/selection', [AccessBatchController::class, 'selection'])->name('selection');
            Route::get('/review/{review}', [AccessBatchController::class, 'review'])
                ->where('review', '[a-f0-9-]{36}')->name('review');
            Route::post('/apply', [AccessBatchController::class, 'apply'])->name('apply');
        });

    Route::get('/oauth-clients', [OAuthClientAuthorizationsController::class, 'index'])
        ->name('oauth-clients.index');
    Route::delete('/oauth-clients/authorizations/{authorization}', [OAuthClientAuthorizationsController::class, 'revoke'])
        ->name('oauth-clients.revoke');

    Route::get('/targets/create/managed-reverse', [SshManagedReverseTargetController::class, 'create'])
        ->name('reverse-ssh.targets.create');
    Route::post('/targets/{target:target_id}/reverse-ssh/revoke', SshManagedReverseRevocationController::class)
        ->name('reverse-ssh.targets.revoke');
    Route::post('/targets/{target:target_id}/reverse-ssh/reissue', [SshManagedReverseTargetController::class, 'reissue'])
        ->name('reverse-ssh.targets.reissue');
    Route::post('/targets/managed-reverse', [SshManagedReverseTargetController::class, 'store'])
        ->name('reverse-ssh.targets.store');

    Route::get('/settings/connection-relays', [ConnectionRelayController::class, 'index'])->name('connection-relays.index');
    Route::post('/settings/connection-relays', [ConnectionRelayController::class, 'store'])->name('connection-relays.store');
    Route::post('/settings/connection-relays/import', [ImportedRelayController::class, 'save'])->name('connection-relays.import');
    Route::post('/settings/connection-relays/{relay}/configuration', [ImportedRelayController::class, 'reveal'])->name('connection-relays.reveal');
    Route::put('/settings/connection-relays/{relay}/configuration', [ImportedRelayController::class, 'save'])->name('connection-relays.replace');
    Route::put('/settings/connection-relays/{relay}', [ConnectionRelayController::class, 'update'])->name('connection-relays.update');
    Route::put('/settings/connection-relays/{relay}/name', [ConnectionRelayController::class, 'rename'])->name('connection-relays.rename');
    Route::delete('/settings/connection-relays/{relay}', [ConnectionRelayController::class, 'destroy'])->name('connection-relays.destroy');
    Route::post('/settings/connection-relays/{relay}/toggle', [ConnectionRelayController::class, 'toggle'])->name('connection-relays.toggle');
    Route::post('/settings/connection-relays/{relay}/prepare', [ConnectionRelayController::class, 'prepare'])->name('connection-relays.prepare');
    Route::post('/settings/connection-relays/{relay}/test', [ConnectionRelayController::class, 'test'])
        ->middleware('throttle:10,1,admin-relay-test')->name('connection-relays.test');

    Route::get('/settings/reverse-ssh', [SshManagedReverseController::class, 'index'])
        ->name('reverse-ssh.index');
    Route::put('/settings/reverse-ssh', [SshManagedReverseController::class, 'save'])
        ->name('reverse-ssh.save');
    Route::post('/settings/reverse-ssh/repair', [SshManagedReverseController::class, 'repair'])
        ->name('reverse-ssh.repair');

    Route::get('/operations', [OperationalSettingsController::class, 'index'])
        ->name('operations.index');
    Route::put('/operations', [OperationalSettingsController::class, 'update'])
        ->name('operations.update');
    Route::get('/activity', ActivityController::class)->name('activity');
    Route::post('/connection/tokens', [PersonalTokenController::class, 'store'])
        ->middleware('can:gateway.connection.view')->name('tokens.store');
    Route::delete('/connection/tokens/{id}', [PersonalTokenController::class, 'destroy'])
        ->middleware('can:gateway.connection.view')->name('tokens.destroy');
    Route::get('/connection', [PersonalTokenController::class, 'index'])
        ->middleware('can:gateway.connection.view')
        ->name('connection');
    Route::post('/logout', [AuthenticatedSessionController::class, 'destroy'])->name('logout');
});
