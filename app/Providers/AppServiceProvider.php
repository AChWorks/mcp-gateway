<?php

namespace App\Providers;

use App\Application\Access\AccessControl;
use App\Application\Batch\BatchProviderResolver;
use App\Application\Batch\TargetBatchProviderRegistry;
use App\Application\Operations\OperationalSettings;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshTcpAddressPolicy;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\SystemDnsResolver;
use App\Infrastructure\Mcp\OutboundMcpProtocolObservation;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Models\User;
use App\Support\AtomicFileRateLimiter;
use App\Support\CorrelationId;
use Illuminate\Cache\RateLimiter as FrameworkRateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Events\ArtisanStarting;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(BatchProviderResolver::class, TargetBatchProviderRegistry::class);
        $this->app->bind(DnsResolver::class, SystemDnsResolver::class);
        $this->app->bind(SshDialAddressPolicy::class, SshTcpAddressPolicy::class);
        // One DB read per HTTP request/CLI maintenance invocation when used;
        // a later request/worker sees the persisted setting after Admin save.
        $this->app->scoped(OperationalSettings::class);

        // Default file-backed rate counters must not lose updates when several
        // PHP workers hit the same edge/client bucket simultaneously.
        $this->app->extend(FrameworkRateLimiter::class, static function (FrameworkRateLimiter $original, $app): FrameworkRateLimiter {
            return new AtomicFileRateLimiter(
                $app['cache']->driver($app['config']->get('cache.limiter')),
            );
        });
    }

    public function boot(): void
    {
        // Symfony Console uses proc_open/proc_close to discover terminal
        // dimensions, even for web installer/updater Artisan calls. A host
        // with proc_open enabled but proc_close disabled must not lose
        // ordinary console commands just because terminal discovery fails.
        if (function_exists('proc_open') && ! function_exists('proc_close') && function_exists('putenv')) {
            $this->app['events']->listen(ArtisanStarting::class, static function (): void {
                // Symfony's own fallback dimensions; respect explicit values.
                foreach (['COLUMNS' => '80', 'LINES' => '50'] as $name => $fallback) {
                    if (getenv($name) === false) {
                        putenv($name.'='.$fallback);
                    }
                }
            });
        }

        // Check static OAuth identity uniqueness/origin contract at application boot
        // without a DB or remote-network dependency. Deployment health checks the
        // persisted immutable bindings after migrations.
        app(ClientProfileRegistry::class)->configured();

        // Protocol observations are advisory, but their physical cache
        // lifecycle follows the immutable registered Target/binding.
        Target::deleted(static function (Target $target): void {
            $id = (string) $target->getKey();
            $target->getConnection()->afterCommit(static fn () => OutboundMcpProtocolObservation::retire($id));
        });
        TargetCredential::deleted(static function (TargetCredential $credential): void {
            $id = (string) $credential->target_record_id;
            $credential->getConnection()->afterCommit(static fn () => OutboundMcpProtocolObservation::retire($id));
        });

        foreach (GatewayPermission::cases() as $permission) {
            Gate::define(
                $permission->value,
                static fn (User $user, ?Target $target = null): bool => app(AccessControl::class)
                    ->allows($user, $permission, $target),
            );
        }

        RateLimiter::for('oauth-register', static function (Request $request): Limit {
            return Limit::perMinute(5)->by('oauth-register:'.$request->ip());
        });

        RateLimiter::for('oauth-token', static function (Request $request): Limit {
            return Limit::perMinute(30)->by('oauth-token:'.$request->ip());
        });

        RateLimiter::for('oauth-browser', static function (Request $request): Limit {
            $actor = $request->user()?->getAuthIdentifier() ?? $request->ip();

            return Limit::perMinute(30)->by('oauth-browser:'.$actor);
        });

        RateLimiter::for('admin-login', static function (Request $request) {
            $submitted = $request->input('email');
            $email = is_string($submitted) ? Str::lower(trim($submitted)) : '';
            $identity = hash('sha256', (string) $request->ip()."\0".$email);

            return [
                Limit::perMinute(20)->by('admin-login-ip:'.$request->ip()),
                Limit::perMinute(5)->by('admin-login-identity:'.$identity),
            ];
        });

        RateLimiter::for('admin-mutation', static function (Request $request) {
            if ($request->isMethodSafe() || $request->routeIs('admin.logout')) {
                return Limit::none();
            }

            $actor = $request->user()?->getAuthIdentifier();
            if ($actor === null) {
                // The route still enforces auth; no implicit unlimited fallback.
                return Limit::perMinute(1)->by('admin-mutation:missing-auth:'.$request->ip());
            }

            return [
                Limit::perMinute(60)->by('admin-mutation:user:'.$actor),
                Limit::perMinute(120)->by('admin-mutation:ip:'.$request->ip()),
            ];
        });

        RateLimiter::for('mcp-edge', function (Request $request): array {
            return $this->mcpRateLimits(
                (int) config('mcp.rate_limits.edge.burst_per_second', 120),
                (int) config('mcp.rate_limits.edge.per_minute', 1200),
                'mcp-edge:'.$request->ip(),
                'mcp_edge_rate_limited',
            );
        });

        RateLimiter::for('mcp', function (Request $request) {
            // OPTIONS preflight is protected by mcp-edge, but has no authenticated
            // principal/profile. It must not consume the principal's rate bucket.
            if ($request->isMethod('OPTIONS')) {
                return Limit::none();
            }

            $client = $request->attributes->get('oauth_client_id');
            $profile = $request->attributes->get('oauth_client_profile_key');
            $user = $request->attributes->get('oauth_user_id');

            if (! is_string($client) || $client === ''
                || ! is_string($profile) || preg_match('/^[a-z][a-z0-9_-]{0,47}$/D', $profile) !== 1
                || (! is_string($user) && ! is_int($user))
                || (string) $user === '') {
                // This middleware runs only after bearer authentication.
                // Missing principal/profile context is a failure, not unlimited access.
                return Limit::perMinute(1)->by('mcp:missing-auth-context:'.$request->ip());
            }

            return $this->mcpRateLimits(
                (int) config('mcp.rate_limits.principal.burst_per_second', 60),
                (int) config('mcp.rate_limits.principal.per_minute', 600),
                'mcp:'.hash('sha256', $profile."\0".$client."\0".(string) $user),
                'mcp_principal_rate_limited',
            );
        });
    }

    /**
     * @return array<int, Limit>
     */
    private function mcpRateLimits(
        int $burstPerSecond,
        int $perMinute,
        string $key,
        string $errorCode,
    ): array {
        $burstPerSecond = max(1, $burstPerSecond);
        $perMinute = max(1, $perMinute);
        $response = static function (Request $request, array $headers) use ($errorCode) {
            $correlationId = CorrelationId::current();
            app(ActivityRecorder::class)->recordRoutine(
                $correlationId,
                'mcp-rate-limit',
                'failure',
                $errorCode,
                [
                    'failure_origin' => 'gateway_admission',
                    'failure_stage' => 'admission',
                    'request_not_sent' => true,
                    'mcp_boundary' => ['http_status' => 429, 'result_kind' => 'http_rejected', 'observation' => 'http_only'],
                ],
            );

            $id = $request->input('id');
            if (! is_int($id) && ! is_string($id)) {
                $id = null;
            }

            return response()->json([
                'jsonrpc' => '2.0',
                'id' => $id,
                'error' => [
                    'code' => -32000,
                    'message' => 'MCP request rate limit exceeded. Retry after the advertised delay.',
                    'data' => [
                        'reason' => $errorCode,
                        'correlation_id' => $correlationId,
                    ],
                ],
            ], 429, $headers)->header('Cache-Control', 'no-store');
        };

        return [
            Limit::perSecond($burstPerSecond)
                ->by($key.':burst')
                ->response($response),
            Limit::perMinute($perMinute)
                ->by($key.':sustained')
                ->response($response),
        ];
    }
}
