<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\OperationAdmission;
use App\Application\Targets\ExternalAuthorizationDestination;
use App\Application\Targets\GenericMcpOAuthAccess;
use App\Application\Targets\RestOAuthAccess;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorRegistry;
use App\Application\Targets\TargetConnectorResult;
use App\Application\Targets\TargetEndpointReachability;
use App\Application\Targets\TargetOperationGate;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class TargetConnectionController extends Controller
{
    public function __construct(
        private readonly OperationAdmission $admission,
        private readonly TargetConnectionFeedback $feedback,
    ) {}

    private const HANDOFF_SESSION_KEY = 'admin.external_authorization_handoffs';

    private const HANDOFF_TTL_SECONDS = 120;

    public function connect(Target $target, TargetConnectorRegistry $connectors): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsConnect->value, $target);

        try {
            return $this->result($target, $connectors->forTarget($target)->connect($target, $this->controlGuard($target, 'connect')), 'connect');
        } catch (TargetConnectorFailure $exception) {
            return $this->feedback->failed($target, $exception->getMessage(), 'target-connect', $exception->reason ?? 'connector_failure', $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'target-connect', $exception);
        }
    }

    public function reconnect(Target $target, TargetConnectorRegistry $connectors): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsReconnect->value, $target);
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);
        Gate::authorize(GatewayPermission::TargetsConnect->value, $target);

        try {
            return $this->result($target, $connectors->forTarget($target)->reconnect($target, $this->controlGuard($target, 'reconnect')), 'reconnect');
        } catch (TargetConnectorFailure $exception) {
            return $this->feedback->failed($target, $exception->getMessage(), 'target-reconnect', $exception->reason ?? 'connector_failure', $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'target-reconnect', $exception);
        }
    }

    public function disconnect(Target $target, TargetConnectorRegistry $connectors): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);
        try {
            return $this->result($target, $connectors->forTarget($target)->disconnect($target, $this->controlGuard($target, 'disconnect')), 'disconnect');
        } catch (TargetConnectorFailure $exception) {
            return $this->feedback->failed($target, $exception->getMessage(), 'target-disconnect', $exception->reason ?? 'connector_failure', $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'target-disconnect', $exception);
        }
    }

    public function test(Request $request, Target $target, TargetConnectorRegistry $connectors): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsTest->value, $target);
        if (TargetOperationGate::isPaused($target)) {
            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->withErrors(['target' => __('Resume Target operations before starting a new connection test.')]);
        }

        $operation = 'target-metadata-test';
        try {
            $adapter = $connectors->forTarget($target);
            // Preserve the existing Arvan form field; other connectors with the
            // reachability capability use their own reviewed check selector.
            $mode = 'authenticated';
            if ($adapter instanceof TargetEndpointReachability) {
                $field = $target->connector_type === 'arvancloud' ? 'arvan_check' : 'rest_check';
                $mode = $request->validate([$field => ['sometimes', 'in:endpoint,authenticated']])[$field] ?? 'authenticated';
            }
            $operation = $mode === 'endpoint' ? 'target-endpoint-reachability' : 'target-metadata-test';
            $authorize = $this->controlGuard($target, 'test');
            $check = $mode === 'endpoint' && $adapter instanceof TargetEndpointReachability
                ? $adapter->checkReachability($target, $authorize) : $adapter->test($target, $authorize);

            return $this->result($target, $check, 'test');
        } catch (ValidationException $exception) {
            throw $exception;
        } catch (TargetConnectorFailure $exception) {
            return $this->feedback->failed($target, $exception->getMessage(), $operation, $exception->reason ?? 'connector_failure', $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, $operation, $exception);
        }
    }

    public function personalLink(Request $request, Target $target, GenericMcpOAuth $oauth, GenericMcpOAuthAccess $access): RedirectResponse
    {
        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        if ($target->connector_type === 'generic_rest') {
            $oauth = app(GenericRestOAuth::class);
            $access = app(RestOAuthAccess::class);
        }
        $guard = $access->guard($actor, $target);
        abort_unless($guard(), 403);
        try {
            $binding = $oauth->binding($target, $actor, $guard, true);
            $destination = $oauth->link($target, $actor, $guard, $request->session()->getId());
            $parts = parse_url($binding->provider->authorization->baseUrl);
            $origin = $parts['scheme'].'://'.$parts['host'].(isset($parts['port']) ? ':'.$parts['port'] : '');

            return $this->result($target, new TargetConnectorResult(redirectUrl: $destination, authorizedOrigin: $origin), 'personal-link');
        } catch (OutboundRequestException|UnsafeOutboundTarget|TargetConnectorFailure $exception) {
            $reference = OperationDiagnostics::failure($target->connector_type === 'generic_rest' ? 'rest-account-link' : 'generic-mcp-account-link', $exception->reason ?? 'oauth_link_failed', $target);

            return redirect()->route('admin.targets.oauth-account', ['target' => $target->target_id])
                ->withErrors(['target' => __('Account linking could not start. Check the current provider configuration and diagnostic reference.')])
                ->with('diagnostic_code', $exception->reason ?? 'oauth_link_failed')->with('diagnostic_reference', $reference);
        }
    }

    /**
     * Consume a session-bound handoff on a same-origin GET. Authorization is
     * checked again after the POST; a back/refresh never repeats the POST or
     * reissues a provider OAuth state.
     */
    public function externalAuthorization(Request $request, Target $target, string $handoff): Response
    {
        $pending = $request->session()->get(self::HANDOFF_SESSION_KEY, []);
        $pending = is_array($pending) ? $pending : [];
        $entry = $pending[$handoff] ?? null;
        unset($pending[$handoff]);
        $request->session()->put(self::HANDOFF_SESSION_KEY, $pending);

        // The session read/write above is not atomic across PHP workers.
        // An independent expiring cache claim prevents overlapping GETs or a
        // stale concurrent session writer from reusing the same handoff.
        // Supported production cache stores provide atomic add semantics.
        if (! is_array($entry)
            || ! Cache::add('admin:external-authorization:claimed:'.hash('sha256', $handoff), true, self::HANDOFF_TTL_SECONDS)
            || ($entry['target_id'] ?? null) !== $target->target_id
            || ($entry['target_record_id'] ?? null) !== (string) $target->getKey()
            || ($entry['user_id'] ?? null) !== (string) $request->user()?->getAuthIdentifier()
            || ! is_int($entry['expires_at'] ?? null)
            || $entry['expires_at'] <= now()->getTimestamp()
            || ! is_string($entry['operation'] ?? null)
            || ! in_array($entry['operation'], ['connect', 'reconnect', 'disconnect', 'test', 'personal-link'], true)
            || ! is_string($entry['destination'] ?? null)
            || ! is_string($entry['authorized_origin'] ?? null)) {
            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->withErrors(['target' => __('Authorization handoff expired or was already used. Check the Target status before restarting authorization.')]);
        }

        $personal = $entry['operation'] === 'personal-link';
        $returnRoute = $personal ? 'admin.targets.oauth-account' : 'admin.targets.show';
        if ($personal) {
            $actor = $request->user();
            abort_unless($actor instanceof User, 403);
            $guard = ($target->connector_type === 'generic_rest' ? app(RestOAuthAccess::class) : app(GenericMcpOAuthAccess::class))->guard($actor, $target);
            abort_unless($guard(), 403);
        } else {
            foreach (self::requiredPermissions($entry['operation']) as $permission) {
                Gate::authorize($permission->value, $target);
            }
        }

        try {
            $destination = ExternalAuthorizationDestination::validate($entry['destination'], $entry['authorized_origin']);
            if ($personal) {
                $binding = ($target->connector_type === 'generic_rest' ? app(GenericRestOAuth::class) : app(GenericMcpOAuth::class))->binding($target, $actor, $guard, true);
                parse_str((string) parse_url($destination, PHP_URL_QUERY), $parameters);
                if (! is_string($parameters['state'] ?? null)) {
                    throw new InvalidArgumentException('Missing OAuth state.');
                }
                app(DownstreamOAuthLifecycle::class)->assertHandoff($binding, $parameters['state'], $request->session()->getId());
            }
        } catch (InvalidArgumentException|OutboundRequestException|UnsafeOutboundTarget) {
            return redirect()->route($returnRoute, ['target' => $target->target_id])
                ->withErrors(['target' => __('The connector authorization destination is invalid. Reload the Target status before retrying.')]);
        }

        return response()->view('admin.targets.external-authorization', [
            'target' => $target,
            'destination' => $destination,
            'providerHost' => (string) parse_url($destination, PHP_URL_HOST),
            'backUrl' => route($returnRoute, ['target' => $target->target_id]),
        ]);
    }

    private function result(Target $target, TargetConnectorResult $result, string $operation): RedirectResponse
    {
        if ($result->redirectUrl !== null) {
            try {
                $destination = ExternalAuthorizationDestination::validate($result->redirectUrl, $result->authorizedOrigin);
            } catch (InvalidArgumentException) {
                throw new TargetConnectorFailure(
                    __('The connector returned an unsafe authorization destination. Check the Target configuration and discovery metadata.'),
                    null,
                    'unsafe_authorization_destination',
                );
            }

            $request = request();
            $pending = $request->session()->get(self::HANDOFF_SESSION_KEY, []);
            $pending = is_array($pending) ? $pending : [];

            // Bound the session data even if the user keeps starting abandoned flows.
            $pending = array_filter($pending, static fn (mixed $entry): bool => is_array($entry)
                && is_int($entry['expires_at'] ?? null) && $entry['expires_at'] > now()->getTimestamp());
            $pending = array_slice($pending, -3, null, true);
            $handoff = bin2hex(random_bytes(16));
            $pending[$handoff] = [
                'target_id' => $target->target_id,
                'target_record_id' => (string) $target->getKey(),
                'user_id' => (string) $request->user()?->getAuthIdentifier(),
                'operation' => $operation,
                'expires_at' => now()->getTimestamp() + self::HANDOFF_TTL_SECONDS,
                'destination' => $destination,
                'authorized_origin' => $result->authorizedOrigin,
            ];
            $request->session()->put(self::HANDOFF_SESSION_KEY, $pending);

            // 303 ends the POST history on our origin before the browser
            // follows a fresh document navigation to the consent provider.
            return redirect()->route('admin.targets.external-authorization', [
                'target' => $target->target_id,
                'handoff' => $handoff,
            ], 303);
        }

        return redirect()->route('admin.targets.show', ['target' => $target->target_id])
            ->with('status', $result->statusMessage);
    }

    /** @return Closure():bool */
    private function controlGuard(Target $target, string $operation): Closure
    {
        $actor = request()->user();
        abort_unless($actor instanceof User, 403);
        $guard = $this->admission->targetGuard($actor, $target, self::requiredPermissions($operation));

        return $operation === 'test'
            ? fn (): bool => $guard() && Target::query()->whereKey($target->getKey())->where('operations_paused', false)->exists()
            : $guard;
    }

    /** @return list<GatewayPermission> */
    private static function requiredPermissions(string $operation): array
    {
        return match ($operation) {
            'connect' => [GatewayPermission::TargetsConnect],
            'reconnect' => [
                GatewayPermission::TargetsReconnect,
                GatewayPermission::TargetsDisconnect,
                GatewayPermission::TargetsConnect,
            ],
            'disconnect' => [GatewayPermission::TargetsDisconnect],
            'test' => [GatewayPermission::TargetsTest],
            default => [],
        };
    }
}
