<?php

namespace App\Http\Controllers\OAuth;

use App\Application\Targets\IssuerBoundTargetOAuthCallbackHandler;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetOAuthCallbackRouter;
use App\Http\Controllers\Controller;
use App\Support\OperationDiagnostics;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class TargetOAuthCallbackController extends Controller
{
    public function __invoke(Request $request, TargetOAuthCallbackRouter $callbacks): RedirectResponse
    {
        $state = $request->query('state');
        $code = $request->query('code');
        $issuer = $request->query('iss');
        $error = $request->query('error');

        $handler = null;
        $state = is_string($state) ? $state : '';
        try {
            if ($request->route('issuerKey') !== null) {
                $seen = [];
                foreach (explode('&', (string) $request->server->get('QUERY_STRING', '')) as $part) {
                    $name = urldecode(explode('=', $part, 2)[0]);
                    if (preg_match('/^(state|code|iss|error)(?:$|\[)/D', $name, $matches) === 1) {
                        if ($name !== $matches[1] || isset($seen[$name])) {
                            throw new TargetConnectorFailure('Ambiguous OAuth callback parameters.', reason: 'invalid_state');
                        }
                        $seen[$name] = true;
                    }
                }
                if (($code !== null && ! is_string($code)) || ($issuer !== null && ! is_string($issuer))
                    || ($error !== null && ! is_string($error)) || ($code !== null && $error !== null)) {
                    throw new TargetConnectorFailure('Invalid OAuth callback parameters.', reason: 'invalid_state');
                }
            }
            $handler = $callbacks->resolve($state);
            if (($request->route('issuerKey') !== null) !== ($handler instanceof IssuerBoundTargetOAuthCallbackHandler)) {
                throw new TargetConnectorFailure('The OAuth callback route does not match the registered provider.', reason: 'invalid_state');
            }
            $result = $handler->completeOAuthCallback(
                $state,
                is_string($code) ? $code : null,
                is_string($issuer) ? $issuer : null,
                is_string($error) ? $error : null,
            );

            $redirect = redirect()->route($result->returnRoute, ['target' => $result->target->target_id]);
            if ($result->failureReason !== null) {
                $reference = OperationDiagnostics::failure($handler->oauthCallbackDiagnosticOperation(), $result->failureReason);

                return $redirect->withErrors(['target' => $result->statusMessage])
                    ->with('diagnostic_code', $result->failureReason)->with('diagnostic_reference', $reference);
            }

            return $redirect->with('status', $result->statusMessage);
        } catch (TargetConnectorFailure $exception) {
            // Public callback diagnostics retain the safe classification only,
            // never Target identity, rejected addresses, URLs or authorization data.
            $reason = $exception->reason ?? 'connector_failure';
            $reference = OperationDiagnostics::failure($handler?->oauthCallbackDiagnosticOperation() ?? 'target-oauth-callback', $reason,
                details: array_intersect_key($exception->diagnostics, array_flip([
                    'failure_origin', 'failure_stage', 'outbound_rejection_reason',
                    'pre_dispatch', 'request_not_sent',
                ])));

            return redirect()->route('admin.targets.index')
                ->with('target_connection_failed', true)
                ->with('diagnostic_code', $reason)
                ->with('diagnostic_reference', $reference);
        }
    }
}
