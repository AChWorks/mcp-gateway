<?php

namespace App\Application\Admin;

use App\Application\Targets\RestOAuthAccess;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetVault;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use RuntimeException;

final class RestTargetAdminPresenter implements TargetConnectorAdminPresenter
{
    public function definition(): TargetConnectorAdminDefinition
    {
        return new TargetConnectorAdminDefinition(
            type: GenericRestTargetConfig::TYPE,
            label: __('Generic REST API'),
            enrollmentView: 'admin.targets.connectors.rest.enrollment',
            configurationView: 'admin.targets.connectors.rest.configuration',
            detailRowsView: 'admin.targets.connectors.rest.detail-rows',
            detailActionsView: 'admin.targets.connectors.rest.detail-actions',
        );
    }

    public function safeOldInputFields(): array
    {
        return ['rest_verify_tls', 'rest_spec_verify_tls', 'rest_base_url', 'rest_auth_mode', 'rest_key_location', 'rest_key_name', 'rest_spec_source',
            'rest_spec_url', 'rest_spec_timeout', 'rest_spec_entry', 'rest_doc_auth_mode', 'rest_doc_key_location', 'rest_doc_key_name', 'rest_reference_origins', 'rest_probe_path'];
    }

    public function registrationStatus(): string
    {
        return __('REST Target saved. Registration does not verify credentials. Open Target details for optional connection checks.');
    }

    public function details(Target $target): array
    {
        $config = GenericRestTargetConfig::forTarget($target);
        $profile = DownstreamOAuthProfile::forTarget($target);
        $actor = request()->user();
        $personal = false;
        if ($actor instanceof User && $config !== null) {
            $guard = app(RestOAuthAccess::class)->guard($actor, $target);
            $personal = ($config->auth_mode === 'user_oauth' && $guard())
                || app(GenericRestOAuth::class)->hasPersonalState($target, $actor);
        }

        $credential = GenericRestTargetConfig::credential($target);
        $savedBindings = [];
        $bindingsUnavailable = false;
        $configurationRevision = null;
        // Only the authorized configuration page needs slot descriptors.
        // Never project saved usernames, secret values or ciphertext.
        if (request()->routeIs('admin.targets.edit') && $config !== null) {
            $configurationRevision = app(GenericRestTargetAdapter::class)
                ->configurationRevisionForSnapshot($target, $config, $credential);
            if ($credential !== null) {
                try {
                    $savedBindings = app(GenericRestTargetVault::class)->descriptors($target, $config, $credential);
                } catch (OutboundRequestException|RuntimeException) {
                    $bindingsUnavailable = true;
                }
            }
        }

        return ['restConfig' => $config, 'restHasCredential' => $credential !== null,
            'restSavedBindings' => $savedBindings, 'restBindingsUnavailable' => $bindingsUnavailable,
            'editConfigurationRevision' => $configurationRevision,
            'restOAuthReady' => $config !== null && $profile !== null && $profile->matches($target, $config->binding_id)
                && ($profile->encrypted_profile['mode'] ?? null) === $config->auth_mode && ($profile->encrypted_profile['state'] ?? null) === 'ready',
            'restHasServiceProfile' => $config?->auth_mode === 'client_credentials' && ($profile?->encrypted_profile['mode'] ?? null) === 'client_credentials',
            'restPersonalAvailable' => $personal];
    }

    public function inventory(array $targets): array
    {
        return [];
    }

    public function recovery(Target $target, array $details): array
    {
        return [
            'title' => __('REST connection and authorization'),
            'description' => __('Saving a Target, endpoint reachability, and a successful configured GET verification are different observations. Neither a probe nor OpenAPI is required for authorized direct requests.'),
            'reachability' => __('Check the registered endpoint without credentials. See the separate current-route observations below.'),
            'authorization' => __('The configured authentication mode and current Target permissions determine whether a request can be sent.'),
            'operation' => __('REST requests use the registered API root and selected connection route. Pause prevents new operations.'),
            'history' => $target->last_error_code === null ? null : __('Recorded diagnostic: :code', ['code' => $target->last_error_code]),
            'tone' => 'neutral', 'canFinish' => false, 'canCancel' => false, 'needsExternalProof' => false,
        ];
    }

    public function hasConfiguration(array $details): bool
    {
        return ($details['restConfig'] ?? null) !== null;
    }
}
