<?php

namespace App\Application\Admin;

use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;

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
        return ['rest_base_url', 'rest_auth_mode', 'rest_key_location', 'rest_key_name', 'rest_spec_source',
            'rest_spec_url', 'rest_spec_entry', 'rest_doc_auth_mode', 'rest_doc_key_location', 'rest_doc_key_name', 'rest_reference_origins', 'rest_probe_path'];
    }

    public function registrationStatus(): string
    {
        return __('REST Target saved. Registration does not verify credentials. Open Target details for optional connection checks.');
    }

    public function details(Target $target): array
    {
        return ['restConfig' => GenericRestTargetConfig::forTarget($target),
            'restHasCredential' => GenericRestTargetConfig::credential($target) !== null];
    }

    public function inventory(array $targets): array
    {
        return [];
    }

    public function recovery(Target $target, array $details): array
    {
        return [
            'title' => __('REST connection and authorization'),
            'description' => __('Saving a Target, HTTPS reachability, and a successful configured GET verification are different observations. Neither a probe nor OpenAPI is required for authorized direct requests.'),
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
