<?php

namespace App\Application\Admin;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetAdapter;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetVault;

final class ArvanTargetAdminPresenter implements TargetConnectorAdminPresenter
{
    public function definition(): TargetConnectorAdminDefinition
    {
        return new TargetConnectorAdminDefinition(
            type: 'arvancloud',
            label: __('ArvanCloud API'),
            enrollmentView: 'admin.targets.connectors.arvan.enrollment',
            configurationView: 'admin.targets.connectors.arvan.configuration',
            detailRowsView: 'admin.targets.connectors.arvan.detail-rows',
            detailActionsView: 'admin.targets.connectors.arvan.detail-actions',
            validationMessages: ArvanApiTargetFormCopy::messages(),
            validationAttributes: ArvanApiTargetFormCopy::attributes(),
        );
    }

    public function safeOldInputFields(): array
    {
        return ['api_verify_tls', 'api_spec_verify_tls', 'api_base_url', 'api_spec_url', 'api_spec_timeout', 'api_probe_path'];
    }

    public function registrationStatus(): string
    {
        return __('ArvanCloud API Target saved with an encrypted key. Use the unauthenticated endpoint check now, or configure an optional known read-only GET probe to verify the key.');
    }

    public function details(Target $target): array
    {
        $config = ArvanApiTargetConfig::query()->where('target_record_id', $target->getKey())->first();
        $credential = TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->where('connector_type', 'arvancloud')->where('purpose', ArvanApiTargetVault::PURPOSE)->first(['id', 'authority_revision']);

        return [
            'arvanConfig' => $config,
            'arvanHasCredential' => $credential !== null,
            'editConfigurationRevision' => request()->routeIs('admin.targets.edit') && $config !== null
                ? app(ArvanApiTargetAdapter::class)->configurationRevisionForSnapshot($target, $config, $credential)
                : null,
        ];
    }

    public function inventory(array $targets): array
    {
        return [];
    }

    public function recovery(Target $target, array $details): array
    {
        $verified = (string) $target->getRawOriginal('connection_state') === TargetConnectionState::Connected->value;

        return [
            'title' => $verified ? __('ArvanCloud authorization stored') : __('ArvanCloud API needs verification'),
            'description' => __('ArvanCloud connection state records only successful authenticated GET verification. A disconnected state after changing the API root, key or probe does not prove other authorized API calls fail. A separate HTTPS HEAD check uses no key and never changes authentication state.'),
            'reachability' => $target->last_tested_at === null
                ? __('No authenticated GET verification has been recorded for this Target.')
                : __('Recorded GET probe time (may predate the current API settings): :time', ['time' => (string) $target->last_tested_at]),
            'authorization' => __('Machine User key presence is shown below; authenticated requests require a saved key and appropriate provider-side API scopes.'),
            'operation' => __('API requests use this exact registered Target. Target Pause prevents new requests.'),
            'history' => $target->last_error_code === null ? null
                : __('Recorded diagnostic: :code', ['code' => $target->last_error_code]),
            'tone' => $verified ? 'neutral' : 'caution',
            'canFinish' => false, 'canCancel' => false, 'needsExternalProof' => false,
        ];
    }

    public function hasConfiguration(array $details): bool
    {
        return ($details['arvanConfig'] ?? null) !== null;
    }
}
