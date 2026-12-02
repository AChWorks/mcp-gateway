<?php

namespace App\Application\Admin;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;

final class GenericMcpTargetAdminPresenter implements TargetConnectorAdminPresenter
{
    public function definition(): TargetConnectorAdminDefinition
    {
        return new TargetConnectorAdminDefinition(
            type: GenericMcpTargetConfig::TYPE,
            label: __('Generic MCP'),
            enrollmentView: 'admin.targets.connectors.generic-mcp.enrollment',
            configurationView: 'admin.targets.connectors.generic-mcp.configuration',
            detailRowsView: 'admin.targets.connectors.generic-mcp.detail-rows',
            detailActionsView: 'admin.targets.connectors.generic-mcp.detail-actions',
            recoveryActionsView: 'admin.targets.connectors.generic-mcp.recovery-actions',
            validationAttributes: ['mcp_endpoint_url' => __('MCP endpoint URL'), 'mcp_auth_mode' => __('Authentication'),
                'mcp_bearer_token' => __('Bearer token')],
        );
    }

    public function safeOldInputFields(): array
    {
        return ['mcp_endpoint_url', 'mcp_auth_mode'];
    }

    public function registrationStatus(): string
    {
        return __('MCP Target registered. Test the connection to verify live catalog discovery. No downstream tool has been executed.');
    }

    public function details(Target $target): array
    {
        return ['genericMcpConfig' => GenericMcpTargetConfig::forTarget($target),
            'genericMcpHasCredential' => GenericMcpTargetConfig::credential($target) !== null];
    }

    public function inventory(array $targets): array
    {
        return [];
    }

    public function recovery(Target $target, array $details): array
    {
        $connected = $target->getAttribute('connection_state') === TargetConnectionState::Connected;

        return [
            'title' => $connected ? __('MCP connection verified') : __('MCP connection not verified'),
            'description' => __('A connection test checks the registered endpoint and its live tool catalog, not every downstream tool. Registration or a past successful test does not establish current reachability.'),
            'reachability' => __('Run Test connection to check the current endpoint.'),
            'authorization' => __('Authorized Gateway users use this Target’s registered service authentication. Catalog annotations are not permission grants.'),
            'operation' => __('Live catalog inspection and tool calls follow the current Target permissions and Pause state.'),
            'history' => $target->last_error_code === null ? null
                : __('Recorded diagnostic: :code', ['code' => $target->last_error_code]),
            'tone' => $connected ? 'neutral' : 'caution',
            'canFinish' => false, 'canCancel' => false, 'needsExternalProof' => false,
        ];
    }

    public function hasConfiguration(array $details): bool
    {
        return ($details['genericMcpConfig'] ?? null) !== null;
    }
}
