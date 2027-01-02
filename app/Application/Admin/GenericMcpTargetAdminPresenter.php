<?php

namespace App\Application\Admin;

use App\Application\Access\AccessControl;
use App\Application\Targets\GenericMcpOAuthAccess;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpBinding;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpNativeTransport;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;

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
            validationAttributes: ['mcp_endpoint_url' => __('MCP endpoint URL'), 'mcp_verify_tls' => __('Verify TLS certificate'), 'mcp_auth_mode' => __('Authentication'),
                'mcp_bearer_token' => __('Bearer token'), 'mcp_transport' => __('Transport'),
                'mcp_ssh_target' => __('SSH Target'), 'mcp_subsystem' => __('Subsystem name'),
                'mcp_executable' => __('Executable'), 'mcp_arguments' => __('Arguments'),
                'mcp_working_directory' => __('Working directory'), 'mcp_remote_socket' => __('Remote socket path')],
        );
    }

    public function safeOldInputFields(): array
    {
        return ['mcp_endpoint_url', 'mcp_verify_tls', 'mcp_auth_mode', 'mcp_transport', 'mcp_ssh_target', 'mcp_subsystem', 'mcp_executable', 'mcp_working_directory', 'mcp_socket_kind', 'mcp_remote_socket'];
    }

    public function registrationStatus(): string
    {
        return __('MCP Target registered. Test the connection to verify live catalog discovery. No downstream tool has been executed.');
    }

    public function details(Target $target): array
    {
        $config = GenericMcpTargetConfig::forTarget($target);
        $parentLabel = null;
        $parentId = null;
        $service = null;
        $bindingProblem = null;
        if ($config?->isPrivate()) {
            $parent = $config->ssh_target_record_id === null ? null : Target::query()->find($config->ssh_target_record_id);
            $actor = request()->user();
            $access = app(AccessControl::class);
            if ($parent instanceof Target && $actor instanceof User) {
                if ($access->allows($actor, GatewayPermission::TargetsView, $parent)) {
                    $parentLabel = $parent->display_name.' — '.$parent->target_id;
                    $parentId = $parent->target_id;
                }
                if ($access->allows($actor, GatewayPermission::TargetsConfigure, $target)
                    && ! in_array(false, $access->allowsTargetPermissions($actor, $parent,
                        [GatewayPermission::TargetsConfigure, GatewayPermission::SshCommandRun]), true)) {
                    try {
                        $service = $config->service();
                        $parentId = $parent->target_id;
                    } catch (\Throwable) {
                        $bindingProblem = 'private_mcp_binding_unavailable';
                    }
                }
            }
            try {
                app(PrivateMcpBinding::class)->current($config);
            } catch (OutboundMcpFailure $exception) {
                $bindingProblem = $exception->reason;
            }
            if ($bindingProblem === null && ! PrivateMcpNativeTransport::available()) {
                $bindingProblem = 'native_ssh_unavailable';
            }
        }

        $oauthStatus = null;
        $providerStatus = null;
        if ($config?->auth_mode === 'user_oauth') {
            $profile = DownstreamOAuthProfile::forTarget($target);
            $providerStatus = $profile !== null && $profile->matches($target, $config->binding_id)
                ? ($profile->encrypted_profile['state'] ?? 'not_configured') : 'not_configured';
        }
        $actor = request()->user();
        if ($actor instanceof User && $config !== null) {
            $guard = app(GenericMcpOAuthAccess::class)->guard($actor, $target);
            $oauth = app(GenericMcpOAuth::class);
            if (($config->auth_mode === 'user_oauth' && $guard()) || $oauth->hasPersonalState($target, $actor)) {
                $oauthStatus = $oauth->status($target, $actor, $guard);
            }
        }

        $credential = GenericMcpTargetConfig::credential($target);

        return ['genericMcpConfig' => $config,
            'genericMcpHasCredential' => $credential !== null,
            'editConfigurationRevision' => request()->routeIs('admin.targets.edit') && $config !== null
                ? app(GenericMcpTargetAdapter::class)->configurationRevisionForSnapshot($target, $config, $credential)
                : null,
            'oauthStatus' => $oauthStatus, 'oauthProviderStatus' => $providerStatus,
            'genericMcpParentLabel' => $parentLabel, 'genericMcpParentId' => $parentId,
            'genericMcpPrivateService' => $service, 'genericMcpBindingProblem' => $bindingProblem];
    }

    public function inventory(array $targets): array
    {
        return [];
    }

    public function recovery(Target $target, array $details): array
    {
        if (($details['genericMcpConfig'] ?? null)?->auth_mode === 'user_oauth') {
            $configured = ($details['oauthProviderStatus'] ?? null) === 'ready';

            return [
                'title' => $configured ? __('OAuth provider configured') : __('OAuth provider setup required'),
                'description' => __('Provider configuration and personal account authorization are independent. A saved configuration is not a live account connection test.'),
                'reachability' => $configured ? __('Provider metadata was reviewed. Test your own connection to verify current access.') : __('Discover and review the provider.'),
                'authorization' => __('Each eligible user links their own account.'),
                'operation' => __('Current Target permissions and Pause state still apply.'),
                'history' => null, 'tone' => $configured ? 'neutral' : 'caution',
                'canFinish' => false, 'canCancel' => false, 'needsExternalProof' => false,
            ];
        }
        $problem = $details['genericMcpBindingProblem'] ?? null;
        $connected = $target->getAttribute('connection_state') === TargetConnectionState::Connected && $problem === null;

        return [
            'title' => $connected ? __('MCP connection verified') : __('MCP connection not verified'),
            'description' => __('A connection test checks the registered endpoint and its live tool catalog, not every downstream tool. Registration or a past successful test does not establish current reachability.'),
            'reachability' => $problem === null ? __('Run Test connection to check the current endpoint.') : __('The private service binding is currently unavailable: :reason.', ['reason' => $problem]),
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
