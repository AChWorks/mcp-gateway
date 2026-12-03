<?php

namespace App\Domain\Access;

enum GatewayRole: string
{
    case Owner = 'owner';
    case Administrator = 'administrator';
    case Operator = 'operator';
    case Viewer = 'viewer';

    /** @return list<GatewayPermission> */
    public function permissions(): array
    {
        return match ($this) {
            self::Owner => GatewayPermission::cases(),
            self::Administrator => [
                GatewayPermission::DashboardView,
                GatewayPermission::GatewayConnectionView,
                GatewayPermission::TargetsView,
                GatewayPermission::TargetsCreate,
                GatewayPermission::TargetsUpdate,
                GatewayPermission::TargetsConfigure,
                GatewayPermission::TargetsOperationsManage,
                GatewayPermission::TargetsRemove,
                GatewayPermission::TargetsConnect,
                GatewayPermission::TargetsReconnect,
                GatewayPermission::TargetsDisconnect,
                GatewayPermission::TargetsTest,
                GatewayPermission::WordpressAbilitiesInspect,
                GatewayPermission::WordpressAbilitiesExecuteReadonly,
                GatewayPermission::WordpressAbilitiesExecuteMutating,
                GatewayPermission::WordpressAbilitiesExecuteDestructive,
                GatewayPermission::WordpressAbilitiesExecuteUnclassified,
                GatewayPermission::WordpressContentPublishCreate,
                GatewayPermission::GenericMcpInspect,
                GatewayPermission::GenericMcpExecute,
                GatewayPermission::ArvanApiInspect,
                GatewayPermission::RestApiInspect,
                GatewayPermission::ArvanApiRead,
                GatewayPermission::RestApiRead,
                GatewayPermission::ArvanApiWrite,
                GatewayPermission::RestApiWrite,
                GatewayPermission::ArvanApiDestructive,
                GatewayPermission::RestApiDestructive,
                GatewayPermission::ArvanApiUnclassified,
                GatewayPermission::RestApiUnclassified,
                GatewayPermission::SshCommandRun,
                GatewayPermission::SshFileRead,
                GatewayPermission::SshFileWrite,
                GatewayPermission::ActivityView,
            ],
            self::Operator => [
                GatewayPermission::DashboardView,
                GatewayPermission::GatewayConnectionView,
                GatewayPermission::TargetsView,
                GatewayPermission::TargetsTest,
                GatewayPermission::WordpressAbilitiesInspect,
                GatewayPermission::WordpressAbilitiesExecuteReadonly,
                GatewayPermission::WordpressAbilitiesExecuteMutating,
                GatewayPermission::WordpressContentPublishCreate,
                GatewayPermission::GenericMcpInspect,
                GatewayPermission::GenericMcpExecute,
                GatewayPermission::ArvanApiInspect,
                GatewayPermission::RestApiInspect,
                GatewayPermission::ArvanApiRead,
                GatewayPermission::RestApiRead,
                GatewayPermission::ArvanApiWrite,
                GatewayPermission::RestApiWrite,
                GatewayPermission::SshCommandRun,
                GatewayPermission::SshFileRead,
                GatewayPermission::SshFileWrite,
                GatewayPermission::ActivityView,
            ],
            self::Viewer => [
                GatewayPermission::DashboardView,
                GatewayPermission::GatewayConnectionView,
                GatewayPermission::TargetsView,
                GatewayPermission::WordpressAbilitiesInspect,
                GatewayPermission::WordpressAbilitiesExecuteReadonly,
                GatewayPermission::GenericMcpInspect,
                GatewayPermission::ArvanApiInspect,
                GatewayPermission::RestApiInspect,
                GatewayPermission::ArvanApiRead,
                GatewayPermission::RestApiRead,
                GatewayPermission::ActivityView,
            ],
        };
    }

    /**
     * The existing default-deny contract for a Role whose MCP choices have
     * not been reviewed. Use the same policy for persisted writes and for
     * repairing a failed native form before its new Role is presented.
     *
     * @param  list<string>  $storedDenials
     * @return list<string>
     */
    public function unreviewedGenericMcpDenials(?self $previousRole = null, array $storedDenials = []): array
    {
        if ($this === self::Owner) {
            return [];
        }

        return array_values(array_map(
            static fn (GatewayPermission $permission): string => $permission->value,
            array_filter(GatewayPermission::genericMcpCapabilities(), fn (GatewayPermission $permission): bool => $this->allows($permission) && ($previousRole === null || $previousRole === self::Owner
                    || ! $previousRole->allows($permission) || in_array($permission->value, $storedDenials, true))),
        ));
    }

    public function allows(GatewayPermission $permission): bool
    {
        return in_array($permission, $this->permissions(), true);
    }
}
