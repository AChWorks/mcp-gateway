<?php

namespace App\Domain\Access;

enum GatewayPermission: string
{
    case DashboardView = 'dashboard.view';
    case GatewayConnectionView = 'gateway.connection.view';
    case TargetsView = 'targets.view';
    case TargetsCreate = 'targets.create';
    case TargetsUpdate = 'targets.update';
    case TargetsConfigure = 'targets.configure';
    case TargetsOperationsManage = 'targets.operations.manage';
    case TargetsRemove = 'targets.remove';
    case TargetsConnect = 'targets.connect';
    case TargetsReconnect = 'targets.reconnect';
    case TargetsDisconnect = 'targets.disconnect';
    case TargetsTest = 'targets.test';
    case WordpressAbilitiesInspect = 'wordpress.abilities.inspect';
    case WordpressAbilitiesExecuteReadonly = 'wordpress.abilities.execute.readonly';
    case WordpressAbilitiesExecuteMutating = 'wordpress.abilities.execute.mutating';
    case WordpressAbilitiesExecuteDestructive = 'wordpress.abilities.execute.destructive';
    case WordpressAbilitiesExecuteUnclassified = 'wordpress.abilities.execute.unclassified';
    case WordpressContentPublishCreate = 'wordpress.content.publish.create';
    case GenericMcpInspect = 'mcp.tools.inspect';
    case GenericMcpExecute = 'mcp.tools.execute';
    case ArvanApiInspect = 'arvan.api.inspect';
    case ArvanApiRead = 'arvan.api.read';
    case ArvanApiWrite = 'arvan.api.write';
    case ArvanApiDestructive = 'arvan.api.destructive';
    case ArvanApiUnclassified = 'arvan.api.unclassified';
    case RestApiInspect = 'rest.api.inspect';
    case RestApiRead = 'rest.api.read';
    case RestApiWrite = 'rest.api.write';
    case RestApiDestructive = 'rest.api.destructive';
    case RestApiUnclassified = 'rest.api.unclassified';
    case SshCommandRun = 'ssh.command.run';
    case SshFileRead = 'ssh.file.read';
    case SshFileWrite = 'ssh.file.write';
    case ActivityView = 'activity.view';
    case UsersView = 'users.view';
    case UsersManage = 'users.manage';
    case SecurityManage = 'security.manage';

    public function title(): string
    {
        return match ($this) {
            self::DashboardView => 'View dashboard',
            self::GatewayConnectionView => 'View Gateway connection info',
            self::TargetsView => 'View Targets',
            self::TargetsCreate => 'Add Targets',
            self::TargetsUpdate => 'Edit Target details',
            self::TargetsConfigure => 'Configure Target connections',
            self::TargetsOperationsManage => 'Pause or resume Target operations',
            self::TargetsRemove => 'Remove Targets',
            self::TargetsConnect => 'Connect Targets',
            self::TargetsReconnect => 'Reconnect Targets',
            self::TargetsDisconnect => 'Disconnect Targets',
            self::TargetsTest => 'Test Target connections',
            self::WordpressAbilitiesInspect => 'Inspect WordPress abilities',
            self::WordpressAbilitiesExecuteReadonly => 'Run read-only abilities',
            self::WordpressAbilitiesExecuteMutating => 'Run mutating abilities',
            self::WordpressAbilitiesExecuteDestructive => 'Run destructive abilities',
            self::WordpressAbilitiesExecuteUnclassified => 'Run unclassified abilities',
            self::WordpressContentPublishCreate => 'Create published WordPress posts (restricted)',
            self::GenericMcpInspect => 'Inspect registered MCP tools',
            self::GenericMcpExecute => 'Execute registered MCP tools',
            self::ArvanApiInspect => 'Inspect ArvanCloud API catalog',
            self::ArvanApiRead => 'Run read-only ArvanCloud API requests',
            self::ArvanApiWrite => 'Run mutating ArvanCloud API requests',
            self::ArvanApiDestructive => 'Run destructive ArvanCloud API requests',
            self::ArvanApiUnclassified => 'Run unclassified ArvanCloud API requests',
            self::RestApiInspect => 'Inspect REST API catalog',
            self::RestApiRead => 'Run read-only REST API requests',
            self::RestApiWrite => 'Run mutating REST API requests',
            self::RestApiDestructive => 'Run destructive REST API requests',
            self::RestApiUnclassified => 'Run unclassified REST API requests',
            self::SshCommandRun => 'Run SSH remote commands',
            self::SshFileRead => 'Read SSH remote files',
            self::SshFileWrite => 'Write SSH remote files',
            self::ActivityView => 'View activity',
            self::UsersView => 'View users',
            self::UsersManage => 'Manage users and Target groups',
            self::SecurityManage => 'Manage security settings',
        };
    }

    public function description(): string
    {
        return match ($this) {
            self::DashboardView => 'Open the admin dashboard. Target counts and health still follow targets.view and the effective Target scope; recent activity also requires activity.view.',
            self::GatewayConnectionView => 'View the Gateway MCP endpoint and OAuth/client metadata. This is Gateway-wide and does not grant access to any Target.',
            self::TargetsView => 'List and open Targets inside the user\'s effective Target scope. It never makes an out-of-scope Target visible.',
            self::TargetsCreate => 'Register any supported Target and use an existing approved Relay or Reverse route at Gateway scope; this permission alone grants no Target access. Registration records the creating user. Selected scope can include an explicitly enabled self-created Target access option or an Owner-approved Target or group assignment. Neither path bypasses role, permission or deny restrictions.',
            self::TargetsUpdate => 'Edit the display name and AI guidance of an in-scope Target.',
            self::TargetsConfigure => 'Change the connection endpoint, credentials, trust binding or available route for an in-scope Target; reissue pending Managed Reverse setup. Requires your current Gateway password. Target ID and connector type remain stable.',
            self::TargetsOperationsManage => 'Pause or resume new Gateway operations on an in-scope Target for all users. Stored credentials and already-dispatched work are preserved.',
            self::TargetsRemove => 'Remove any Target inside the user\'s effective Target scope when this permission is allowed for that Target. Creation ownership is not considered; it is not limited to Targets the user created.',
            self::TargetsConnect => 'Start the supported connection workflow for an in-scope Target. WordPress currently uses OAuth; future connectors may use different authentication.',
            self::TargetsReconnect => 'Replace/re-authorize the stored connection for any in-scope Target when this permission is allowed for that Target.',
            self::TargetsDisconnect => 'Disconnect any in-scope Target and finalize its stored credential lifecycle when this permission is allowed for that Target.',
            self::TargetsTest => 'Run connection/health checks for Targets inside the user\'s effective Target scope when this permission is allowed for those Targets.',
            self::WordpressAbilitiesInspect => 'Read the downstream ability catalog and schemas for Targets inside the user\'s effective Target scope.',
            self::WordpressAbilitiesExecuteReadonly => 'Execute downstream abilities classified as read-only on Targets inside the user\'s effective Target scope.',
            self::WordpressAbilitiesExecuteMutating => 'Execute downstream abilities classified as mutating but not destructive on Targets inside the user\'s effective Target scope.',
            self::WordpressAbilitiesExecuteDestructive => 'Execute downstream abilities classified as destructive on Targets inside the user\'s effective Target scope. This permission should remain unavailable unless destructive operations are intended.',
            self::WordpressAbilitiesExecuteUnclassified => 'Execute downstream abilities whose safety class cannot be determined. This is a separate high-trust fallback and is not implied by read-only or mutating execution.',
            self::WordpressContentPublishCreate => 'Create one published WordPress post only through a fixed Bridge operation, requiring an explicit scoped User + Target Group grant for non-Owner users. AI client consent is a separate channel gate; this never permits generic mutations or updates.',
            self::GenericMcpInspect => 'Read the live tool catalog and schemas of an in-scope Generic MCP Target. Catalog metadata is not an authorization grant.',
            self::GenericMcpExecute => 'Invoke any compatible advertised tool on this in-scope Target using the configured authentication mode, including the current user’s linked account for User OAuth. Tool annotations do not establish read-only behavior or restrict remote effects.',
            self::ArvanApiInspect => 'Discover public OpenAPI operations for in-scope ArvanCloud API Targets; the catalog is not a grant.',
            self::ArvanApiRead => 'Send read-only HTTP GET/HEAD/OPTIONS requests to a bound ArvanCloud API Target.',
            self::ArvanApiWrite => 'Send mutating HTTP POST/PUT/PATCH requests to a bound ArvanCloud API Target; downstream key scopes still apply.',
            self::ArvanApiDestructive => 'Send DELETE requests to a bound ArvanCloud API Target; remote changes may not be reversible.',
            self::ArvanApiUnclassified => 'Send non-standard, unclassified HTTP methods to an ArvanCloud API Target; separate high-trust permission required.',
            self::RestApiInspect => 'Discover OpenAPI operations for in-scope Generic REST Targets; catalog metadata is not a grant.',
            self::RestApiRead => 'Send GET/HEAD/OPTIONS requests to a bound Generic REST Target. The provider determines actual business effects.',
            self::RestApiWrite => 'Send POST/PUT/PATCH requests to a bound Generic REST Target; provider-side permissions still apply.',
            self::RestApiDestructive => 'Send DELETE requests to a bound Generic REST Target; remote changes may not be reversible.',
            self::RestApiUnclassified => 'Send unclassified HTTP methods to a bound Generic REST Target.',
            self::SshCommandRun => 'Run arbitrary remote OS-account commands, including permitted sudo/root. Commands can read and write files even when SSH SFTP read/write switches are disabled; Gateway is not a shell sandbox.',
            self::SshFileRead => 'Read files over SFTP on this Target when available. Disabling SFTP read does not restrict unrestricted SSH commands.',
            self::SshFileWrite => 'Write files over SFTP on this Target when available. Disabling SFTP write does not restrict unrestricted SSH commands.',
            self::ActivityView => 'Open the activity feed. Non-owner results are constrained to Targets visible through targets.view and the effective Target scope; owners retain unrestricted recovery visibility.',
            self::UsersView => 'View local Gateway user accounts. This is Gateway-wide and does not itself allow changing access.',
            self::UsersManage => 'Create and edit Gateway users, per-Target access rules, Target groups, and group membership. This is Gateway-wide access administration.',
            self::SecurityManage => 'Manage Gateway-wide security, approved AI clients and grants, operational settings, and Relay/Reverse SSH infrastructure.',
        };
    }

    /**
     * Admin-only presentation category. Does not grant or evaluate authority.
     * Keep authorization decisions in AccessControl and role/denial policy.
     */
    public function adminGroup(): string
    {
        return match (true) {
            str_starts_with($this->value, 'wordpress.') => 'wordpress',
            str_starts_with($this->value, 'ssh.') => 'ssh',
            str_starts_with($this->value, 'mcp.tools.') => 'generic_mcp',
            str_starts_with($this->value, 'arvan.') => 'arvancloud',
            str_starts_with($this->value, 'rest.api.') => 'generic_rest',
            str_starts_with($this->value, 'targets.') => 'targets',
            default => 'gateway',
        };
    }

    public function scopeLabel(): string
    {
        return $this->isTargetScoped() ? 'Target-scoped' : 'Gateway-wide';
    }

    /**
     * Exhaustive applicability declaration, separate from authorization.
     *
     * null = Gateway-wide; any = any registered Target connector; otherwise
     * the exact connector type. New permissions MUST explicitly choose one:
     * forgetting applicability cannot silently become cross-connector access.
     *
     * @return 'any'|'wp_ai_bridge'|'arvancloud'|'ssh_direct'|'generic_mcp'|'generic_rest'|null
     */
    public function targetApplicability(): ?string
    {
        return match ($this) {
            self::DashboardView,
            self::GatewayConnectionView,
            self::TargetsCreate,
            self::ActivityView,
            self::UsersView,
            self::UsersManage,
            self::SecurityManage => null,

            self::TargetsView,
            self::TargetsUpdate,
            self::TargetsConfigure,
            self::TargetsOperationsManage,
            self::TargetsRemove,
            self::TargetsConnect,
            self::TargetsReconnect,
            self::TargetsDisconnect,
            self::TargetsTest => 'any',

            self::WordpressAbilitiesInspect,
            self::WordpressAbilitiesExecuteReadonly,
            self::WordpressAbilitiesExecuteMutating,
            self::WordpressAbilitiesExecuteDestructive,
            self::WordpressAbilitiesExecuteUnclassified,
            self::WordpressContentPublishCreate => 'wp_ai_bridge',

            self::GenericMcpInspect,
            self::GenericMcpExecute => 'generic_mcp',

            self::ArvanApiInspect,
            self::ArvanApiRead,
            self::ArvanApiWrite,
            self::ArvanApiDestructive,
            self::ArvanApiUnclassified => 'arvancloud',

            self::RestApiInspect,
            self::RestApiRead,
            self::RestApiWrite,
            self::RestApiDestructive,
            self::RestApiUnclassified => 'generic_rest',

            self::SshCommandRun,
            self::SshFileRead,
            self::SshFileWrite => 'ssh_direct',
        };
    }

    public function isTargetScoped(): bool
    {
        return $this->targetApplicability() !== null;
    }

    /** @return list<self> */
    public static function sshCapabilities(): array
    {
        return [self::SshCommandRun, self::SshFileRead, self::SshFileWrite];
    }

    /** @return list<self> */
    public static function genericMcpCapabilities(): array
    {
        return [self::GenericMcpInspect, self::GenericMcpExecute];
    }

    /** @return list<self> */
    public static function targetScoped(): array
    {
        return array_values(array_filter(self::cases(),
            static fn (self $permission): bool => $permission->isTargetScoped()));
    }
}
