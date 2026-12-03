<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoutePolicy;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Models\User;
use Illuminate\Database\Eloquent\Collection;

/**
 * Enrollment delegates ONE explicit private service of an existing SSH
 * binding. Service consumers need the service's Generic MCP permissions,
 * never a borrowed or implicit SSH command/SFTP permission.
 */
final readonly class PrivateMcpBinding
{
    public function __construct(
        private OperationAdmission $admission,
        private AccessControl $access,
        private SshReverseRoutePolicy $reverse,
        private ConnectionRelayRoutes $relays,
    ) {}

    /** @return Collection<int,Target> */
    public function eligibleTargets(User $actor): Collection
    {
        $query = $this->access->scopeTargets(Target::query(), $actor, GatewayPermission::SshCommandRun);

        return $this->access->scopeTargets($query, $actor, GatewayPermission::TargetsConfigure)
            ->whereHas('sshConfig')
            ->whereHas('credentials', static fn ($query) => $query->targetOwned()->where('connector_type', 'ssh_direct')->where('purpose', SshTargetVault::PURPOSE))
            ->orderBy('display_name')->orderBy('target_id')->get();
    }

    /**
     * Called inside the registration/configuration transaction. The
     * parent row lock orders new delegation against credential/route edits.
     */
    public function enroll(User $actor, string $parentId): PrivateMcpParent
    {
        $target = Target::query()->where('target_id', $parentId)
            ->where('connector_type', 'ssh_direct')->lockForUpdate()->first();
        if (! $target instanceof Target) {
            $this->reject('private_mcp_parent_not_admitted');
        }
        $permissions = $this->admission->permissions($this->admission->capture($actor), $actor, $target,
            [GatewayPermission::TargetsConfigure, GatewayPermission::SshCommandRun]);
        if (count($permissions) !== 2 || in_array(false, $permissions, true)) {
            $this->reject('private_mcp_parent_not_admitted');
        }

        return $this->resolve($target);
    }

    public function current(GenericMcpTargetConfig $config, bool $cleanup = false): PrivateMcpParent
    {
        if (! $config->isPrivate() || $config->ssh_target_record_id === null || $config->ssh_binding === null) {
            $this->reject('private_mcp_binding_unavailable');
        }
        $target = Target::query()->find($config->ssh_target_record_id);
        if (! $target instanceof Target || $target->connector_type !== 'ssh_direct') {
            $this->reject('private_mcp_binding_unavailable');
        }
        $parent = $this->resolve($target);
        if (! hash_equals($config->ssh_binding, $parent->fingerprint())) {
            $this->reject('private_mcp_binding_changed');
        }
        if (! $cleanup && $target->operations_paused) {
            $this->reject('private_mcp_parent_paused');
        }
        if ($target->getAttribute('connection_state') !== TargetConnectionState::Connected) {
            $this->reject('private_mcp_parent_disconnected');
        }
        try {
            $this->reverse->forTarget($target);
            $this->relays->sshRouteForTarget($target);
        } catch (SshTargetConnectionException $exception) {
            $this->reject($exception->reason);
        }

        return $parent;
    }

    private function resolve(Target $target): PrivateMcpParent
    {
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->first();
        $credential = TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->where('connector_type', 'ssh_direct')->where('purpose', SshTargetVault::PURPOSE)->first();
        if (! $config instanceof SshTargetConfig || ! $credential instanceof TargetCredential) {
            $this->reject('private_mcp_binding_unavailable');
        }

        return new PrivateMcpParent($target, $config, $credential);
    }

    private function reject(string $reason): never
    {
        throw new OutboundMcpFailure($reason, 'not_executed', 'admission',
            'The registered private MCP service SSH binding is unavailable or changed.',
            ['failure_origin' => 'gateway_admission', 'failure_stage' => 'private_mcp_binding', 'request_not_sent' => true]);
    }
}
