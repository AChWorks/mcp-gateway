<?php

namespace App\Application\Targets;

use App\Application\Access\OperationAdmission;
use App\Application\Access\VerifiedExecutionContext;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoutePolicy;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Models\User;
use Closure;
use Illuminate\Database\Query\JoinClause;
use Illuminate\Support\Facades\DB;

/** One exact SSH login/operation binding, checked at each new effect. */
final readonly class SshExecutionAdmission
{
    public function __construct(
        private OperationAdmission $admission,
        private SshReverseRoutePolicy $reverseRoutes,
        private ConnectionRelayRoutes $relayRoutes,
    ) {}

    /**
     * @param  non-empty-list<GatewayPermission>  $permissions
     * @return Closure():void
     */
    public function guard(VerifiedExecutionContext $context, User $user, Target $target,
        array $permissions, SshTargetConfig $config, TargetCredential $credential): Closure
    {
        $fingerprint = SshTargetBinding::executionFingerprint($target, $config, $credential);
        $recordId = $target->getKey();
        $configId = $config->getKey();
        $credentialId = $credential->getKey();

        return function () use ($context, $user, $permissions, $fingerprint, $recordId, $configId, $credentialId): void {
            [$current, $currentConfig, $currentCredential] = $this->currentBinding((string) $recordId, (string) $configId, (string) $credentialId);
            if ($current instanceof Target && $current->operations_paused) {
                throw new SshTargetConnectionException('target_paused');
            }
            if (! $current instanceof Target || $current->connector_type !== 'ssh_direct') {
                throw new SshTargetConnectionException('target_changed');
            }
            if ($current->getAttribute('connection_state') !== TargetConnectionState::Connected) {
                throw new SshTargetConnectionException('forbidden');
            }
            if (! $currentConfig instanceof SshTargetConfig || ! $currentCredential instanceof TargetCredential
                || ! hash_equals($fingerprint, SshTargetBinding::executionFingerprint($current, $currentConfig, $currentCredential))) {
                throw new SshTargetConnectionException('target_changed');
            }
            $grants = $this->admission->permissions($context, $user, $current, $permissions);
            if ($grants === [] || in_array(false, $grants, true)) {
                throw new SshTargetConnectionException($context->channel === 'deferred' ? 'authorization_revoked' : 'forbidden');
            }
            $this->reverseRoutes->forTarget($current);
            $this->relayRoutes->sshRouteForTarget($current);
        };
    }

    /**
     * One fresh database snapshot of the exact authenticated binding.
     * Do not cache any material or replace byte-exact fingerprint checks
     * with collation-dependent SQL equality. Left joins preserve the
     * current Target pause/disconnection error precedence.
     *
     * @return array{?Target,?SshTargetConfig,?TargetCredential}
     */
    private function currentBinding(string $recordId, string $configId, string $credentialId): array
    {
        $configFields = ['id', 'target_record_id', 'host', 'port', 'username', 'auth_method', 'pinned_host_key', 'binding_revision'];
        $credentialFields = ['id', 'target_record_id', 'connector_type', 'purpose', 'authority_revision', 'encrypted_payload'];
        $row = DB::table('targets')
            ->leftJoin('ssh_direct_target_configs as binding_config', static function (JoinClause $join) use ($configId): void {
                $join->on('binding_config.target_record_id', '=', 'targets.id')->where('binding_config.id', $configId);
            })
            ->leftJoin('target_credentials as binding_credential', static function (JoinClause $join) use ($credentialId): void {
                $join->on('binding_credential.target_record_id', '=', 'targets.id')->where('binding_credential.id', $credentialId);
            })
            ->where('targets.id', $recordId)
            ->first([
                'targets.*',
                ...array_map(static fn (string $field): string => 'binding_config.'.$field.' as binding_config_'.$field, $configFields),
                ...array_map(static fn (string $field): string => 'binding_credential.'.$field.' as binding_credential_'.$field, $credentialFields),
            ]);
        if ($row === null) {
            return [null, null, null];
        }

        $targetAttributes = (array) $row;
        $configAttributes = [];
        $credentialAttributes = [];
        foreach ($configFields as $field) {
            $configAttributes[$field] = $targetAttributes['binding_config_'.$field];
            unset($targetAttributes['binding_config_'.$field]);
        }
        foreach ($credentialFields as $field) {
            $credentialAttributes[$field] = $targetAttributes['binding_credential_'.$field];
            unset($targetAttributes['binding_credential_'.$field]);
        }

        // Never place the sealed credential into a Target's attributes.
        return [
            (new Target)->newFromBuilder($targetAttributes),
            $configAttributes['id'] === null ? null : (new SshTargetConfig)->newFromBuilder($configAttributes),
            $credentialAttributes['id'] === null ? null : (new TargetCredential)->newFromBuilder($credentialAttributes),
        ];
    }
}
