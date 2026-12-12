<?php

namespace App\Application\Mcp;

use App\Application\Access\AccessControl;
use App\Application\Files\TargetTransferCapabilities;
use App\Application\Targets\TargetConnectorRegistry;
use App\Application\Targets\TargetInventory;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\OutboundRequestException;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use DateTimeInterface;
use InvalidArgumentException;

final readonly class TargetMcpToolHandlers
{
    public function __construct(
        private TargetInventory $inventory,
        private TargetConnectorRegistry $connectors,
        private AccessControl $access,
        private ActivityRecorder $activity,
        private TargetTransferCapabilities $transfers,
        private ApiHttpBudgets $apiBudgets,
    ) {}

    /** @return array<string,mixed> */
    public function targetsList(
        User $user,
        ?string $cursor = null,
        int $limit = TargetInventory::MCP_DEFAULT_LIMIT,
        ?string $search = null,
        ?string $connection_state = null,
        ?string $connector_type = null,
    ): array {
        $correlationId = CorrelationId::current();

        if (! $this->access->allows($user, GatewayPermission::TargetsView)) {
            return $this->failure($correlationId, 'targets-list', 'forbidden',
                'The current Gateway user cannot view Targets.');
        }

        try {
            $page = $this->inventory->mcpPage($user, $cursor, $limit, $search, $connection_state, $connector_type);
        } catch (InvalidArgumentException) {
            return $this->failure($correlationId, 'targets-list', 'invalid_input',
                'The inventory filters or pagination arguments are invalid.');
        }

        $targets = [];
        $metadata = $this->connectors->publicMetadata($page['items']);
        foreach ($page['items'] as $target) {
            $state = $target->getAttribute('connection_state');
            $item = [
                'target_id' => $target->target_id,
                'display_name' => $target->display_name,
                'ai_guidance' => $target->ai_guidance,
                'connector_type' => $target->connector_type,
                'connection_state' => $state instanceof TargetConnectionState ? $state->value : 'error',
                'operations_paused' => (bool) $target->operations_paused,
            ];
            $item = [...($metadata[(string) $target->getKey()] ?? []), ...$item];
            $targets[] = $item;
        }

        $this->activity->record($correlationId, 'targets-list', 'success');

        return [
            'ok' => true,
            'targets' => $targets,
            'truncated' => $page['has_more'],
            'next_cursor' => $page['next_cursor'],
        ];
    }

    /** @return array<string,mixed> */
    public function targetContext(User $user, string $target_id): array
    {
        $correlationId = CorrelationId::current();
        $targetId = trim($target_id);

        if ($targetId === '' || strlen($targetId) > 64
            || preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D', $targetId) !== 1) {
            return $this->failure($correlationId, 'target-context', 'target_not_found',
                'The requested Target is not available.');
        }

        $target = $this->access
            ->scopeTargets(Target::query(), $user, GatewayPermission::TargetsView)
            ->where('target_id', $targetId)
            ->first();

        if (! $target instanceof Target) {
            // An unauthorized identifier has the same response as an unknown one.
            return $this->failure($correlationId, 'target-context', 'target_not_found',
                'The requested Target is not available.');
        }

        $this->activity->record($correlationId, 'target-context', 'success', $target);

        $connectedAt = $target->getAttribute('connected_at');
        $state = $target->getAttribute('connection_state');

        $context = [
            'target_id' => $target->target_id,
            'display_name' => $target->display_name,
            'ai_guidance' => $target->ai_guidance,
            'connector_type' => $target->connector_type,
            'connection_state' => $state instanceof TargetConnectionState ? $state->value : 'error',
            'operations_paused' => (bool) $target->operations_paused,
            'last_error_code' => $target->last_error_code,
            'connected_at' => $connectedAt instanceof DateTimeInterface ? $connectedAt->format(DATE_ATOM) : null,
        ];
        $metadata = $this->connectors->publicMetadata([$target]);
        $context = [...($metadata[(string) $target->getKey()] ?? []), ...$context];
        $context['file_transfer'] = $this->transfers->describe($user, $target);
        $capacity = $this->apiOperationCapacity($user, $target);
        if ($capacity !== null) {
            $context['operation_capacity'] = $capacity;
        }

        return ['ok' => true, 'target' => $context];
    }

    /** @return array<string,mixed>|null */
    private function apiOperationCapacity(User $user, Target $target): ?array
    {
        if ($target->operations_paused) {
            return null;
        }
        $permissions = match ($target->connector_type) {
            'generic_rest' => [GatewayPermission::RestApiRead, GatewayPermission::RestApiWrite,
                GatewayPermission::RestApiDestructive, GatewayPermission::RestApiUnclassified],
            'arvancloud' => [GatewayPermission::ArvanApiRead, GatewayPermission::ArvanApiWrite,
                GatewayPermission::ArvanApiDestructive, GatewayPermission::ArvanApiUnclassified],
            default => [],
        };
        if ($permissions === [] || ! in_array(true, $this->access->allowsTargetPermissions($user, $target, $permissions), true)) {
            return null;
        }

        try {
            return $this->apiBudgets->apiRequestCapacity();
        } catch (OutboundRequestException $exception) {
            return ['scope' => 'single_ordinary_gateway_api_request', 'available' => false, 'error' => $exception->reason];
        }
    }

    /** @return array<string,mixed> */
    private function failure(string $correlationId, string $operation, string $code, string $message): array
    {
        $this->activity->record($correlationId, $operation, 'failure', null, $code);

        // Internal correlation and request/client identifiers stay in Activity only.
        return ['ok' => false, 'error' => [
            'code' => $code,
            'message' => $message,
            'next_step' => OperationDiagnostics::nextStep($code),
        ]];
    }
}
