<?php

namespace App\Application\Discovery;

use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Mcp\SshMcpToolRegistrar;
use App\Models\User;
use Closure;
use Mcp\Capability\Registry;
use Mcp\Schema\Tool;
use Mcp\Server;

final readonly class SshCapabilityProvider implements CapabilityProvider
{
    public function __construct(private SshMcpToolRegistrar $registrar) {}

    public function connector(): string
    {
        return 'ssh_direct';
    }

    public function permission(): GatewayPermission
    {
        // There is no separate SSH catalog permission. These are already
        // public Gateway operation definitions, not an OS/host inventory.
        return GatewayPermission::TargetsView;
    }

    public function authority(User $user, Target $target): string
    {
        // Static native schemas are not remotely acquired. The outer Target
        // and actor guard still applies; live command admission is separate.
        return 'gateway_native';
    }

    /** @return array<string,Tool> */
    private function tools(): array
    {
        $registry = new Registry;
        $builder = Server::builder()->setRegistry($registry);
        $this->registrar->register($builder, request());
        $builder->buildStateless();
        $tools = [];
        foreach ($registry->getTools()->references as $tool) {
            $tools[$tool->name] = $tool;
        }

        return $tools;
    }

    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage
    {
        if (! $guard()) {
            return new CapabilityPage([], null, false, 'target_not_found');
        }
        $tools = $this->tools();
        $offset = (int) ($cursor ?? 0);
        $items = [];
        foreach (array_slice($tools, $offset, $limit) as $tool) {
            $group = str_starts_with($tool->name, 'ssh-job') ? 'Jobs'
                : (str_starts_with($tool->name, 'ssh-file') ? 'Files' : 'SSH operations');
            $items[] = CapabilityEntry::make(['kind' => 'ssh', 'name' => $tool->name], $tool->name,
                $tool->title, $tool->description, [$group], CapabilityEntry::hints($tool->annotations?->jsonSerialize()));
        }

        return new CapabilityPage($items, $offset + $limit < count($tools) ? (string) ($offset + $limit) : null,
            status: 'native_definition');
    }

    public function detail(User $user, Target $target, array $identity, Closure $guard): array
    {
        if (($identity['kind'] ?? null) !== 'ssh' || ! is_string($identity['name'] ?? null) || ! $guard()) {
            return ['ok' => false, 'error' => 'invalid_identity'];
        }
        $tool = $this->tools()[$identity['name']] ?? null;
        if ($tool === null) {
            return ['ok' => false, 'error' => 'operation_not_found'];
        }

        return ['ok' => true, 'tool' => $tool->jsonSerialize(), 'source' => 'gateway_native_definition',
            'invocation' => ['tool' => $tool->name, 'arguments' => ['target_id' => $target->target_id]]];
    }
}
