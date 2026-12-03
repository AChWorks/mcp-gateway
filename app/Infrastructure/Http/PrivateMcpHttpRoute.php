<?php

namespace App\Infrastructure\Http;

use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpService;
use App\Infrastructure\Connectors\SshDirect\SshNativeProcess;
use InvalidArgumentException;

/**
 * Internal request-local HTTP route. Only a running SSH forward can supply
 * its private socket; the service's exact registered URL owns HTTP Host/TLS
 * semantics. Never use as a general socket or private URL policy exception.
 */
final readonly class PrivateMcpHttpRoute
{
    private function __construct(private string $endpoint, private SshNativeProcess $process) {}

    public static function forService(PrivateMcpService $service, SshNativeProcess $process): self
    {
        if ($service->transport !== 'ssh_http' || $service->endpoint === null) {
            throw new InvalidArgumentException('Private MCP HTTP route requires an enrolled HTTP service.');
        }
        $process->forwardPath();

        return new self($service->endpoint, $process);
    }

    public function socketFor(string $url): string
    {
        if (! hash_equals($this->endpoint, $url)) {
            throw new OutboundRequestException('unsafe_target', 'Private MCP endpoint binding changed.', [], true);
        }
        try {
            return $this->process->forwardPath();
        } catch (SshTargetConnectionException $exception) {
            throw new OutboundRequestException($exception->reason, 'The registered SSH forward is unavailable.',
                ['failure_stage' => 'ssh_forward', ...$exception->diagnostics], true);
        }
    }
}
