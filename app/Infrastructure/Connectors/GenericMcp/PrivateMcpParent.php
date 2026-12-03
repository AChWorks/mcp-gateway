<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;

/** Request-local exact existing SSH authority, never a second stored SSH credential. */
final readonly class PrivateMcpParent
{
    public function __construct(public Target $target, public SshTargetConfig $config, public TargetCredential $credential) {}

    public function fingerprint(): string
    {
        return SshTargetBinding::executionFingerprint($this->target, $this->config, $this->credential);
    }
}
