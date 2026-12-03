<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use DomainException;

/** Non-secret identity captured under the existing Target lock, before a refresh or wait. */
final readonly class DownstreamOAuthRefreshIdentity
{
    public string $targetId;

    public int $routeEpoch;

    public string $credentialId;

    public string $grant;

    public string $dispatch;

    public function __construct(public DownstreamOAuthGrantScope $scope, Target $target, TargetCredential $credential, public string $intentId, public int $generation)
    {
        if ($scope->targetRecordId !== (string) $target->getKey() || ! $scope->matchesCredential($credential)) {
            throw new DomainException('OAuth refresh identity does not own the grant.');
        }
        $this->targetId = (string) $target->getKey();
        $this->routeEpoch = (int) $target->transport_revision;
        $this->credentialId = (string) $credential->getKey();
        $this->grant = $credential->authorityFingerprint();
        $this->dispatch = $credential->dispatchFingerprint();
    }

    public function matchesIntent(object $intent): bool
    {
        return $this->scope->matchesJournal($intent)
            && (string) $intent->id === $this->intentId
            && (string) $intent->credential_id === $this->credentialId
            && (int) $intent->generation === $this->generation;
    }

    public function matchesGrant(Target $target, TargetCredential $credential): bool
    {
        return $this->scope->matchesCredential($credential)
            && (string) $target->getKey() === $this->targetId
            && (int) $target->transport_revision === $this->routeEpoch
            && (string) $credential->getKey() === $this->credentialId
            && hash_equals($this->grant, $credential->authorityFingerprint());
    }

    public function matchesMaterial(TargetCredential $credential): bool
    {
        return $this->scope->matchesCredential($credential) && hash_equals($this->dispatch, $credential->dispatchFingerprint());
    }
}
