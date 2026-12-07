<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\Concerns\StreamsSshFiles;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\SshDirect\SftpDirectoryPaginator;
use App\Infrastructure\Connectors\SshDirect\SshFileAdmission;
use App\Infrastructure\Connectors\SshDirect\SshHostKeyPin;
use App\Infrastructure\Connectors\SshDirect\SshLogicalOperation;
use App\Infrastructure\Connectors\SshDirect\SshRateLane;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoutePolicy;
use App\Infrastructure\Connectors\SshDirect\SshSubsystemOnlySftp;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Connectors\SshDirect\SshVerifiedTransport;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Closure;
use phpseclib4\Exception\FileSystemException;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SFTP\FileType;
use Throwable;

/**
 * Bounded SFTP metadata, directory inspection and binary-safe range/small write.
 * The remote OS/SFTP subsystem owns pathname, symlink and filesystem policy.
 */
final readonly class SshFileRuntime
{
    use StreamsSshFiles;

    // The pinned SFTP SDK splits a byte offset using division by 2^32
    // (binary64 arithmetic). MCP JSON clients also need exact integers.
    // 2^53-1 is the interoperable exact position, not a transfer allocation.
    public const MAX_EXACT_OFFSET = 9007199254740991;

    private const MAX_LIST_ITEMS = 100;

    public function __construct(
        private SshTargetVault $vault,
        private SshVerifiedTransport $transport,
        private SshFileAdmission $admission,
        private AccessControl $access,
        private OperationalSettings $settings,
        private OperationAdmission $operationAdmission,
        private SshExecutionAdmission $executionAdmission,
        private SshReverseRoutePolicy $reverseRoutes,
        private ConnectionRelayRoutes $relayRoutes,
    ) {}

    /** @return array<string,mixed> */
    public function stat(User $user, Target $target, string $path): array
    {
        $this->validatePath($path);

        return $this->operate($user, $target, GatewayPermission::SshFileRead,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $_assertWriteAuthority, string $routeMode) use ($path): array {
                $sftp->disableStatCache();
                try {
                    $attributes = $sftp->lstat($path);
                } catch (SshTargetConnectionException $exception) {
                    // Preserve an explicit no-SFTP-subsystem result; never
                    // replace it with a generic file-not-found outcome.
                    throw $exception;
                } catch (FileSystemException $exception) {
                    throw $this->observedSftpFailure($exception);
                } catch (Throwable $exception) {
                    throw $this->unexpectedSftpFailure($exception);
                }

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'file' => $this->safeAttributes($attributes),
                ];
            });
    }

    /** @return array<string,mixed> */
    public function list(User $user, Target $target, string $path, int $limit = 100, ?string $cursor = null): array
    {
        $this->validatePath($path);
        if ($limit < 1 || $limit > self::MAX_LIST_ITEMS) {
            throw new SshTargetConnectionException('invalid_input');
        }
        // Resolve one specific immutable SSH binding for this pagination run.
        // Permission is checked before looking up the connector configuration;
        // operate() independently rechecks and pins it before any remote dial.
        if (! $this->access->allows($user, GatewayPermission::SshFileRead, $target)) {
            throw new SshTargetConnectionException('target_not_found');
        }
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->first();
        if (! $config instanceof SshTargetConfig) {
            throw new SshTargetConnectionException('credential_unavailable');
        }
        $binding = SshTargetBinding::hash($target, $config);
        $offset = 0;
        if ($cursor !== null) {
            if (! preg_match('/^([0-9]{1,15})\.([a-f0-9]{64})$/D', $cursor, $match)) {
                throw new SshTargetConnectionException('invalid_input');
            }
            $offset = filter_var($match[1], FILTER_VALIDATE_INT);
            if (! is_int($offset) || $offset < 1 || ! hash_equals(
                $this->listCursorSignature($user, $target, $binding, $path, $limit, $offset), $match[2],
            )) {
                throw new SshTargetConnectionException('invalid_input');
            }
        }
        $nameLimit = $this->settings->sshFileLimits()['list_name_bytes'];

        return $this->operate($user, $target, GatewayPermission::SshFileRead,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $_assertWriteAuthority, string $routeMode) use ($user, $target, $binding, $path, $limit, $nameLimit, $offset): array {
                $sftp->disableStatCache();
                try {
                    $attributes = $sftp->stat($path);
                    if (($attributes['type'] ?? null) !== FileType::DIRECTORY) {
                        throw new SshTargetConnectionException('not_directory');
                    }
                    $page = (new SftpDirectoryPaginator)->read($sftp, $path, $offset, $limit, $nameLimit);
                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (FileSystemException $exception) {
                    throw $this->observedSftpFailure($exception);
                } catch (Throwable $exception) {
                    throw $this->unexpectedSftpFailure($exception);
                }

                $entries = array_map(fn (array $entry): array => [
                    'name' => $entry['name'], ...$this->safeAttributes($entry['attributes']),
                ], $page['items']);
                $nextOffset = $offset + count($entries);
                $hasMore = $page['has_more'];

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'items' => $entries,
                    'count' => count($entries),
                    'complete' => ! $hasMore,
                    'continuation_available' => $hasMore,
                    'next_cursor' => $hasMore ? $nextOffset.'.'.$this->listCursorSignature(
                        $user, $target, $binding, $path, $limit, $nextOffset,
                    ) : null,
                    // SFTP READDIR supplies no transactional directory snapshot.
                    // Stable directory contents are necessary for reliable
                    // positional continuation; concurrent changes may shift
                    // entries and require restarting from the first page.
                    'consistency' => 'stable_directory_best_effort',
                ];
            }, expectedTargetBinding: $binding);
    }

    private function listCursorSignature(User $user, Target $target, string $binding, string $path, int $limit, int $offset): string
    {
        return hash_hmac('sha256', implode("\0", [
            (string) $user->getKey(), (string) $target->getKey(),
            (string) $target->target_id, $binding, $path, (string) $limit, (string) $offset,
        ]), (string) config('app.key'));
    }

    /**
     * @param  list<GatewayPermission>  $additionalPermissions
     * @param  (Closure(SFTP, Closure():void):void)|null  $verifySource
     * @return array<string,mixed>
     */
    public function read(
        User $user, Target $target, string $path, int $offset = 0, int $length = 16384,
        ?int $expectedSize = null, ?int $expectedMtime = null,
        ?string $expectedTargetBinding = null,
        ?string $expectedCredentialDispatch = null, ?Closure $verifySource = null,
        array $additionalPermissions = [], ?SshLogicalOperation $rate = null,
    ): array {
        $this->validatePath($path);
        $maxReadBytes = $this->settings->sshFileLimits()['read_bytes'];
        if ($expectedTargetBinding !== null) {
            // Internal, original-Target-bound SSH Job output reads use their
            // separately configured per-call window without widening the
            // public ssh-file-read Tool's ceiling.
            $maxReadBytes = max($maxReadBytes, $this->settings->sshJobOutputWindowBytes());
        }
        if ($offset < 0 || $offset > self::MAX_EXACT_OFFSET || $length < 1 || $length > $maxReadBytes) {
            throw new SshTargetConnectionException('invalid_input');
        }
        $this->validatePrecondition($expectedSize, $expectedMtime);

        return $this->operate($user, $target, GatewayPermission::SshFileRead,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $assertAuthority, string $routeMode) use (
                $path, $offset, $length, $expectedSize, $expectedMtime, $verifySource, $additionalPermissions,
            ): array {
                $sftp->disableStatCache();
                try {
                    if ($verifySource !== null) {
                        $verifySource($sftp, $assertAuthority);
                        $assertAuthority();
                    }
                    $before = $this->stableRegularFile($sftp, $path);
                    $this->requireVersion($before, $expectedSize, $expectedMtime);
                    $bytesToRead = max(0, min($length, $before['size'] - $offset));
                    if ($bytesToRead > self::MAX_EXACT_OFFSET - $offset) {
                        throw new SshTargetConnectionException('invalid_input', [
                            'gateway_error_message' => 'SFTP byte range exceeds the exact offset representation.',
                        ]);
                    }
                    if ($additionalPermissions !== []) {
                        $assertAuthority();
                    }
                    $bytes = $bytesToRead > 0 ? $sftp->get($path, null, $offset, $bytesToRead) : '';
                    if (strlen($bytes) !== $bytesToRead) {
                        throw new SshTargetConnectionException('source_changed');
                    }
                    if ($additionalPermissions !== []) {
                        $assertAuthority();
                    }
                    $after = $this->stableRegularFile($sftp, $path);
                    $this->requireVersion($after, $before['size'], $before['mtime']);
                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (FileSystemException $exception) {
                    throw $this->observedSftpFailure($exception);
                } catch (Throwable $exception) {
                    throw $this->unexpectedSftpFailure($exception);
                }

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'offset' => $offset,
                    'length' => strlen($bytes),
                    'size' => $before['size'],
                    'mtime' => $before['mtime'],
                    'encoding' => 'base64',
                    'data' => base64_encode($bytes),
                    'end_of_file' => $offset + strlen($bytes) >= $before['size'],
                    'complete' => true,
                    'source_check' => 'size_mtime_best_effort',
                ];
            }, expectedTargetBinding: $expectedTargetBinding, expectedCredentialDispatch: $expectedCredentialDispatch,
            additionalPermissions: $additionalPermissions, rate: $rate);
    }

    /**
     * One bounded SFTP session for an entire localized-patch candidate.
     * Avoid N repeated SSH handshakes for N read windows while preserving
     * the same permission/Target binding and source drift checks.
     *
     * @return array{content:string,size:int,mtime:int,mode:string,uid:mixed,gid:mixed}
     */
    public function readForPatch(User $user, Target $target, string $path): array
    {
        return $this->patchSnapshot($user, $target, $path);
    }

    /**
     * A single logical Patch owns its snapshot, optional publication and
     * independent readback. Only the first session reserves the shared rate
     * unit. No continuation or rate exemption escapes this invocation.
     *
     * @param  Closure(array{content:string,size:int,mtime:int,mode:string,uid:mixed,gid:mixed}):array{plan:array<string,mixed>,replacement:?string}  $prepare
     * @return array<string,mixed>
     */
    public function patch(User $user, Target $target, string $path, Closure $prepare): array
    {
        return SshLogicalOperation::run($user, $target, [SshRateLane::File],
            fn (SshLogicalOperation $rate): array => $this->patchWithin($user, $target, $path, $prepare, $rate));
    }

    /**
     * @param  Closure(array{content:string,size:int,mtime:int,mode:string,uid:mixed,gid:mixed}):array{plan:array<string,mixed>,replacement:?string}  $prepare
     * @return array<string,mixed>
     */
    private function patchWithin(User $user, Target $target, string $path, Closure $prepare, SshLogicalOperation $rate): array
    {
        $snapshot = $this->patchSnapshot($user, $target, $path, $rate);
        $prepared = $prepare($snapshot);
        $plan = $prepared['plan'];
        $after = $prepared['replacement'];
        if ($after === null) {
            return [
                'status' => 'preview',
                'observed_at' => now('UTC')->toIso8601String(),
                'complete' => true,
                'remote_mutation' => false,
                ...$plan,
            ];
        }

        $afterSha = hash('sha256', $after);
        $write = $this->writeInternal(
            $user, $target, $path, base64_encode($after), true,
            $snapshot['size'], $snapshot['mtime'],
            preserveOriginalOwner: true,
            expectedPatchSource: [
                'sha256' => hash('sha256', $snapshot['content']),
                'mode' => $snapshot['mode'],
                'uid' => $snapshot['uid'],
                'gid' => $snapshot['gid'],
            ],
            rate: $rate,
        );
        if ($write['status'] !== 'completed') {
            // Even if staging cleanup succeeded, uncertain publication must
            // never be retried or misreported as a confirmed rollback.
            return [
                'status' => 'outcome_unknown',
                'complete' => false,
                'possible_remote_effect' => true,
                'next_step' => 'Inspect the exact remote file hash and service state; do not replay automatically.',
                '__diagnostic_context' => $write['__diagnostic_context'] ?? [],
                ...$plan,
            ];
        }

        // Independent new SFTP session with fresh authority and its original
        // per-stage deadline. Do not reserve a second logical operation.
        try {
            $readback = $this->patchSnapshot($user, $target, $path, rate: $rate);
            $verified = hash_equals($afterSha, hash('sha256', $readback['content']))
                && $readback['mode'] === $snapshot['mode']
                && $readback['uid'] === $snapshot['uid']
                && $readback['gid'] === $snapshot['gid'];
        } catch (Throwable) {
            $verified = false;
        }
        if (! $verified) {
            return [
                'status' => 'outcome_unknown',
                'complete' => false,
                'possible_remote_effect' => true,
                'next_step' => 'The write was reported complete but independent readback/identity verification failed; inspect before any recovery.',
                ...$plan,
            ];
        }

        return [
            'status' => 'completed',
            'complete' => true,
            'file_modified' => true,
            'syntax_validated' => false,
            'service_reloaded' => false,
            'service_healthy' => null,
            'published_sha256' => $afterSha,
            'readback_verified' => true,
            'owner_and_mode_verified' => true,
            'observed_at' => now('UTC')->toIso8601String(),
            ...$plan,
        ];
    }

    /** @return array{content:string,size:int,mtime:int,mode:string,uid:mixed,gid:mixed} */
    private function patchSnapshot(User $user, Target $target, string $path, ?SshLogicalOperation $rate = null): array
    {
        $this->validatePath($path);
        $maxBytes = $this->settings->sshFileLimits()['write_bytes'];

        return $this->operate($user, $target, GatewayPermission::SshFileRead,
            function (SFTP $sftp) use ($path, $maxBytes): array {
                $sftp->disableStatCache();

                return $this->readPatchSnapshot($sftp, $path, $maxBytes);
            }, rate: $rate);
    }

    /** @return array{content:string,size:int,mtime:int,mode:string,uid:mixed,gid:mixed} */
    private function readPatchSnapshot(SFTP $sftp, string $path, int $maxBytes): array
    {
        try {
            $before = $sftp->lstat($path);
            if (($before['type'] ?? null) !== FileType::REGULAR) {
                throw new SshTargetConnectionException('unsupported_file_type');
            }
            $size = $before['size'] ?? null;
            $mtime = $before['mtime'] ?? null;
            $mode = $before['mode'] ?? null;
            if (! is_int($size) || ! is_int($mtime) || ! is_int($mode)) {
                throw new SshTargetConnectionException('file_unavailable');
            }
            if ($size > $maxBytes) {
                throw new SshTargetConnectionException('inline_patch_window_exceeded', [
                    'observed_size_bytes' => $size,
                    'effective_window_bytes' => $maxBytes,
                ]);
            }
            $bytes = $size === 0 ? '' : $sftp->get($path, null, 0, $size);
            $sftp->clearStatCache();
            $after = $sftp->lstat($path);
            if (strlen($bytes) !== $size
                || ($after['type'] ?? null) !== FileType::REGULAR
                || ($after['size'] ?? null) !== $size
                || ($after['mtime'] ?? null) !== $mtime
                || ($after['mode'] ?? null) !== $mode
                || ! $this->samePublishedIdentity($before, $after, $sftp->getNegotiatedVersion())) {
                throw new SshTargetConnectionException('source_changed');
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (FileSystemException $exception) {
            throw $this->observedSftpFailure($exception);
        } catch (Throwable $exception) {
            throw $this->unexpectedSftpFailure($exception);
        }

        return [
            'content' => $bytes,
            'size' => $size,
            'mtime' => $mtime,
            'mode' => sprintf('%04o', $mode & 07777),
            'uid' => $before['uid'] ?? $before['owner'] ?? null,
            'gid' => $before['gid'] ?? $before['group'] ?? null,
        ];
    }

    /**
     * @param  array{sha256:string,mode:string,uid:mixed,gid:mixed}|null  $expectedPatchSource
     * @return array<string,mixed>
     */
    public function write(
        User $user, Target $target, string $path, string $contentBase64,
        bool $overwrite = false, ?int $expectedSize = null, ?int $expectedMtime = null,
        ?string $expectedTargetBinding = null, bool $preserveOriginalOwner = false,
        ?string $expectedCredentialDispatch = null, ?Closure $admitRemoteEffect = null,
        ?array $expectedPatchSource = null, ?SshLogicalOperation $rate = null,
    ): array {
        return $this->writeInternal(
            $user, $target, $path, $contentBase64, $overwrite, $expectedSize, $expectedMtime,
            $expectedTargetBinding, $preserveOriginalOwner, $expectedCredentialDispatch,
            $admitRemoteEffect, $expectedPatchSource, $rate,
        );
    }

    /**
     * @param  array{sha256:string,mode:string,uid:mixed,gid:mixed}|null  $expectedPatchSource
     * @return array<string,mixed>
     */
    private function writeInternal(
        User $user, Target $target, string $path, string $contentBase64,
        bool $overwrite = false, ?int $expectedSize = null, ?int $expectedMtime = null,
        ?string $expectedTargetBinding = null, bool $preserveOriginalOwner = false,
        ?string $expectedCredentialDispatch = null, ?Closure $admitRemoteEffect = null,
        ?array $expectedPatchSource = null, ?SshLogicalOperation $rate = null,
    ): array {
        $this->validatePath($path);
        if ($path === '/' || str_ends_with($path, '/')
            || strlen($contentBase64) > 4 * intdiv($this->settings->sshFileLimits()['write_bytes'] + 2, 3)) {
            throw new SshTargetConnectionException('invalid_input');
        }
        // Strict decode + canonical re-encoding below is linear and avoids
        // PCRE backtracking-limit failures on valid 512 KiB Base64 inputs.
        $data = base64_decode($contentBase64, true);
        if (! is_string($data) || strlen($data) > $this->settings->sshFileLimits()['write_bytes']
            || base64_encode($data) !== $contentBase64) {
            throw new SshTargetConnectionException('invalid_input');
        }
        $this->validatePrecondition($expectedSize, $expectedMtime);
        if ($expectedPatchSource !== null && (! $overwrite || ! $preserveOriginalOwner || $expectedSize === null)) {
            throw new SshTargetConnectionException('invalid_input');
        }
        if (! $overwrite && $expectedSize !== null) {
            // An expected existing version applies only to replacement.
            throw new SshTargetConnectionException('invalid_input');
        }

        return $this->operate($user, $target, GatewayPermission::SshFileWrite,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $assertWriteAuthority, string $routeMode, int $deadlineNs) use (
                $target, $path, $data, $overwrite, $expectedSize, $expectedMtime, $preserveOriginalOwner, $expectedPatchSource,
            ): array {
                $sftp->disableStatCache();
                $existingMode = null;
                $existing = null;
                try {
                    $existing = $sftp->lstat($path);
                    if (! $overwrite) {
                        throw new SshTargetConnectionException('file_exists');
                    }
                    if (($existing['type'] ?? null) !== FileType::REGULAR) {
                        throw new SshTargetConnectionException('unsupported_file_type');
                    }
                    $this->requireVersion($existing, $expectedSize, $expectedMtime);
                    if (! isset($existing['mode']) || ! is_int($existing['mode'])) {
                        throw new SshTargetConnectionException('file_unavailable');
                    }
                    // Replacing contents must not silently relax permissions
                    // of an already-private remote destination.
                    // Plain ssh-file-write retains its existing 0777
                    // contract. Operator patches must preserve all POSIX
                    // permission bits (setuid, setgid and sticky included).
                    $existingMode = $existing['mode'] & ($preserveOriginalOwner ? 07777 : 0777);
                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (FileSystemException $exception) {
                    // An SFTP missing-path status can establish create-only
                    // intent. Other native failures are not source changes.
                    $failure = $this->writePreflightFailure($exception, $overwrite);
                    if ($failure !== null) {
                        throw $failure;
                    }
                } catch (Throwable $exception) {
                    throw $this->unexpectedSftpFailure($exception);
                }

                $parentDir = dirname($path);
                $stagingDir = ($parentDir === '/' ? '' : $parentDir)
                    .'/.gateway-private-'.bin2hex(random_bytes(16));
                $temporary = $stagingDir.'/payload';

                $publicationAttempted = false;
                $publicationLease = null;

                // Creating this initially empty directory is permitted before
                // it becomes 0700. NEVER put confidential bytes inside until
                // verified-private directory + same-owner 0600 inode checks pass.
                // Same-filesystem sibling staging preserves exclusive hardlink.
                try {
                    $assertWriteAuthority();
                    $sftp->mkdir($stagingDir, 0700);
                    $sftp->clearStatCache();
                    $directory = $sftp->lstat($stagingDir);
                    if (($directory['type'] ?? null) !== FileType::DIRECTORY
                        || ! isset($directory['mode'])
                        || ($directory['mode'] & 0777) !== 0700) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }

                    $sftp->put($temporary, '', SFTP::SOURCE_STRING);
                    $sftp->clearStatCache();
                    $zero = $sftp->lstat($temporary);
                    if (($zero['type'] ?? null) !== FileType::REGULAR
                        || ($zero['size'] ?? null) !== 0
                        || ! isset($zero['mode']) || ! is_int($zero['mode'])
                        || ! $this->sameSftpOwner($directory, $zero, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }

                    $publicationMode = $existingMode ?? ($zero['mode'] & 0777);
                    // Config patching must never silently change the file owner
                    // or group as a side effect of a safe POSIX replacement.
                    // SFTP cannot reliably chown every target: reject before
                    // putting nonempty payload bytes if staging cannot preserve
                    // the original identity. Ordinary ssh-file-write retains
                    // its established contract.
                    if ($preserveOriginalOwner && (! is_array($existing)
                        || ! $this->samePublishedIdentity($existing, $zero, $sftp->getNegotiatedVersion()))) {
                        throw new SshTargetConnectionException('owner_preservation_unsupported');
                    }
                    $sftp->chmod($temporary, 0600);
                    $sftp->clearStatCache();
                    $privateZero = $sftp->lstat($temporary);
                    if (($privateZero['type'] ?? null) !== FileType::REGULAR
                        || ($privateZero['size'] ?? null) !== 0
                        || ! isset($privateZero['mode'])
                        || ($privateZero['mode'] & 0777) !== 0600
                        || ! $this->sameSftpOwner($directory, $privateZero, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }

                    // The first nonempty payload byte occurs ONLY after the
                    // preceding verified-private directory/inode checks.
                    $assertWriteAuthority();
                    $sftp->put($temporary, $data, SFTP::SOURCE_STRING);
                    $sftp->clearStatCache();
                    $attributes = $sftp->lstat($temporary);
                    if (($attributes['type'] ?? null) !== FileType::REGULAR
                        || ($attributes['size'] ?? null) !== strlen($data)
                        || ! isset($attributes['mode'])
                        || ($attributes['mode'] & 0777) !== 0600
                        || ! $this->sameSftpOwner($directory, $attributes, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('write_incomplete');
                    }

                    // Check actual remote stored bytes, not just server-reported
                    // size. Small inline payloads fit inside the bounded range.
                    $remote = $data === '' ? '' : $sftp->get($temporary, null, 0, strlen($data));
                    if (strlen($remote) !== strlen($data)
                        || ! hash_equals(hash('sha256', $data), hash('sha256', $remote))) {
                        throw new SshTargetConnectionException('write_unverified');
                    }

                    // No other replacement needs to wait for authentication,
                    // private staging or payload readback. Resolve the actual
                    // destination metadata under the publication fence, not
                    // from a snapshot taken while another writer could publish.
                    if ($overwrite) {
                        $publicationLease = $this->admission->acquireReplacement((string) $target->getKey(), $deadlineNs);
                        $publicationMode = $this->replacementMode($sftp, $path, $expectedSize, $expectedMtime,
                            $preserveOriginalOwner ? $existing : null);
                    }

                    // Once content is checked, restore the server's default
                    // published permissions inside the still-private directory.
                    try {
                        $sftp->chmod($temporary, $publicationMode);
                    } catch (FileSystemException $exception) {
                        if (! $preserveOriginalOwner) {
                            throw $exception;
                        }
                        throw new SshTargetConnectionException(
                            'mode_preservation_unsupported', $this->observedSftpFailure($exception)->diagnostics,
                        );
                    }
                    $sftp->clearStatCache();
                    $beforePublicationDir = $sftp->lstat($stagingDir);
                    $beforePublication = $sftp->lstat($temporary);
                    if (($beforePublicationDir['type'] ?? null) !== FileType::DIRECTORY
                        || (($beforePublicationDir['mode'] ?? 0) & 0777) !== 0700
                        || ! $this->sameSftpOwner($directory, $beforePublicationDir, $sftp->getNegotiatedVersion())
                        || ($beforePublication['type'] ?? null) !== FileType::REGULAR
                        || ($beforePublication['size'] ?? null) !== strlen($data)
                        || ! $this->sameSftpOwner($directory, $beforePublication, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }
                    // Never replace a content-only patch's destination if
                    // SFTP chmod silently discarded special mode bits or the
                    // remote filesystem cannot represent them. Check before
                    // the first publication attempt, not during readback.
                    if (! self::publicationModeMatches($beforePublication, $publicationMode, $preserveOriginalOwner)) {
                        throw new SshTargetConnectionException($preserveOriginalOwner
                            ? 'mode_preservation_unsupported' : 'staging_not_private');
                    }

                    if (! $overwrite) {
                        // Recheck current Target/user authority immediately
                        // before this irreversible, exclusive publication.
                        $assertWriteAuthority();
                        $publicationAttempted = true;
                        $sftp->hardlink($temporary, $path);
                    } else {
                        // Explicit atomic replacement. Optional size+mtime
                        // checks are best-effort, never a remote CAS lock.
                        if ($this->replacementMode($sftp, $path, $expectedSize, $expectedMtime,
                            $preserveOriginalOwner ? $existing : null) !== $publicationMode) {
                            throw new SshTargetConnectionException('source_changed');
                        }
                        if ($expectedPatchSource !== null) {
                            // The approved patch baseline has a SHA, not just
                            // SFTP v3's second-resolution size/mtime. Reuse the
                            // bounded patch reader inside the publication lease
                            // so an intervening Gateway publication cannot be
                            // silently lost even with equal size and mtime.
                            // This is still not CAS against outside writers.
                            $assertWriteAuthority();
                            $source = $this->readPatchSnapshot($sftp, $path, $expectedSize);
                            if ($source['size'] !== $expectedSize || $source['mtime'] !== $expectedMtime
                                || $source['mode'] !== $expectedPatchSource['mode']
                                || $source['uid'] !== $expectedPatchSource['uid']
                                || $source['gid'] !== $expectedPatchSource['gid']
                                || ! hash_equals($expectedPatchSource['sha256'], hash('sha256', $source['content']))) {
                                throw new SshTargetConnectionException('source_changed');
                            }
                        }
                        $this->admission->confirmReplacement($publicationLease);
                        $assertWriteAuthority();
                        $publicationAttempted = true;
                        $sftp->posix_rename($temporary, $path);
                    }

                    $sftp->clearStatCache();
                    $result = $sftp->lstat($path);
                    if (($result['type'] ?? null) !== FileType::REGULAR
                        || ($result['size'] ?? null) !== strlen($data)
                        || ! self::publicationModeMatches($result, $publicationMode, $preserveOriginalOwner)
                        || ($preserveOriginalOwner && ! $this->samePublishedIdentity($existing, $result, $sftp->getNegotiatedVersion()))) {
                        throw new SshTargetConnectionException('write_unverified');
                    }
                    if (! $overwrite) {
                        $sftp->delete($temporary, false);
                    }
                    // Successful POSIX rename consumes the staging inode.
                    $sftp->rmdir($stagingDir);
                } catch (Throwable $exception) {
                    // A failure after publication is attempted has uncertain
                    // destination effect; a known refusal before that boundary
                    // cannot have published. Track private staging separately
                    // from that destination outcome.
                    try {
                        $diagnostics = $this->writeStagingDiagnostics($exception);
                    } catch (Throwable) {
                        // A redaction/diagnostic failure must not skip
                        // cleanup or turn an uncertain remote effect into
                        // a falsely safe/retryable failure response.
                        $diagnostics = [
                            'failure_origin' => 'unknown',
                            'failure_stage' => 'operation',
                            'provider_cause_unknown' => true,
                            'effect_unconfirmed' => true,
                            'retry_safe' => false,
                        ];
                    }
                    $removed = false;
                    $directoryRemoved = false;
                    try {
                        $sftp->delete($temporary, false);
                        $removed = true;
                    } catch (Throwable) {
                        // A partial stage or published rename may no longer
                        // have a temporary inode. Do not replay the write.
                    }
                    try {
                        $sftp->rmdir($stagingDir);
                        $directoryRemoved = true;
                    } catch (Throwable) {
                        // Private ephemeral staging may remain; report it.
                    }
                    $cleanupConfirmed = $removed && $directoryRemoved;

                    // A known prepublication refusal during a content-only
                    // patch cannot replace the destination. Preserve the
                    // original generic ssh-file-write unknown-outcome contract
                    // for all other staging errors; only patches have the
                    // stricter source/identity preflight guarantee.
                    if ($preserveOriginalOwner && ! $publicationAttempted && $exception instanceof SshTargetConnectionException) {
                        throw new SshTargetConnectionException($exception->reason, [
                            ...$diagnostics,
                            'failure_stage' => 'prepublication',
                            'publication_attempted' => false,
                            'temporary_cleanup_confirmed' => $cleanupConfirmed,
                            'effect_unconfirmed' => false,
                        ]);
                    }

                    return [
                        ...$this->context($ip, $config, $path, $routeMode),
                        'status' => 'outcome_unknown',
                        'complete' => false,
                        'possible_remote_effect' => $preserveOriginalOwner ? $publicationAttempted : true,
                        'publication_attempted' => $publicationAttempted,
                        'temporary_cleanup_confirmed' => $cleanupConfirmed,
                        // Private in-process evidence. Public MCP output MUST
                        // strip it before serialization; ActivityRecorder then
                        // persists only selectively redacted, bounded values.
                        '__diagnostic_context' => [
                            ...$diagnostics,
                            'publication_attempted' => $publicationAttempted,
                            'temporary_cleanup_confirmed' => $cleanupConfirmed,
                        ],
                    ];
                } finally {
                    $this->admission->releaseReplacement($publicationLease);
                }

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'complete' => true,
                    'bytes_written' => strlen($data),
                    'submitted_sha256' => hash('sha256', $data),
                    'integrity_check' => 'remote_readback_sha256',
                    'published_mode' => sprintf('%04o', $publicationMode),
                    'atomic_publish' => true,
                    'publish_method' => $overwrite ? 'posix_replace' : 'exclusive_hardlink',
                    'overwrote' => $overwrite,
                ];
            }, expectedTargetBinding: $expectedTargetBinding, expectedCredentialDispatch: $expectedCredentialDispatch,
            admitRemoteEffect: $admitRemoteEffect, additionalPermissions: $expectedPatchSource === null ? [] : [GatewayPermission::SshFileRead],
            rate: $rate);
    }

    /** @param Closure(SFTP,string,SshTargetConfig,Closure():void,string,int):array<string,mixed> $operation
     * @param  list<GatewayPermission>  $additionalPermissions
     * @return array<string,mixed>
     */
    private function operate(
        User $user, Target $target, GatewayPermission $permission,
        Closure $operation, ?int $deadlineNs = null, ?string $expectedTargetBinding = null,
        ?string $expectedCredentialDispatch = null, ?string $expectedExecution = null,
        ?Closure $admitRemoteEffect = null, array $additionalPermissions = [],
        ?SshLogicalOperation $rate = null,
    ): array {
        // This is an end-to-end budget, including admission and credential
        // lookups, not a fresh timeout for each SFTP packet or path operation.
        // Inline callers retain their established overall budget; stream
        // callers supply their own. Neither gains a new per-response limit.
        $deadlineNs ??= hrtime(true) + 55_000_000_000;
        $this->ensureFileDeadline($deadlineNs);
        if ($target->connector_type !== 'ssh_direct') {
            throw new SshTargetConnectionException('unsupported_connector');
        }

        $context = $this->operationAdmission->capture($user);
        $permissions = [$permission, ...$additionalPermissions];
        if (in_array(false, $this->access->allowsTargetPermissions($user, $target, $permissions), true)) {
            throw new SshTargetConnectionException('target_not_found');
        }

        $dispatch = function () use (
            $context, $user, $target, $operation, $deadlineNs, $expectedTargetBinding, $expectedCredentialDispatch, $expectedExecution, $admitRemoteEffect, $permissions,
        ): array {
            $this->ensureFileDeadline($deadlineNs);
            $fresh = Target::query()->whereKey($target->getKey())->first();
            if ($fresh instanceof Target && $fresh->operations_paused) {
                throw new SshTargetConnectionException('target_paused');
            }
            // Internal streamed callers do not pass through the public MCP
            // dispatcher. Denied/revoked principals must be rejected BEFORE
            // opening SSH credentials or contacting a remote Target.
            if (! $fresh instanceof Target || $fresh->connector_type !== 'ssh_direct'
                || $fresh->getAttribute('connection_state') !== TargetConnectionState::Connected
                || ! hash_equals((string) $target->target_id, (string) $fresh->target_id)) {
                throw new SshTargetConnectionException('target_not_found');
            }
            $grants = $this->operationAdmission->permissions($context, $user, $fresh, $permissions);
            if ($grants === [] || in_array(false, $grants, true)) {
                throw new SshTargetConnectionException('target_not_found');
            }

            $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->first();
            $credential = TargetCredential::query()->targetOwned()
                ->where('target_record_id', $target->getKey())
                ->where('connector_type', 'ssh_direct')
                ->where('purpose', SshTargetVault::PURPOSE)->first();
            if (! $config instanceof SshTargetConfig || ! $credential instanceof TargetCredential) {
                throw new SshTargetConnectionException('credential_unavailable');
            }
            if (($expectedTargetBinding !== null
                && ! hash_equals($expectedTargetBinding, SshTargetBinding::hash($fresh, $config)))
                || ($expectedCredentialDispatch !== null
                    && ! hash_equals($expectedCredentialDispatch, $credential->dispatchFingerprint()))
                || ($expectedExecution !== null
                    && ! hash_equals($expectedExecution, SshTargetBinding::executionFingerprint($fresh, $config, $credential)))) {
                throw new SshTargetConnectionException('target_changed');
            }

            try {
                $material = $this->vault->open($fresh, $config, $credential);
                $pin = SshHostKeyPin::fromLine($config->pinned_host_key);
            } catch (Throwable) {
                throw new SshTargetConnectionException('credential_unavailable');
            }

            $guard = $this->executionAdmission->guard($context, $user, $fresh, $permissions, $config, $credential);
            if ($admitRemoteEffect !== null) {
                $nativeGuard = $guard;
                $guard = static function () use ($nativeGuard, $admitRemoteEffect): void {
                    if (! $admitRemoteEffect($nativeGuard, 'file')) {
                        throw new SshTargetConnectionException('job_attempt_retired');
                    }
                };
            }
            $route = $this->reverseRoutes->forTarget($fresh);
            $relay = $this->relayRoutes->sshRouteForTarget($fresh);
            $this->ensureFileDeadline($deadlineNs);

            return $this->transport->withAuthenticatedSftpSession(
                $config->endpoint(), $pin, $config->auth_method,
                $material['secret'], $material['passphrase'],
                function (SFTP $sftp, string $ip) use (
                    $guard, $config, $operation, $deadlineNs, $fresh,
                ): array {
                    $guard();
                    $this->ensureFileDeadline($deadlineNs);
                    if (! $sftp instanceof SshSubsystemOnlySftp) {
                        throw new SshTargetConnectionException('sftp_unavailable');
                    }

                    $sftp->useRemainingTransferTimeout();

                    return $sftp->withTransferDeadline(
                        $deadlineNs, fn (): array => $operation($sftp, $ip, $config, $guard, $fresh->transportKind(), $deadlineNs),
                    );
                },
                $deadlineNs,
                $route, $relay, $guard,
            );
        };

        // Compound operations explicitly reuse their invocation-local
        // rate reservation. All native validation and guards still run.
        return $this->admission->run((string) $target->getKey(), $dispatch, $deadlineNs, $rate, (string) $user->getKey());
    }

    /**
     * Fresh metadata under the replacement fence. A content-only patch must
     * preserve its original owner/group AND complete mode, not restore stale
     * bits after a competing writer changed them. Ordinary replacements use
     * the current destination's established 0777 permission contract.
     * Neither this observation nor POSIX rename is remote CAS.
     *
     * @param  array<string,mixed>|null  $originalPatch
     */
    private function replacementMode(SFTP $sftp, string $path, ?int $expectedSize, ?int $expectedMtime, ?array $originalPatch = null): int
    {
        $latest = $sftp->lstat($path);
        if (($latest['type'] ?? null) !== FileType::REGULAR) {
            throw new SshTargetConnectionException('unsupported_file_type');
        }
        $this->requireVersion($latest, $expectedSize, $expectedMtime);
        if (! is_int($latest['mode'] ?? null)) {
            throw new SshTargetConnectionException('file_unavailable');
        }
        if ($originalPatch !== null && (! $this->samePublishedIdentity($originalPatch, $latest, $sftp->getNegotiatedVersion())
            || ! self::publicationModeMatches($latest, $originalPatch['mode'] & 07777, true))) {
            throw new SshTargetConnectionException('source_changed');
        }

        return $latest['mode'] & ($originalPatch === null ? 0777 : 07777);
    }

    /**
     * The SFTP principal creating the payload must own its 0700 staging dir.
     * Numeric UID for SFTP v3; exact nonempty owner identity for v4+.
     *
     * @param  array<string,mixed>  $directory
     * @param  array<string,mixed>  $candidate
     */
    private function sameSftpOwner(array $directory, array $candidate, int $version): bool
    {
        if ($version <= 3) {
            return isset($directory['uid'], $candidate['uid'])
                && is_int($directory['uid']) && is_int($candidate['uid'])
                && $directory['uid'] === $candidate['uid'];
        }

        return isset($directory['owner'], $candidate['owner'])
            && is_string($directory['owner']) && is_string($candidate['owner'])
            && $directory['owner'] !== ''
            && hash_equals($directory['owner'], $candidate['owner']);
    }

    /** @param array<string,mixed> $attributes */
    private static function publicationModeMatches(array $attributes, int $mode, bool $preserveAllBits): bool
    {
        return is_int($attributes['mode'] ?? null)
            && ($attributes['mode'] & ($preserveAllBits ? 07777 : 0777)) === $mode;
    }

    /**
     * SFTP v3 exposes numeric uid/gid; v4+ reports owner/group identities.
     * Unavailable/mismatched identity cannot certify owner preservation.
     *
     * @param  array<string,mixed>  $original
     * @param  array<string,mixed>  $candidate
     */
    private function samePublishedIdentity(array $original, array $candidate, int $version): bool
    {
        if ($version <= 3) {
            return isset($original['uid'], $original['gid'], $candidate['uid'], $candidate['gid'])
                && is_int($original['uid']) && is_int($original['gid'])
                && $original['uid'] === $candidate['uid']
                && $original['gid'] === $candidate['gid'];
        }

        return isset($original['owner'], $original['group'], $candidate['owner'], $candidate['group'])
            && is_string($original['owner']) && $original['owner'] !== ''
            && is_string($original['group']) && $original['group'] !== ''
            && hash_equals($original['owner'], (string) $candidate['owner'])
            && hash_equals($original['group'], (string) $candidate['group']);
    }

    private function ensureFileDeadline(int $deadlineNs): void
    {
        if (hrtime(true) >= $deadlineNs) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }
    }

    private function validatePath(string $path): void
    {
        if (! SshNativePath::valid($path)) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }

    private function validatePrecondition(?int $size, ?int $mtime): void
    {
        if (($size === null) !== ($mtime === null) || ($size !== null && $size < 0)
            || ($mtime !== null && $mtime < 0)) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }

    /**
     * A native missing path is the only create-only admission case. Overwrite
     * of an absent expected destination is a source change, but an observed
     * permission/transport error must retain its original native identity.
     */
    private function writePreflightFailure(
        FileSystemException $exception, bool $overwrite,
    ): ?SshTargetConnectionException {
        $observed = $this->observedSftpFailure($exception);
        if (! in_array($exception->getCode(), [2, 10], true)) {
            return $observed;
        }

        return $overwrite
            ? new SshTargetConnectionException('source_changed', $observed->diagnostics)
            : null;
    }

    /**
     * Preserve native staging-provider causes through selective redaction.
     * Effect certainty is decided separately from the failure's publication
     * phase; no unknown provider cause is invented as a specific SFTP status.
     *
     * @return array<string,mixed>
     */
    private function writeStagingDiagnostics(Throwable $exception): array
    {
        if ($exception instanceof FileSystemException) {
            $details = $this->observedSftpFailure($exception)->diagnostics;
        } elseif ($exception instanceof SshTargetConnectionException) {
            $details = $exception->diagnostics;
            if ($details === []) {
                $details = [
                    'provider_cause_unknown' => true,
                    'gateway_error_message' => 'SFTP write failed during staging: '.$exception->reason,
                ];
            }
            $details['provider_error_code'] = $exception->reason;
        } else {
            $details = $this->unexpectedSftpFailure($exception)->diagnostics;
        }

        return OperationDiagnostics::safeContext([
            'failure_origin' => 'unknown',
            'failure_stage' => 'operation',
            'effect_unconfirmed' => true,
            'retry_safe' => false,
            ...$details,
        ]);
    }

    /**
     * Retain native error evidence only where the SFTP library exposed it.
     * ActivityRecorder selectively redacts the message before persistence.
     */
    private function observedSftpFailure(FileSystemException $exception): SshTargetConnectionException
    {
        return new SshTargetConnectionException('file_unavailable', [
            'failure_origin' => 'unknown',
            'failure_stage' => 'operation',
            'exception_class' => $exception::class,
            'source_error_code' => $exception->getCode(),
            'source_error_message' => $exception->getMessage(),
        ]);
    }

    /** Do not expose generic PHP exception text as an assumed provider error. */
    private function unexpectedSftpFailure(Throwable $exception): SshTargetConnectionException
    {
        return new SshTargetConnectionException('file_unavailable', [
            'failure_origin' => 'unknown',
            'failure_stage' => 'operation',
            'provider_cause_unknown' => true,
            'exception_class' => $exception::class,
            'gateway_error_message' => 'SFTP operation raised an exception without verified provider details.',
        ]);
    }

    /** @return array{size:int,mtime:int} */
    private function stableRegularFile(SFTP $sftp, string $path): array
    {
        $attributes = $sftp->stat($path);
        if (($attributes['type'] ?? null) !== FileType::REGULAR) {
            throw new SshTargetConnectionException('unsupported_file_type');
        }
        if (! isset($attributes['size'], $attributes['mtime'])
            || ! is_int($attributes['size']) || $attributes['size'] < 0 || ! is_int($attributes['mtime'])) {
            throw new SshTargetConnectionException('file_unavailable');
        }

        return ['size' => $attributes['size'], 'mtime' => $attributes['mtime']];
    }

    /** @param array<string,mixed> $attributes */
    private function requireVersion(array $attributes, ?int $expectedSize, ?int $expectedMtime): void
    {
        if ($expectedSize !== null && (
            ($attributes['size'] ?? null) !== $expectedSize
            || ($attributes['mtime'] ?? null) !== $expectedMtime
        )) {
            throw new SshTargetConnectionException('source_changed');
        }
    }

    /** @param array<string,mixed> $attributes
     * @return array<string,mixed>
     */
    private function safeAttributes(array $attributes): array
    {
        $type = match ($attributes['type'] ?? null) {
            FileType::REGULAR => 'file',
            FileType::DIRECTORY => 'directory',
            FileType::SYMLINK => 'symlink',
            default => 'other',
        };

        return [
            'type' => $type,
            'size' => isset($attributes['size']) && is_int($attributes['size']) ? $attributes['size'] : null,
            'mtime' => isset($attributes['mtime']) && is_int($attributes['mtime']) ? $attributes['mtime'] : null,
            'mode' => isset($attributes['mode']) && is_int($attributes['mode'])
                ? sprintf('%04o', $attributes['mode'] & 07777) : null,
            'uid' => isset($attributes['uid']) && is_int($attributes['uid']) ? $attributes['uid'] : null,
            'gid' => isset($attributes['gid']) && is_int($attributes['gid']) ? $attributes['gid'] : null,
            'owner' => isset($attributes['owner']) && is_string($attributes['owner']) ? $attributes['owner'] : null,
            'group' => isset($attributes['group']) && is_string($attributes['group']) ? $attributes['group'] : null,
        ];
    }

    /** @return array<string,mixed> */
    private function context(string $ip, SshTargetConfig $config, string $path, string $routeMode): array
    {
        return [
            'connected_ip' => $routeMode !== 'direct' ? null : $ip,
            'route_mode' => $routeMode,
            'registered_host' => $config->host,
            'port' => $config->port,
            'username' => $config->username,
            'path' => $path,
        ];
    }
}
