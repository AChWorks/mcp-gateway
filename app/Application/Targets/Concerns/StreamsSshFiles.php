<?php

namespace App\Application\Targets\Concerns;

use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\SshDirect\SshLogicalOperation;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Models\User;
use Closure;
use phpseclib4\Exception\FileSystemException;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SFTP\FileType;
use Throwable;

/**
 * Internal SFTP byte-stream primitives. No public binary ingress/egress API.
 * Caller-owned local streams must remain private until integrity is verified.
 */
trait StreamsSshFiles
{
    private const MAX_SFTP_UPLOAD_BLOCK = 65536;

    /**
     * Read into a caller-owned private sink; discard that sink on any failure.
     *
     * @param  resource  $sink
     * @return array<string, mixed>
     */
    public function downloadToStream(
        User $user, Target $target, string $path, mixed $sink, int $maxBytes, int $maxSeconds,
        ?string $expectedSha256 = null, ?int $expectedSize = null, ?int $expectedMtime = null,
    ): array {
        $this->validatePath($path);
        $this->validateStream($sink);
        $this->validateTransferLimit($maxBytes);
        $this->validateStreamDeadline($maxSeconds);
        $deadline = hrtime(true) + $maxSeconds * 1_000_000_000;
        $this->validatePrecondition($expectedSize, $expectedMtime);
        $this->validateSha256($expectedSha256);

        return $this->operate($user, $target, GatewayPermission::SshFileRead,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $_assertWriteAuthority, string $routeMode) use (
                $path, $sink, $maxBytes, $deadline, $expectedSha256, $expectedSize, $expectedMtime,
            ): array {
                $sftp->disableStatCache();
                try {
                    $this->ensureStreamDeadline($deadline);
                    $before = $this->stableRegularFile($sftp, $path);
                    $this->requireVersion($before, $expectedSize, $expectedMtime);
                    // The pinned SFTP SDK encodes offsets via floating-point division.
                    // A configured budget cannot extend its exact offset representation.
                    if ($before['size'] > min($maxBytes, self::MAX_EXACT_OFFSET)) {
                        throw new SshTargetConnectionException('file_too_large');
                    }

                    $digest = hash_init('sha256');
                    $received = 0;
                    if ($before['size'] > 0) {
                        $sftp->get($path, static function (string $bytes) use (
                            $sink, &$received, $digest, $before, $maxBytes, $deadline,
                        ): void {
                            if (hrtime(true) > $deadline) {
                                throw new SshTargetConnectionException('transfer_timed_out');
                            }
                            $length = strlen($bytes);
                            if ($length > $before['size'] - $received || $length > $maxBytes - $received) {
                                throw new SshTargetConnectionException('source_changed');
                            }
                            $offset = 0;
                            while ($offset < $length) {
                                $written = fwrite($sink, substr($bytes, $offset));
                                if (! is_int($written) || $written < 1) {
                                    throw new SshTargetConnectionException('output_unavailable');
                                }
                                $offset += $written;
                            }
                            hash_update($digest, $bytes);
                            $received += $length;
                        }, 0, $before['size']);
                    }
                    if ($received !== $before['size']) {
                        throw new SshTargetConnectionException('source_changed');
                    }
                    $this->ensureStreamDeadline($deadline);
                    $after = $this->stableRegularFile($sftp, $path);
                    $this->requireVersion($after, $before['size'], $before['mtime']);
                    $sha256 = hash_final($digest);
                    if ($expectedSha256 !== null && ! hash_equals($expectedSha256, $sha256)) {
                        throw new SshTargetConnectionException('source_changed');
                    }
                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (Throwable) {
                    throw new SshTargetConnectionException('file_unavailable');
                }

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'complete' => true,
                    'bytes_read' => $received,
                    'size' => $before['size'],
                    'mtime' => $before['mtime'],
                    'sha256' => $sha256,
                    'source_check' => $expectedSha256 === null
                        ? 'size_mtime_best_effort' : 'size_mtime_and_sha256',
                ];
            }, $deadline);
    }

    /**
     * Upload a known-size byte stream into an ALREADY PROVISIONED private
     * SFTP directory with mode 0700, on the same filesystem as the target.
     * Do not create a private directory via SFTP::mkdir(): phpseclib 4.0.2
     * first creates it using ambient permissions, then chmods it, which
     * permits a confidentiality window.
     *
     * Overwrite is an explicit last-writer-wins atomic replacement, not
     * compare-and-swap. Optional size/mtime checks are only best effort.
     *
     * @param  resource  $source
     * @param  list<GatewayPermission>  $additionalPermissions
     * @param  (Closure(SFTP, Closure():void):void)|null  $verifyStaging
     * @return array<string, mixed>
     */
    public function uploadFromStream(
        User $user, Target $target, string $path, mixed $source, int $expectedBytes,
        string $expectedSha256, int $maxBytes, int $maxSeconds, string $privateStagingDir,
        bool $overwrite = false, ?int $expectedSize = null, ?int $expectedMtime = null,
        ?string $expectedTargetBinding = null, ?int $overallDeadlineNs = null,
        ?string $expectedCredentialDispatch = null, ?string $expectedExecution = null,
        ?Closure $admitRemoteEffect = null, array $additionalPermissions = [], ?Closure $verifyStaging = null,
        ?SshLogicalOperation $rate = null,
    ): array {
        $this->validatePath($path);
        $this->validatePath($privateStagingDir);
        $this->validateStream($source);
        $this->validateTransferLimit($maxBytes);
        $this->validateStreamDeadline($maxSeconds);
        // Whole-file ingress may already have consumed some of its one
        // operation-wide deadline. Never restart that budget at SFTP setup.
        $deadline = min(hrtime(true) + $maxSeconds * 1_000_000_000, $overallDeadlineNs ?? PHP_INT_MAX);
        $this->validateSha256($expectedSha256);
        $this->validatePrecondition($expectedSize, $expectedMtime);
        if (! $overwrite && $expectedSize !== null) {
            throw new SshTargetConnectionException('invalid_input');
        }
        if ($path === '/' || str_ends_with($path, '/') || $expectedBytes < 0
            || $expectedBytes > min($maxBytes, self::MAX_EXACT_OFFSET) || $privateStagingDir === '/'
            || str_ends_with($privateStagingDir, '/') || $path === $privateStagingDir) {
            throw new SshTargetConnectionException('invalid_input');
        }

        return $this->operate($user, $target, GatewayPermission::SshFileWrite,
            function (SFTP $sftp, string $ip, SshTargetConfig $config, Closure $assertWriteAuthority, string $routeMode) use (
                $target, $path, $source, $expectedBytes, $expectedSha256, $deadline, $privateStagingDir,
                $overwrite, $expectedSize, $expectedMtime, $admitRemoteEffect, $additionalPermissions, $verifyStaging,
            ): array {
                $sftp->disableStatCache();
                try {
                    $this->ensureStreamDeadline($deadline);
                    $verifyStaging?->__invoke($sftp, $assertWriteAuthority);
                    $directory = $sftp->lstat($privateStagingDir);
                    // Existing 0700 and authenticated-principal ownership
                    // together protect the temporary bytes from first write.
                    // Ownership is checked against a zero-byte probe below.
                    if (($directory['type'] ?? null) !== FileType::DIRECTORY
                        || ! isset($directory['mode'])
                        || ($directory['mode'] & 0777) !== 0700) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }

                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (Throwable) {
                    // Missing/denied staging is NEVER equivalent to a
                    // non-existing destination. Refuse before any mutation.
                    throw new SshTargetConnectionException('staging_not_private');
                }

                try {
                    $existing = $sftp->lstat($path);
                    if (! $overwrite) {
                        throw new SshTargetConnectionException('file_exists');
                    }
                    if (($existing['type'] ?? null) !== FileType::REGULAR) {
                        throw new SshTargetConnectionException('unsupported_file_type');
                    }
                    $this->requireVersion($existing, $expectedSize, $expectedMtime);
                    // Preserve permissions on the file being replaced.
                    if (! isset($existing['mode']) || ! is_int($existing['mode'])) {
                        throw new SshTargetConnectionException('file_unavailable');
                    }
                    $publishedMode = $existing['mode'] & 0777;
                } catch (SshTargetConnectionException $exception) {
                    throw $exception;
                } catch (FileSystemException $exception) {
                    if ($overwrite) {
                        throw new SshTargetConnectionException('source_changed');
                    }
                    if (! in_array($exception->getCode(), [2, 10], true)) {
                        throw new SshTargetConnectionException('file_unavailable');
                    }
                    $publishedMode = 0600;
                } catch (Throwable) {
                    throw new SshTargetConnectionException('file_unavailable');
                }

                $temporary = $privateStagingDir.'/.gateway-stream-'.bin2hex(random_bytes(16)).'.tmp';
                $submittedBytes = 0;
                $submittedDigest = hash_init('sha256');
                $publicationLease = null;
                $publicationAttempted = false;

                try {
                    // CREATE a zero-byte candidate before accepting secrets.
                    // A root/privileged Target could otherwise write into a
                    // foreign-owned 0700 directory and expose the upload to
                    // its owner until a later chmod. Compare the new inode's
                    // owner to that of the directory and chmod to 0600
                    // BEFORE the first nonzero payload byte is dispatched.
                    $this->ensureStreamDeadline($deadline);
                    $assertWriteAuthority();
                    $sftp->put($temporary, '', SFTP::SOURCE_STRING, 0);
                    $sftp->clearStatCache();
                    $zero = $sftp->lstat($temporary);
                    if (($zero['type'] ?? null) !== FileType::REGULAR
                        || ($zero['size'] ?? null) !== 0
                        || ! $this->sameSftpOwner($directory, $zero, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('staging_not_private');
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

                    // Deliberately submit at most 64 KiB to each SFTP::put.
                    // The locked library otherwise buffers up to 1024
                    // outstanding WRITE STATUS replies before checking the
                    // application callback deadline again.
                    do {
                        $this->ensureStreamDeadline($deadline);
                        $remaining = $expectedBytes - $submittedBytes;
                        $next = $remaining > 0
                            ? fread($source, min(self::MAX_SFTP_UPLOAD_BLOCK, $remaining))
                            : '';
                        if (! is_string($next) || ($next === '' && $expectedBytes !== 0)) {
                            throw new SshTargetConnectionException('input_unavailable');
                        }

                        $assertWriteAuthority();
                        $sftp->put($temporary, $next, SFTP::SOURCE_STRING, $submittedBytes);
                        $submittedBytes += strlen($next);
                        hash_update($submittedDigest, $next);
                    } while ($submittedBytes < $expectedBytes);

                    $this->ensureStreamDeadline($deadline);
                    $extra = fread($source, 1);
                    if ($extra !== '' || $submittedBytes !== $expectedBytes
                        || ! hash_equals($expectedSha256, hash_final($submittedDigest))) {
                        throw new SshTargetConnectionException('input_changed');
                    }

                    $sftp->clearStatCache();
                    $attributes = $sftp->lstat($temporary);
                    if (($attributes['type'] ?? null) !== FileType::REGULAR
                        || ($attributes['size'] ?? null) !== $expectedBytes
                        || ! isset($attributes['mode'])
                        || ($attributes['mode'] & 0777) !== 0600
                        || ! $this->sameSftpOwner($directory, $attributes, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('write_incomplete');
                    }

                    $verifiedBytes = 0;
                    $verifiedDigest = hash_init('sha256');
                    if ($expectedBytes > 0) {
                        $sftp->get($temporary, static function (string $bytes) use (
                            &$verifiedBytes, $verifiedDigest, $expectedBytes, $deadline,
                        ): void {
                            if (hrtime(true) > $deadline) {
                                throw new SshTargetConnectionException('transfer_timed_out');
                            }
                            $verifiedBytes += strlen($bytes);
                            if ($verifiedBytes > $expectedBytes) {
                                throw new SshTargetConnectionException('write_unverified');
                            }
                            hash_update($verifiedDigest, $bytes);
                        }, 0, $expectedBytes);
                    }
                    if ($verifiedBytes !== $expectedBytes
                        || ! hash_equals($expectedSha256, hash_final($verifiedDigest))) {
                        throw new SshTargetConnectionException('write_unverified');
                    }

                    // Private staging and full byte verification are independent.
                    // Refresh destination metadata only once the publication
                    // fence is acquired, using the same original deadline.
                    if ($overwrite) {
                        $publicationLease = $this->admission->acquireReplacement((string) $target->getKey(), $deadline);
                        $publishedMode = $this->replacementMode($sftp, $path, $expectedSize, $expectedMtime);
                    }

                    // Data is fully verified. Restore the intended final
                    // permissions only while still inside the 0700 directory.
                    // Create-only stays 0600; replacing a file preserves its
                    // prior permissions instead of unexpectedly revoking access.
                    $this->ensureStreamDeadline($deadline);
                    if ($publishedMode !== 0600) {
                        $sftp->chmod($temporary, $publishedMode);
                    }
                    $sftp->clearStatCache();
                    $stageNow = $sftp->lstat($privateStagingDir);
                    $restricted = $sftp->lstat($temporary);
                    if (($stageNow['type'] ?? null) !== FileType::DIRECTORY
                        || (($stageNow['mode'] ?? 0) & 0777) !== 0700
                        || ! $this->sameSftpOwner($directory, $stageNow, $sftp->getNegotiatedVersion())
                        || ($restricted['type'] ?? null) !== FileType::REGULAR
                        || ($restricted['size'] ?? null) !== $expectedBytes
                        || ! isset($restricted['mode'])
                        || ($restricted['mode'] & 0777) !== $publishedMode
                        || ! $this->sameSftpOwner($directory, $restricted, $sftp->getNegotiatedVersion())) {
                        throw new SshTargetConnectionException('staging_not_private');
                    }

                    $this->ensureStreamDeadline($deadline);
                    $verifyStaging?->__invoke($sftp, $assertWriteAuthority);
                    if (! $overwrite) {
                        // Current permission, Target Pause and channel must
                        // all remain valid at the actual publication boundary.
                        $assertWriteAuthority();
                        $publicationAttempted = true;
                        $sftp->hardlink($temporary, $path);
                    } else {
                        // Optional version checks are best-effort only. This
                        // atomic POSIX replacement is NOT compare-and-swap.
                        if ($this->replacementMode($sftp, $path, $expectedSize, $expectedMtime) !== $publishedMode) {
                            throw new SshTargetConnectionException('source_changed');
                        }
                        $this->admission->confirmReplacement($publicationLease);
                        $assertWriteAuthority();
                        $publicationAttempted = true;
                        $sftp->posix_rename($temporary, $path);
                    }

                    $sftp->clearStatCache();
                    $published = $sftp->lstat($path);
                    if (($published['type'] ?? null) !== FileType::REGULAR
                        || ($published['size'] ?? null) !== $expectedBytes
                        || ! isset($published['mode'])
                        || ($published['mode'] & 0777) !== $publishedMode) {
                        throw new SshTargetConnectionException('write_unverified');
                    }
                    if (! $overwrite) {
                        $sftp->delete($temporary, false);
                    }
                } catch (Throwable $exception) {
                    $cleanup = false;
                    try {
                        $sftp->delete($temporary, false);
                        $cleanup = true;
                    } catch (Throwable) {
                        // Remote temp effects remain unknown on disconnect.
                    }

                    $diagnostics = [];
                    if ($overwrite || $admitRemoteEffect !== null || $additionalPermissions !== []) {
                        try {
                            $diagnostics = $this->writeStagingDiagnostics($exception);
                        } catch (Throwable) {
                            // Diagnostics must never reclassify an uncertain effect.
                            $diagnostics = [
                                'failure_origin' => 'unknown',
                                'failure_stage' => 'operation',
                                'provider_cause_unknown' => true,
                                'effect_unconfirmed' => true,
                                'retry_safe' => false,
                            ];
                        }
                        $diagnostics['publication_attempted'] = $publicationAttempted;
                        $diagnostics['temporary_cleanup_confirmed'] = $cleanup;
                    }

                    return [
                        ...$this->context($ip, $config, $path, $routeMode),
                        'status' => 'outcome_unknown',
                        'complete' => false,
                        'possible_remote_effect' => true,
                        'temporary_cleanup_confirmed' => $cleanup,
                        // In-process evidence for Activity or compound callers,
                        // never a new public whole-file result field.
                        ...($diagnostics === [] ? [] : ['__diagnostic_context' => $diagnostics]),
                    ];
                } finally {
                    $this->admission->releaseReplacement($publicationLease);
                }

                return [
                    ...$this->context($ip, $config, $path, $routeMode),
                    'status' => 'completed',
                    'complete' => true,
                    'bytes_written' => $expectedBytes,
                    'sha256' => $expectedSha256,
                    'integrity_check' => 'remote_readback_sha256',
                    'atomic_publish' => true,
                    'publish_method' => $overwrite ? 'posix_replace' : 'exclusive_hardlink',
                    'overwrote' => $overwrite,
                    'published_mode' => sprintf('%04o', $publishedMode),
                ];
            }, $deadline, expectedTargetBinding: $expectedTargetBinding, expectedCredentialDispatch: $expectedCredentialDispatch, expectedExecution: $expectedExecution, admitRemoteEffect: $admitRemoteEffect, additionalPermissions: $additionalPermissions, rate: $rate);
    }

    private function validateTransferLimit(int $maxBytes): void
    {
        if ($maxBytes < 1) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }

    private function validateStreamDeadline(int $maxSeconds): void
    {
        if ($maxSeconds < 1 || $maxSeconds > 3600) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }

    private function ensureStreamDeadline(int $deadline): void
    {
        if (hrtime(true) > $deadline) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }
    }

    private function validateStream(mixed $stream): void
    {
        if (! is_resource($stream) || get_resource_type($stream) !== 'stream') {
            throw new SshTargetConnectionException('invalid_input');
        }

        // Internal byte streams must be already staged regular local files
        // (including PHP's memory/temp wrappers). A socket, FIFO, HTTP body
        // or arbitrary stream wrapper may block indefinitely on fread/fwrite
        // and silently outlive the original operation deadline. The future public
        // data plane owns authenticated ingress, bounded staging and expiry.
        $info = stream_get_meta_data($stream);
        $stat = @fstat($stream);
        // PHPStan's stream metadata stub declares wrapper_type unconditionally,
        // but real generic_socket resources omit it on supported PHP versions.
        $wrapper = $info['wrapper_type'] ?? null; // @phpstan-ignore nullCoalesce.offset
        $localFile = $wrapper === 'plainfile' && $info['stream_type'] === 'STDIO';
        $phpTemp = $wrapper === 'PHP' && in_array($info['stream_type'], ['TEMP', 'MEMORY'], true);
        if (! is_array($stat) || ($stat['mode'] & 0170000) !== 0100000
            || $info['seekable'] !== true || (! $localFile && ! $phpTemp)) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }

    private function validateSha256(?string $sha256): void
    {
        if ($sha256 !== null && preg_match('/^[a-f0-9]{64}$/D', $sha256) !== 1) {
            throw new SshTargetConnectionException('invalid_input');
        }
    }
}
