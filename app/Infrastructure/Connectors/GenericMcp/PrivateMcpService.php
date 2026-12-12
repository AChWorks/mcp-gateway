<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Infrastructure\Http\RegisteredEndpointQuery;
use InvalidArgumentException;

/**
 * Exact service enrollment, never a request-selected command, socket or URL.
 * The SSH parent owns network/OS identity; this value owns the service address
 * or literal launcher. No credential or independent Gateway route lives here.
 */
final readonly class PrivateMcpService
{
    /** @param list<string> $arguments */
    private function __construct(
        public string $transport,
        public ?string $subsystem,
        public ?string $executable,
        public array $arguments,
        public ?string $workingDirectory,
        public ?string $endpoint,
        public ?string $remoteSocket,
    ) {}

    public static function subsystem(string $name): self
    {
        // SSH subsystem is a single protocol string, not a shell expression.
        self::text($name);
        if (str_starts_with($name, '-') || preg_match('/[\x00-\x20\x7f]/', $name) === 1) {
            throw new InvalidArgumentException('Invalid SSH subsystem name.');
        }

        return new self('ssh_subsystem', $name, null, [], null, null, null);
    }

    /** @param array<mixed> $arguments */
    public static function stdio(string $executable, array $arguments, ?string $cwd): self
    {
        self::text($executable);
        if (str_starts_with($executable, '-') || ! array_is_list($arguments)) {
            throw new InvalidArgumentException('Invalid literal SSH launcher.');
        }
        foreach ($arguments as $argument) {
            if (! is_string($argument)) {
                throw new InvalidArgumentException('Launcher arguments must be strings.');
            }
            self::text($argument, true);
        }
        if ($cwd !== null) {
            self::text($cwd);
        }

        return new self('ssh_stdio', null, $executable, $arguments, $cwd, null, null);
    }

    public static function http(string $endpoint, ?string $remoteSocket): self
    {
        self::text($endpoint);
        $parts = parse_url($endpoint);
        if (! is_array($parts) || ! in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
            || (isset($parts['query']) && ! RegisteredEndpointQuery::valid($parts['query']))
            || preg_match('/[\x00-\x20\x7f]/', $endpoint) === 1) {
            throw new InvalidArgumentException('Enter the complete HTTP(S) MCP endpoint without credentials or fragment.');
        }
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        $numeric = @inet_pton($host);
        if ($numeric === false && preg_match('/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/D', $host) !== 1) {
            throw new InvalidArgumentException('Invalid private MCP endpoint host.');
        }
        $port = $parts['port'] ?? null;
        if ($port !== null && $port < 1) {
            throw new InvalidArgumentException('Invalid private MCP endpoint port.');
        }
        $path = (string) ($parts['path'] ?? '');
        $decoded = rawurldecode($path);
        if (($path !== '' && ! str_starts_with($path, '/')) || str_contains($decoded, '\\')
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $decoded) === 1
            || preg_match('/[\x00-\x1f\x7f]/', $decoded) === 1) {
            throw new InvalidArgumentException('Invalid private MCP endpoint path.');
        }

        if ($remoteSocket !== null) {
            self::text($remoteSocket);
            // OpenSSH streamlocal forwarding takes an absolute Unix path.
            // A colon/bracket would be interpreted as forward syntax, not a
            // socket name. Never reinterpret it as a different destination.
            if (! str_starts_with($remoteSocket, '/') || strpbrk($remoteSocket, ':[]') !== false
                || preg_match('/[\x00-\x1f\x7f]/', $remoteSocket) === 1) {
                throw new InvalidArgumentException('Enter an absolute Unix socket path supported by the SSH forwarding syntax.');
            }
        } elseif ($host !== 'localhost' && ($numeric === false
                || (strlen($numeric) === 4 ? ord($numeric[0]) !== 127 : $numeric !== inet_pton('::1')))) {
            throw new InvalidArgumentException('Private TCP MCP services must use the registered SSH host loopback interface.');
        }
        $authority = str_contains($host, ':') ? '['.$host.']' : $host;
        $url = strtolower($parts['scheme']).'://'.$authority.($port === null ? '' : ':'.$port).$path
            .(($parts['query'] ?? '') === '' ? '' : '?'.$parts['query']);

        return new self('ssh_http', null, null, [], null, $url, $remoteSocket);
    }

    /** @return array{transport:string,subsystem:?string,executable:?string,arguments:list<string>,working_directory:?string,endpoint:?string,remote_socket:?string} */
    public function toArray(): array
    {
        return [
            'transport' => $this->transport, 'subsystem' => $this->subsystem,
            'executable' => $this->executable, 'arguments' => $this->arguments,
            'working_directory' => $this->workingDirectory,
            'endpoint' => $this->endpoint, 'remote_socket' => $this->remoteSocket,
        ];
    }

    /** @param array<string,mixed> $data */
    public static function fromArray(array $data): self
    {
        return match ($data['transport'] ?? null) {
            'ssh_subsystem' => self::subsystem(self::string($data['subsystem'] ?? null)),
            'ssh_stdio' => self::stdio(self::string($data['executable'] ?? null),
                is_array($data['arguments'] ?? null) ? $data['arguments'] : throw new InvalidArgumentException('Invalid launcher arguments.'),
                self::optionalString($data['working_directory'] ?? null)),
            'ssh_http' => self::http(self::string($data['endpoint'] ?? null), self::optionalString($data['remote_socket'] ?? null)),
            default => throw new InvalidArgumentException('Unknown private MCP transport.'),
        };
    }

    /** POSIX-compatible login shell; quote each argv element, never execute user-supplied shell text. */
    public function launcher(): string
    {
        if ($this->transport !== 'ssh_stdio' || $this->executable === null) {
            throw new InvalidArgumentException('Not a native stdio launcher.');
        }
        $prefix = '';
        if ($this->workingDirectory !== null) {
            $cwd = $this->workingDirectory;
            if (str_starts_with($cwd, '-')) {
                $cwd = './'.$cwd;
            }
            $prefix = 'CDPATH= cd '.self::quote($cwd).' && ';
        }

        return $prefix.'exec '.implode(' ', array_map(self::quote(...), [$this->executable, ...$this->arguments]));
    }

    /** Remote half of a native OpenSSH local Unix-socket forward. */
    public function forwardingDestination(): string
    {
        if ($this->transport !== 'ssh_http' || $this->endpoint === null) {
            throw new InvalidArgumentException('Not a private HTTP service.');
        }
        if ($this->remoteSocket !== null) {
            return $this->remoteSocket;
        }
        $host = (string) parse_url($this->endpoint, PHP_URL_HOST);
        // Do not ask the remote server to resolve localhost or any name.
        if ($host === 'localhost') {
            $host = '127.0.0.1';
        }
        $port = parse_url($this->endpoint, PHP_URL_PORT) ?? (str_starts_with($this->endpoint, 'https:') ? 443 : 80);

        return $host.':'.$port;
    }

    private static function quote(string $argument): string
    {
        return "'".str_replace("'", "'\"'\"'", $argument)."'";
    }

    private static function text(string $value, bool $allowEmpty = false): void
    {
        if ((! $allowEmpty && $value === '') || str_contains($value, "\0") || ! mb_check_encoding($value, 'UTF-8')) {
            throw new InvalidArgumentException('Invalid service field.');
        }
    }

    private static function string(mixed $value): string
    {
        return is_string($value) ? $value : throw new InvalidArgumentException('Invalid service field.');
    }

    private static function optionalString(mixed $value): ?string
    {
        return $value === null ? null : self::string($value);
    }
}
