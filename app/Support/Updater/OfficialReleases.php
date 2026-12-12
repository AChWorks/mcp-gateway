<?php

declare(strict_types=1);

namespace App\Support\Updater;

/**
 * The numeric GitHub repository identity survives repository and owner renames.
 * Only immutable, published stable releases with their declared update window
 * and exact named assets are eligible; no request supplies a download URL.
 */
final class OfficialReleases
{
    private const API = 'https://api.github.com/repositories/1369676013';

    /** @param null|\Closure(string,string,resource|null):string $transport */
    public function __construct(private readonly ?\Closure $transport = null) {}

    /** @return array{latest:?string,compatible:?array<string,mixed>} */
    public function discover(string $installed): array
    {
        $releases = [];
        for ($page = 1; ; $page++) {
            $rows = $this->json('/releases?per_page=100&page='.$page);
            if (! array_is_list($rows)) {
                throw new UpdateFailure('GitHub returned an invalid release catalog.');
            }
            foreach ($rows as $row) {
                if (is_array($row) && ($version = self::stableVersion($row)) !== null) {
                    if (isset($releases[$version])) {
                        throw new UpdateFailure('The official release catalog contains duplicate versions.');
                    }
                    $releases[$version] = $row;
                }
            }
            if (count($rows) < 100) {
                break;
            }
        }

        uksort($releases, static fn (string $a, string $b): int => version_compare($b, $a));
        $latest = array_key_first($releases);
        foreach ($releases as $version => $row) {
            if (version_compare($version, $installed, '<=')) {
                break;
            }
            $pin = self::pin($row, $installed);
            if ($pin !== null) {
                return ['latest' => $latest, 'compatible' => $pin];
            }
        }

        return ['latest' => $latest, 'compatible' => null];
    }

    /**
     * @param  array<string,mixed>  $row
     * @return array<string,mixed>|null
     */
    public static function pin(array $row, string $installed): ?array
    {
        $version = self::stableVersion($row);
        if ($version === null || ! self::isStable($installed)
            || explode('.', $version)[0] !== explode('.', $installed)[0]
            || version_compare($version, $installed, '<=')
            || ($row['immutable'] ?? null) !== true
            || ! is_int($row['id'] ?? null) || $row['id'] < 1) {
            return null;
        }
        $body = $row['body'] ?? '';
        if (! is_string($body) || preg_match_all('/^<!-- gateway-update-baselines: ([0-9. ]+) -->\r?$/m', $body, $matches) !== 1) {
            return null;
        }
        $baselines = explode(' ', $matches[1][0]);
        if (count($baselines) > 3 || count(array_unique($baselines)) !== count($baselines)
            || ! in_array($installed, $baselines, true)) {
            return null;
        }
        foreach ($baselines as $baseline) {
            if (! self::isStable($baseline) || explode('.', $baseline)[0] !== explode('.', $version)[0]
                || version_compare($baseline, $version, '>=')) {
                return null;
            }
        }
        $name = 'mcp-gateway-update-v'.$version.'.zip';
        if (! is_array($row['assets'] ?? null)) {
            return null;
        }
        $assets = [];
        foreach ([$name, $name.'.sha256'] as $expected) {
            $matching = array_values(array_filter($row['assets'], static fn ($asset): bool => is_array($asset) && ($asset['name'] ?? null) === $expected));
            if (count($matching) !== 1) {
                return null;
            }
            $asset = $matching[0];
            if (($asset['state'] ?? null) !== 'uploaded' || ! is_int($asset['id'] ?? null) || $asset['id'] < 1
                || ! is_int($asset['size'] ?? null) || $asset['size'] < 1) {
                return null;
            }
            $assets[] = ['id' => $asset['id'], 'name' => $expected, 'size' => $asset['size']];
        }

        return [
            'id' => $row['id'], 'version' => $version, 'assets' => $assets,
            'baselines' => $baselines, 'notes' => trim(str_replace($matches[0][0], '', $body)),
        ];
    }

    /** @param array<string,mixed> $pin */
    public function confirm(array $pin, string $installed): void
    {
        $fresh = self::pin($this->json('/releases/'.(int) $pin['id']), $installed);
        if ($fresh === null || $fresh !== $pin) {
            throw new UpdateFailure('The selected official release no longer matches the approved update. Check for updates again.');
        }
    }

    /**
     * Download to private staging, then verify the existing named SHA256 sidecar.
     *
     * @param  array<string,mixed>  $pin
     */
    public function download(array $pin, string $directory): string
    {
        foreach ($pin['assets'] as $asset) {
            $path = $directory.'/'.$asset['name'];
            $handle = fopen($path, 'xb');
            if ($handle === false) {
                throw new UpdateFailure('Could not create the private release download.');
            }
            try {
                $this->request('/releases/assets/'.$asset['id'], 'application/octet-stream', $handle);
            } finally {
                fclose($handle);
            }
            clearstatcache(true, $path);
            if (filesize($path) !== $asset['size']) {
                throw new UpdateFailure('An official release asset was incomplete.');
            }
        }
        $zip = $directory.'/'.$pin['assets'][0]['name'];
        $checksum = trim((string) file_get_contents($zip.'.sha256'));
        $expected = hash_file('sha256', $zip).'  '.basename($zip);
        if (! hash_equals($expected, $checksum)) {
            throw new UpdateFailure('The downloaded ZIP does not match its official SHA256 checksum.');
        }

        return $zip;
    }

    private static function isStable(string $version): bool
    {
        return preg_match('/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/D', $version) === 1;
    }

    /** @param array<string,mixed> $row */
    private static function stableVersion(array $row): ?string
    {
        $tag = $row['tag_name'] ?? null;
        if (($row['draft'] ?? null) !== false || ($row['prerelease'] ?? null) !== false
            || ! is_string($row['published_at'] ?? null) || $row['published_at'] === '' || ! is_string($tag)
            || ! str_starts_with($tag, 'v') || ! self::isStable(substr($tag, 1))) {
            return null;
        }

        return substr($tag, 1);
    }

    /** @return array<mixed> */
    private function json(string $path): array
    {
        $json = json_decode($this->request($path, 'application/vnd.github+json'), true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($json)) {
            throw new UpdateFailure('GitHub returned an invalid release response.');
        }

        return $json;
    }

    /** @param resource|null $sink */
    private function request(string $path, string $accept, $sink = null): string
    {
        if ($this->transport !== null) {
            return ($this->transport)($path, $accept, $sink);
        }
        $curl = curl_init(self::API.$path);
        $options = [
            CURLOPT_HTTPHEADER => ['Accept: '.$accept, 'X-GitHub-Api-Version: 2022-11-28'],
            CURLOPT_USERAGENT => 'MCP-Gateway-Updater',
            CURLOPT_PROXY => '',
            CURLOPT_PROTOCOLS_STR => 'HTTPS', CURLOPT_REDIR_PROTOCOLS_STR => 'HTTPS',
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_FOLLOWLOCATION => $sink !== null,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_FAILONERROR => true,
        ];
        if ($sink === null) {
            $options[CURLOPT_RETURNTRANSFER] = true;
            $options[CURLOPT_TIMEOUT] = 30;
        } else {
            $options[CURLOPT_FILE] = $sink;
            // Bound a stalled transfer, not legitimate release size or speed.
            $options[CURLOPT_LOW_SPEED_LIMIT] = 1;
            $options[CURLOPT_LOW_SPEED_TIME] = 60;
        }
        curl_setopt_array($curl, $options);
        $body = curl_exec($curl);
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        if ($body === false || $status !== 200) {
            throw new UpdateFailure('Official GitHub release service unavailable (HTTP '.$status.').');
        }

        return is_string($body) ? $body : '';
    }
}
