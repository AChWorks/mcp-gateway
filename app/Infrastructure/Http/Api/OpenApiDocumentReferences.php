<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundRequestException;
use Closure;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use InvalidArgumentException;
use Psr\Http\Message\UriInterface;

/**
 * Request-local document graph. Resolve only references actually traversed by
 * the selected catalog page; no crawling, filesystem lookup or API authority.
 * URI rewriting preserves external document identity for nested references.
 */
final class OpenApiDocumentReferences
{
    /** @var array<string,mixed> */
    private array $documents = [];

    /** @var array<string,mixed> */
    private array $resolved = [];

    /** @var array<string,bool> */
    private array $unavailable = [];

    /**
     * @param  array<string,mixed>  $root
     * @param  Closure(string):mixed  $load  Returns the parsed approved document or null.
     */
    public function __construct(private readonly string $rootUri, array $root, private readonly Closure $load)
    {
        $this->documents[$rootUri] = $this->normalize($root, $rootUri);
    }

    /** @return array<string,mixed> */
    public function root(): array
    {
        return $this->documents[$this->rootUri];
    }

    public function lookup(mixed $reference): mixed
    {
        if (! is_string($reference)) {
            return null;
        }
        $uri = self::resolveUri($this->rootUri, $reference);
        if ($uri === null) {
            return null;
        }
        $documentUri = (string) $uri->withFragment('');
        $fragment = $uri->getFragment();
        // JSON Pointer or the whole document; schema dialect anchors and
        // dynamic scopes are deliberately not reported as fully resolved.
        if ($fragment !== '' && ! str_starts_with(rawurldecode($fragment), '/')) {
            return null;
        }
        if (! array_key_exists($documentUri, $this->documents)) {
            if (isset($this->unavailable[$documentUri])) {
                return null;
            }
            $document = ($this->load)($documentUri);
            if (! is_array($document) && ! is_bool($document)) {
                $this->unavailable[$documentUri] = true;

                return null;
            }
            $this->documents[$documentUri] = $this->normalize($document, $documentUri);
        }
        $value = $this->documents[$documentUri];
        if ($fragment !== '') {
            foreach (explode('/', substr(rawurldecode($fragment), 1)) as $part) {
                $part = str_replace(['~1', '~0'], ['/', '~'], $part);
                if (! is_array($value) || ! array_key_exists($part, $value)) {
                    return null;
                }
                $value = $value[$part];
            }
        }
        // Provide the exact referenced definitions (including recursion) to
        // callers of capability-detail instead of claiming completeness
        // while returning unusable dangling pointers.
        if (is_array($value) || is_bool($value)) {
            $this->resolved[(string) $uri] = $value;
        }

        return $value;
    }

    /** @return array<string,mixed> */
    public function resolved(): array
    {
        return $this->resolved;
    }

    /** Rebase only document references; do not rewrite example/default data. */
    private function normalize(mixed $value, string $source): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        $scopeUnknown = array_key_exists('$id', $value) || array_key_exists('id', $value) && isset($value['$schema']);
        if ($scopeUnknown) {
            return $value; // Existing dialect-aware projection marks base changes incomplete.
        }
        foreach ($value as $key => &$part) {
            if ($key === '$ref' && is_string($part)) {
                $uri = self::resolveUri($source, $part);
                if ($uri !== null) {
                    $part = (string) $uri;
                }
            } elseif (! in_array($key, ['example', 'examples', 'default', 'enum', 'const', 'externalValue'], true)
                && ! (is_string($key) && str_starts_with($key, 'x-'))) {
                $part = $this->normalize($part, $source);
            }
        }
        unset($part);

        return $value;
    }

    public static function resolveUri(string $base, string $reference): ?UriInterface
    {
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $reference) === 1
            || preg_match('/%(?![a-fA-F0-9]{2})/', $reference) === 1) {
            return null;
        }
        try {
            $uri = UriResolver::resolve(new Uri($base), new Uri($reference));
        } catch (InvalidArgumentException) {
            return null;
        }
        if ($uri->getScheme() !== 'https' || $uri->getHost() === '' || $uri->getUserInfo() !== '' || $uri->getQuery() !== '') {
            return null;
        }

        return $uri;
    }

    public static function origin(string $url): string
    {
        $uri = new Uri($url);

        return $uri->getScheme().'://'.$uri->getAuthority();
    }

    public static function unavailable(): never
    {
        throw new OutboundRequestException('catalog_unavailable', 'The OpenAPI description exceeds its configured document budget or is unavailable.', [], true);
    }
}
