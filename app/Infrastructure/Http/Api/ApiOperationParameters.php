<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundRequestException;

/** Optional specification-assisted request assembly; no route or auth authority. */
final readonly class ApiOperationParameters
{
    public function __construct(private ApiParameterSerializer $serializer) {}

    /**
     * @param  array<string,mixed>  $operation
     * @param  array<string,mixed>  $values  Grouped by location.
     * @return array{path:string,query:ApiWireParameters,headers:array<string,string>,cookies:list<array{name:string,value:string}>}
     */
    public function assemble(array $operation, array $values): array
    {
        $template = $operation['path'] ?? null;
        if (! is_string($template)) {
            self::invalid('The API operation path is unavailable.');
        }
        $query = ApiWireParameters::fromPairs([]);
        $headers = [];
        $cookies = [];
        $replacements = [];
        $consumed = [];
        foreach ((array) ($operation['parameters'] ?? []) as $definition) {
            if (! is_array($definition) || ! is_string($definition['name'] ?? null) || ! is_string($definition['in'] ?? null)) {
                self::invalid('The API parameter definition is incomplete; use explicit request mode.');
            }
            $location = $definition['in'];
            $name = $definition['name'];
            // Swagger body/formData is supplied through the common body fields.
            if (in_array($location, ['body', 'formData'], true)) {
                continue;
            }
            if ($location === 'header' && in_array(strtolower($name), ['authorization', 'accept', 'content-type'], true)) {
                continue; // The OAS specification excludes these parameter definitions.
            }
            $group = $values[$location] ?? [];
            if (! is_array($group)) {
                self::invalid('API parameters must be grouped by location.');
            }
            if (! array_key_exists($name, $group)) {
                if ($location === 'path' || ($definition['required'] ?? false) === true) {
                    self::invalid('A required API parameter is missing; inspect the operation definition.');
                }

                continue;
            }
            $value = $group[$name];
            $consumed[$location][$name] = true;
            switch ($location) {
                case 'path':
                    $replacements['{'.$name.'}'] = $this->serializer->path($definition, $value);
                    break;
                case 'query':
                case 'querystring':
                    $query = $query->append($this->serializer->query($definition, $value));
                    break;
                case 'header':
                    $headers[$name] = $this->serializer->header($definition, $value);
                    break;
                case 'cookie':
                    $cookies = [...$cookies, ...$this->serializer->cookie($definition, $value)];
                    break;
                default:
                    self::invalid('The parameter location is unsupported; use explicit request mode.');
            }
        }
        foreach ($values as $location => $group) {
            if (! is_array($group)) {
                self::invalid('API parameters must be grouped by location.');
            }
            foreach ($group as $name => $_) {
                if (! isset($consumed[$location][$name])) {
                    self::invalid('A supplied parameter is absent from the selected operation; use explicit request mode for undocumented fields.');
                }
            }
        }
        $path = strtr($template, $replacements);
        if (preg_match('/\{[^{}]*\}/', $path) === 1) {
            self::invalid('A path template parameter is unresolved.');
        }

        return ['path' => $path, 'query' => $query, 'headers' => $headers, 'cookies' => $cookies];
    }

    private static function invalid(string $message): never
    {
        throw new OutboundRequestException('invalid_input', $message, [], true);
    }
}
