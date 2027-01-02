<?php

namespace App\Infrastructure\Http\Api;

final class ApiTlsSettings
{
    /** @param array<string,mixed> $input
     * @return array{verify_tls:bool,spec_verify_tls:bool}
     */
    public static function fromInput(array $input, string $prefix, string $base, ?string $spec): array
    {
        $verify = ! str_starts_with($base, 'https://') || (bool) ($input[$prefix.'_verify_tls'] ?? true);
        $specVerify = true;
        if ($spec !== null && str_starts_with($spec, 'https://')) {
            $specVerify = OpenApiDocumentReferences::origin($base) === OpenApiDocumentReferences::origin($spec)
                ? $verify : (bool) ($input[$prefix.'_spec_verify_tls'] ?? true);
        }

        return ['verify_tls' => $verify, 'spec_verify_tls' => $specVerify];
    }
}
