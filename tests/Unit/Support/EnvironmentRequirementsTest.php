<?php

namespace Tests\Unit\Support;

use App\Support\EnvironmentRequirements;
use ErrorException;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class EnvironmentRequirementsTest extends TestCase
{
    public function test_current_runtime_accepts_mariadb_and_mysql_with_a_valid_key(): void
    {
        $requirements = new EnvironmentRequirements;
        $key = 'base64:'.base64_encode(str_repeat('k', 32));

        self::assertNotContains(false, $requirements->checks('mariadb', $key, 'AES-256-CBC'), true);
        self::assertNotContains(false, $requirements->checks('mysql', $key, 'AES-256-CBC'), true);
        self::assertFalse($requirements->checks('sqlite', $key, 'AES-256-CBC')['MariaDB or MySQL is the configured database driver']);
        self::assertFalse($requirements->checks('mariadb', null, 'AES-256-CBC')['Valid Laravel encryption key']);
        self::assertFalse($requirements->checks('mysql', 'not-a-valid-key', 'AES-256-CBC')['Valid Laravel encryption key']);
    }

    public function test_deployment_security_checks_require_https_secure_sessions_and_distinct_signing_keys(): void
    {
        $directory = sys_get_temp_dir().'/mcp-gateway-env-'.bin2hex(random_bytes(8));
        $publicRoot = $directory.'/public';
        $oauthRoot = $directory.'/oauth';
        $bridgeRoot = $directory.'/bridge';
        self::assertTrue(mkdir($publicRoot, 0700, true));
        self::assertTrue(mkdir($oauthRoot, 0700, true));
        self::assertTrue(mkdir($bridgeRoot, 0700, true));

        try {
            [$oauthPrivate, $oauthPublic] = $this->createKeypair($oauthRoot);
            [$bridgePrivate, $bridgePublic] = $this->createKeypair($bridgeRoot);
            $requirements = new EnvironmentRequirements;

            $secure = $requirements->deploymentSecurityChecks(
                environment: 'production',
                applicationUrl: 'https://gateway.example.test',
                oauthPrivateKeyPath: $oauthPrivate,
                oauthPublicKeyPath: $oauthPublic,
                bridgePrivateKeyPath: $bridgePrivate,
                bridgePublicKeyPath: $bridgePublic,
                publicRoot: $publicRoot,
                privateFilesystemServed: false,
                sessionEncrypted: true,
                sessionSecure: true,
            );
            self::assertNotContains(false, $secure, true);

            $reusedKey = $requirements->deploymentSecurityChecks(
                environment: 'production',
                applicationUrl: 'https://gateway.example.test',
                oauthPrivateKeyPath: $oauthPrivate,
                oauthPublicKeyPath: $oauthPublic,
                bridgePrivateKeyPath: $oauthPrivate,
                bridgePublicKeyPath: $oauthPublic,
                publicRoot: $publicRoot,
                privateFilesystemServed: false,
                sessionEncrypted: true,
                sessionSecure: true,
            );
            self::assertFalse($reusedKey['Bridge client signing keypair is distinct from Gateway OAuth signing keys']);

            $insecure = $requirements->deploymentSecurityChecks(
                environment: 'production',
                applicationUrl: 'http://gateway.example.test',
                oauthPrivateKeyPath: $oauthPrivate,
                oauthPublicKeyPath: $oauthPublic,
                bridgePrivateKeyPath: $bridgePrivate,
                bridgePublicKeyPath: $bridgePublic,
                publicRoot: $publicRoot,
                privateFilesystemServed: true,
                sessionEncrypted: false,
                sessionSecure: false,
            );
            self::assertFalse($insecure['Production application URL uses HTTPS']);
            self::assertFalse($requirements->deploymentSecurityChecks(
                environment: 'production',
                applicationUrl: 'https://gateway.example.test/subpath?bad=1',
                oauthPrivateKeyPath: $oauthPrivate,
                oauthPublicKeyPath: $oauthPublic,
                bridgePrivateKeyPath: $bridgePrivate,
                bridgePublicKeyPath: $bridgePublic,
                publicRoot: $publicRoot,
                privateFilesystemServed: false,
                sessionEncrypted: true,
                sessionSecure: true,
            )['Gateway issuer is a canonical origin']);
            self::assertFalse($insecure['Private filesystem is not web-served']);
            self::assertFalse($insecure['Administrator sessions are encrypted']);
            self::assertFalse($insecure['Production session cookie is HTTPS-only']);
        } finally {
            foreach ([$oauthRoot, $bridgeRoot] as $root) {
                @unlink($root.'/private.key');
                @unlink($root.'/public.key');
                @rmdir($root);
            }
            @rmdir($publicRoot);
            @rmdir($directory);
        }
    }

    #[RunInSeparateProcess]
    public function test_restricted_signing_paths_produce_failed_requirements_not_php_warnings(): void
    {
        // Match Laravel's warning conversion in the web installer/updater.
        $previousReporting = error_reporting(E_ALL);
        set_error_handler(static function (int $level, string $message, string $file, int $line): bool {
            if (error_reporting() & $level) {
                throw new ErrorException($message, 0, $level, $file, $line);
            }

            return false;
        });
        try {
            $root = dirname(__DIR__, 3);
            self::assertNotFalse(ini_set('open_basedir', $root.PATH_SEPARATOR.sys_get_temp_dir()));
            $checks = (new EnvironmentRequirements)->deploymentSecurityChecks(
                environment: 'production',
                applicationUrl: 'https://gateway.example.test',
                oauthPrivateKeyPath: '/etc/hosts',
                oauthPublicKeyPath: '/etc/hosts',
                bridgePrivateKeyPath: '/etc/hosts',
                bridgePublicKeyPath: '/etc/hosts',
                publicRoot: $root.'/public',
                privateFilesystemServed: false,
                sessionEncrypted: true,
                sessionSecure: true,
            );
            self::assertFalse($checks['OAuth signing keypair is valid and matched']);
            self::assertFalse($checks['OAuth signing keys are outside the public web root']);
            self::assertFalse($checks['OAuth signing key file permissions are restricted']);
            self::assertFalse($checks['Bridge client signing keypair is valid and matched']);
            self::assertFalse($checks['Bridge client signing keypair is distinct from Gateway OAuth signing keys']);
            self::assertFalse($checks['Bridge client signing keys are outside the public web root']);
            self::assertFalse($checks['Bridge client signing key file permissions are restricted']);
        } finally {
            restore_error_handler();
            error_reporting($previousReporting);
        }
    }

    /** @return array{0: string, 1: string} */
    private function createKeypair(string $directory): array
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($key);

        $privateKey = '';
        self::assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        $privatePath = $directory.'/private.key';
        $publicPath = $directory.'/public.key';
        self::assertNotFalse(file_put_contents($privatePath, $privateKey));
        self::assertNotFalse(file_put_contents($publicPath, $details['key']));
        chmod($privatePath, 0600);
        chmod($publicPath, 0600);

        return [$privatePath, $publicPath];
    }
}
