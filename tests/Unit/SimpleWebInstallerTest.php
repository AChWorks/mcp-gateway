<?php

namespace Tests\Unit;

use App\Support\SimpleWebInstaller;
use Dotenv\Dotenv;
use Illuminate\Support\Env;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SimpleWebInstallerTest extends TestCase
{
    #[Test]
    public function it_accepts_a_canonical_https_origin_and_strong_admin_password(): void
    {
        $errors = SimpleWebInstaller::validateInput([
            'app_url' => 'https://gateway.example.com',
            'db_connection' => 'mariadb',
            'db_host' => '127.0.0.1',
            'db_port' => '3306',
            'db_database' => 'mcp_gateway',
            'db_username' => 'mcp_gateway',
            'db_password' => 'secret-database-password',
            'admin_name' => 'Admin',
            'admin_email' => 'admin@example.com',
            'admin_password' => 'StrongPassword!123',
            'admin_password_confirmation' => 'StrongPassword!123',
        ], 'gateway.example.com');

        self::assertSame([], $errors);
    }

    #[Test]
    public function it_rejects_non_https_or_cross_host_application_urls(): void
    {
        $httpErrors = SimpleWebInstaller::validateInput($this->validInput([
            'app_url' => 'http://gateway.example.com',
        ]), 'gateway.example.com');
        $otherHostErrors = SimpleWebInstaller::validateInput($this->validInput([
            'app_url' => 'https://other.example.com',
        ]), 'gateway.example.com');

        self::assertArrayHasKey('app_url', $httpErrors);
        self::assertArrayHasKey('app_url', $otherHostErrors);
    }

    #[Test]
    public function it_rejects_database_dsn_injection_characters_in_the_host(): void
    {
        $errors = SimpleWebInstaller::validateInput($this->validInput([
            'db_host' => '127.0.0.1;unix_socket=/tmp/mysql.sock',
        ]), 'gateway.example.com');

        self::assertArrayHasKey('db_host', $errors);
    }

    #[Test]
    public function it_requires_the_same_admin_password_policy_as_the_cli_command(): void
    {
        $errors = SimpleWebInstaller::validateInput($this->validInput([
            'admin_password' => 'weakpassword',
            'admin_password_confirmation' => 'weakpassword',
        ]), 'gateway.example.com');

        self::assertArrayHasKey('admin_password', $errors);
    }

    #[Test]
    public function it_builds_a_production_environment_and_quotes_secrets(): void
    {
        $template = "APP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\nAPP_URL=http://127.0.0.1\nDB_CONNECTION=sqlite\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=old\nDB_USERNAME=old\nDB_PASSWORD=\nSESSION_DRIVER=file\nSESSION_ENCRYPT=true\nMCP_BOOTSTRAP_FIXTURE_ENABLED=true\nMCP_BOOTSTRAP_FIXTURE_TOKEN=test\n";

        $environment = SimpleWebInstaller::buildEnvironment($template, $this->validInput([
            'db_password' => 'a password#with special chars',
        ]), 'base64:test-key');

        self::assertStringContainsString("APP_ENV=production\n", $environment);
        self::assertStringContainsString("APP_DEBUG=false\n", $environment);
        self::assertStringContainsString("APP_URL=https://gateway.example.com\n", $environment);
        self::assertStringContainsString("APP_KEY=base64:test-key\n", $environment);
        self::assertStringContainsString("DB_CONNECTION=mariadb\n", $environment);
        self::assertStringContainsString('DB_PASSWORD="a password#with special chars"', $environment);
        self::assertStringContainsString("SESSION_SECURE_COOKIE=true\n", $environment);
        self::assertStringContainsString("SESSION_HTTP_ONLY=true\n", $environment);
        self::assertStringContainsString("SESSION_SAME_SITE=lax\n", $environment);
        self::assertStringContainsString("MCP_BOOTSTRAP_FIXTURE_ENABLED=false\n", $environment);
        self::assertStringContainsString("MCP_BOOTSTRAP_FIXTURE_TOKEN=\"\"\n", $environment);
        self::assertStringContainsString("SSH_FILE_TRANSFER_ENABLED=true\n", $environment);
    }

    #[Test]
    public function it_round_trips_literal_database_passwords_through_dotenv_and_laravel(): void
    {
        $template = "APP_KEY=\nDB_PASSWORD=\nAPP_DEBUG=true\n";
        $key = 'GATEWAY_INSTALLER_TEST_'.bin2hex(random_bytes(8));
        $repository = Env::getRepository();
        try {
            foreach ([
                'Synthetic$1x', 'Synthetic${APP_KEY}', 'Synthetic\\1', 'Synthetic\\$1',
                'Synthetic"quote', "Synthetic'quote", 'space # quote ${APP_KEY}',
                " whitespace\t\r\nwith newlines ", 'literal\\n', '"quoted"', "'quoted'",
                'true', '(false)', 'NULL', 'empty', "literal-\u{0641}\u{0627}\u{0631}\u{0633}\u{06cc}",
            ] as $password) {
                $contents = SimpleWebInstaller::buildEnvironment($template,
                    $this->validInput(['db_password' => $password]), 'base64:synthetic-only');
                $values = Dotenv::parse($contents);
                self::assertSame('false', $values['APP_DEBUG']);
                self::assertSame('base64:synthetic-only', $values['APP_KEY']);
                self::assertTrue($repository->set($key, $values['DB_PASSWORD']));
                self::assertSame($password, Env::get($key));
                self::assertTrue($repository->clear($key));
            }
        } finally {
            $repository->clear($key);
        }
    }

    #[Test]
    public function it_preserves_literal_database_connection_identifiers(): void
    {
        $template = "DB_HOST=\nDB_DATABASE=\nDB_USERNAME=\n";
        $input = $this->validInput(['db_host' => 'true', 'db_database' => 'NULL', 'db_username' => 'empty']);
        self::assertSame([], SimpleWebInstaller::validateInput($input, 'gateway.example.com'));
        $values = Dotenv::parse(SimpleWebInstaller::buildEnvironment($template, $input, 'base64:synthetic-only'));
        $key = 'GATEWAY_INSTALLER_TEST_'.bin2hex(random_bytes(8));
        $repository = Env::getRepository();
        try {
            foreach (['DB_HOST' => 'true', 'DB_DATABASE' => 'NULL', 'DB_USERNAME' => 'empty'] as $field => $expected) {
                self::assertTrue($repository->set($key, $values[$field]));
                self::assertSame($expected, Env::get($key));
                self::assertTrue($repository->clear($key));
            }
        } finally {
            $repository->clear($key);
        }
    }

    #[Test]
    public function it_only_exposes_exact_application_authored_installation_failures(): void
    {
        $safe = 'Could not connect to MariaDB/MySQL with the supplied database details.';
        self::assertSame($safe, SimpleWebInstaller::safeFailureMessage(new \RuntimeException($safe)));
        foreach ([
            new \PDOException('Synthetic private connection details'),
            new \RuntimeException('Could not create a required private directory. Synthetic private details'),
            new \Error('Synthetic unexpected runtime details'),
        ] as $failure) {
            $message = SimpleWebInstaller::safeFailureMessage($failure);
            self::assertStringStartsWith('Installation failed safely.', $message);
            self::assertStringNotContainsString('Synthetic', $message);
        }
    }

    #[Test]
    public function it_does_not_initialize_a_root_already_owned_by_an_installation_worker(): void
    {
        $basePath = sys_get_temp_dir().'/mcp-installer-lock-'.bin2hex(random_bytes(6));
        $private = dirname(SimpleWebInstaller::installedMarkerPath($basePath));
        mkdir($private, 0700, true);
        $path = $private.'/install-execution.lock';
        $lock = fopen($path, 'c');
        self::assertIsResource($lock);
        self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
        try {
            try {
                SimpleWebInstaller::install($basePath, $this->validInput());
                self::fail('A second installation entered the occupied root.');
            } catch (\RuntimeException $exception) {
                self::assertSame('An installation is already in progress.', $exception->getMessage());
                self::assertFileDoesNotExist($basePath.'/.env');
                self::assertFalse(SimpleWebInstaller::isInstalled($basePath));
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
            unlink($path);
            rmdir($private);
            rmdir(dirname($private));
            rmdir(dirname(dirname($private)));
            rmdir($basePath);
        }
    }

    #[Test]
    public function a_fresh_install_enables_ssh_only_whole_file_even_with_an_old_template(): void
    {
        $template = "APP_ENV=local\nSSH_FILE_TRANSFER_ENABLED=false\n";

        $environment = SimpleWebInstaller::buildEnvironment(
            $template, $this->validInput(), 'base64:test-key',
        );

        self::assertSame(1, substr_count($environment, "SSH_FILE_TRANSFER_ENABLED=true\n"));
        self::assertStringNotContainsString("SSH_FILE_TRANSFER_ENABLED=false\n", $environment);
    }

    #[Test]
    public function it_generates_one_secure_production_cookie_setting_from_the_http_template(): void
    {
        $template = file_get_contents(dirname(__DIR__, 2).'/.env.example');
        self::assertIsString($template);
        self::assertStringContainsString("# SESSION_SECURE_COOKIE=true\n", $template);
        self::assertSame(0, preg_match('/^SESSION_SECURE_COOKIE=/m', $template));

        $environment = SimpleWebInstaller::buildEnvironment(
            $template, $this->validInput(), 'base64:test-key',
        );
        self::assertSame(1, preg_match_all('/^SESSION_SECURE_COOKIE=true$/m', $environment));
        self::assertSame(1, preg_match_all('/^SESSION_HTTP_ONLY=true$/m', $environment));
        self::assertSame(1, preg_match_all('/^SESSION_SAME_SITE=lax$/m', $environment));
        self::assertSame(1, preg_match_all('/^OAUTH_ACCESS_TOKEN_TTL_SECONDS=3600$/m', $environment));
        self::assertSame(1, preg_match_all('/^SSH_FILE_TRANSFER_ENABLED=true$/m', $environment));
    }

    #[Test]
    public function fresh_install_selects_independent_api_http_time_profiles(): void
    {
        $template = file_get_contents(dirname(__DIR__, 2).'/.env.example');
        self::assertIsString($template);
        $values = Dotenv::parse(SimpleWebInstaller::buildEnvironment(
            $template, $this->validInput(), 'base64:test-key',
        ));
        foreach ([
            'GATEWAY_API_CONNECT_TIMEOUT_SECONDS' => '2',
            'GATEWAY_API_REQUEST_TIMEOUT_SECONDS' => '5',
            'GATEWAY_REST_OPERATION_CONNECT_TIMEOUT_SECONDS' => '2',
            'GATEWAY_REST_OPERATION_REQUEST_TIMEOUT_SECONDS' => '5',
            'GATEWAY_REST_OPERATION_TIMEOUT_SECONDS' => '180',
        ] as $key => $expected) {
            self::assertSame($expected, $values[$key] ?? null);
        }
    }

    #[Test]
    public function it_keeps_advanced_and_destructive_environment_switches_inactive_on_a_fresh_install(): void
    {
        $template = file_get_contents(dirname(__DIR__, 2).'/.env.example');
        self::assertIsString($template);

        $environment = SimpleWebInstaller::buildEnvironment(
            $template, $this->validInput(), 'base64:test-key',
        );

        foreach ([
            'MCP_GATEWAY_RECOVERY_TEST_LOOPBACK',
            'APP_PREVIOUS_KEYS',
            'DB_URL',
            'MAIL_PASSWORD',
            'REDIS_PASSWORD',
            'GATEWAY_TRUSTED_PROXIES',
            'SESSION_PARTITIONED_COOKIE',
        ] as $sensitiveOrOptional) {
            self::assertSame(
                0,
                preg_match('/^'.preg_quote($sensitiveOrOptional, '/').'=/', $environment),
                'Optional/one-time switch must remain inactive: '.$sensitiveOrOptional,
            );
            self::assertStringContainsString('# '.$sensitiveOrOptional.'=', $environment);
        }
        self::assertSame(1, preg_match_all('/^SSH_FILE_TRANSFER_ENABLED=true$/m', $environment));
        self::assertSame(1, preg_match_all('/^SESSION_SECURE_COOKIE=true$/m', $environment));
        self::assertSame(0, preg_match('/^BROADCAST_CONNECTION=/m', $environment));
    }

    #[Test]
    public function it_can_build_a_mysql_environment_when_explicitly_selected(): void
    {
        $template = "DB_CONNECTION=mariadb\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=old\nDB_USERNAME=old\nDB_PASSWORD=\n";

        $environment = SimpleWebInstaller::buildEnvironment($template, $this->validInput([
            'db_connection' => 'mysql',
        ]), 'base64:test-key');

        self::assertStringContainsString("DB_CONNECTION=mysql\n", $environment);
    }

    #[Test]
    public function it_rejects_an_unsupported_database_driver(): void
    {
        $errors = SimpleWebInstaller::validateInput($this->validInput([
            'db_connection' => 'sqlite',
        ]), 'gateway.example.com');

        self::assertArrayHasKey('db_connection', $errors);
    }

    #[Test]
    public function it_detects_https_without_trusting_forwarded_headers(): void
    {
        self::assertTrue(SimpleWebInstaller::requestIsHttps(['HTTPS' => 'on', 'SERVER_PORT' => '443']));
        self::assertTrue(SimpleWebInstaller::requestIsHttps(['SERVER_PORT' => '443']));
        self::assertFalse(SimpleWebInstaller::requestIsHttps(['HTTP_X_FORWARDED_PROTO' => 'https', 'SERVER_PORT' => '80']));
    }

    #[Test]
    public function it_generates_a_valid_laravel_application_key(): void
    {
        $key = SimpleWebInstaller::generateApplicationKey();

        self::assertStringStartsWith('base64:', $key);
        $decoded = base64_decode(substr($key, 7), true);
        self::assertIsString($decoded);
        self::assertSame(32, strlen($decoded));
    }

    #[Test]
    public function it_locks_when_the_private_install_marker_exists(): void
    {
        $basePath = sys_get_temp_dir().'/mcp-installer-test-'.bin2hex(random_bytes(6));
        $markerPath = SimpleWebInstaller::installedMarkerPath($basePath);

        self::assertFalse(SimpleWebInstaller::isInstalled($basePath));
        mkdir(dirname($markerPath), 0700, true);
        file_put_contents($markerPath, '{}');

        try {
            self::assertTrue(SimpleWebInstaller::isInstalled($basePath));
        } finally {
            unlink($markerPath);
            rmdir(dirname($markerPath));
            rmdir(dirname(dirname($markerPath)));
            rmdir(dirname(dirname(dirname($markerPath))));
            rmdir($basePath);
        }
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validInput(array $overrides = []): array
    {
        return [
            'app_url' => 'https://gateway.example.com',
            'db_connection' => 'mariadb',
            'db_host' => '127.0.0.1',
            'db_port' => '3306',
            'db_database' => 'mcp_gateway',
            'db_username' => 'mcp_gateway',
            'db_password' => 'secret-database-password',
            'admin_name' => 'Admin',
            'admin_email' => 'admin@example.com',
            'admin_password' => 'StrongPassword!123',
            'admin_password_confirmation' => 'StrongPassword!123',
            ...$overrides,
        ];
    }
}
