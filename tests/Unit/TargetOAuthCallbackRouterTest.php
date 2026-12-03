<?php

namespace Tests\Unit;

use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorRegistry;
use App\Application\Targets\TargetOAuthCallbackHandler;
use App\Application\Targets\TargetOAuthCallbackRouter;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetAdapter;
use Mockery;
use Tests\TestCase;

final class TargetOAuthCallbackRouterTest extends TestCase
{
    public function test_callback_routes_to_another_registered_capable_connector_without_wordpress_fallback(): void
    {
        $state = 'fixture_state';
        $hash = hash('sha256', $state);
        $wordpress = Mockery::mock(TargetConnectorAdapter::class, TargetOAuthCallbackHandler::class);
        $wordpress->shouldReceive('ownsOAuthState')->once()->with($hash)->andReturnFalse();
        $other = Mockery::mock(TargetConnectorAdapter::class, TargetOAuthCallbackHandler::class);
        $other->shouldReceive('ownsOAuthState')->once()->with($hash)->andReturnTrue();
        $this->app->instance(WpAiBridgeTargetAdapter::class, $wordpress);
        $this->app->instance(ArvanApiTargetAdapter::class, $other);
        // Generic MCP is now callback-capable. Keep the router unit test
        // isolated from persistence, and verify the additional handler is checked.
        foreach ([GenericMcpTargetAdapter::class, GenericRestTargetAdapter::class] as $class) {
            $generic = Mockery::mock(TargetConnectorAdapter::class, TargetOAuthCallbackHandler::class);
            $generic->shouldReceive('ownsOAuthState')->once()->with($hash)->andReturnFalse();
            $this->app->instance($class, $generic);
        }

        self::assertSame($other, (new TargetOAuthCallbackRouter(app(TargetConnectorRegistry::class)))->resolve($state));
    }

    public function test_ambiguous_registered_state_never_selects_a_provider(): void
    {
        $state = 'collision_fixture';
        foreach ([WpAiBridgeTargetAdapter::class, ArvanApiTargetAdapter::class] as $class) {
            $connector = Mockery::mock(TargetConnectorAdapter::class, TargetOAuthCallbackHandler::class);
            $connector->shouldReceive('ownsOAuthState')->once()->with(hash('sha256', $state))->andReturnTrue();
            $this->app->instance($class, $connector);
        }

        try {
            (new TargetOAuthCallbackRouter(app(TargetConnectorRegistry::class)))->resolve($state);
            self::fail('An ambiguous OAuth flow must not select a provider.');
        } catch (TargetConnectorFailure $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
    }

    public function test_malformed_state_is_not_sent_to_any_registered_provider(): void
    {
        $connector = Mockery::mock(TargetConnectorAdapter::class, TargetOAuthCallbackHandler::class);
        $connector->shouldNotReceive('ownsOAuthState');
        $this->app->instance(WpAiBridgeTargetAdapter::class, $connector);

        try {
            (new TargetOAuthCallbackRouter(app(TargetConnectorRegistry::class)))->resolve('fixture+invalid');
            self::fail('Malformed OAuth state was accepted.');
        } catch (TargetConnectorFailure $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
    }
}
