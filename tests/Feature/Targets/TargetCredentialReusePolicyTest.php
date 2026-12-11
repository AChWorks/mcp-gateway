<?php

namespace Tests\Feature\Targets;

use App\Application\Targets\TargetCredentialReuse;
use App\Domain\Access\GatewayRole;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;
use Illuminate\Support\ViewErrorBag;
use Tests\TestCase;

/** Local decision and presentation tests; no connector dispatch or stored login material. */
final class TargetCredentialReusePolicyTest extends TestCase
{
    use RefreshDatabase;

    public function test_compatible_https_paths_preserve_the_origin_boundary(): void
    {
        $base = 'https://service.example.test/api/v1';
        foreach ([
            $base,
            'https://service.example.test/api/v2',
            'https://SERVICE.example.test:443/other',
        ] as $same) {
            self::assertTrue(TargetCredentialReuse::sameHttpsOrigin($base, $same));
        }
        foreach ([
            'http://service.example.test/api/v1',
            'https://other.example.test/api/v1',
            'https://service.example.test:8443/api/v1',
            'https://sub.service.example.test/api/v1',
        ] as $different) {
            self::assertFalse(TargetCredentialReuse::sameHttpsOrigin($base, $different));
        }
        self::assertTrue(TargetCredentialReuse::sameHttpsOrigin(
            'https://service.example.test:8443/v1',
            'https://service.example.test:8443/v2',
        ));
    }

    public function test_reuse_selection_is_explicit_and_requires_a_current_active_owner(): void
    {
        $owner = $this->actor(GatewayRole::Owner);
        $administrator = $this->actor(GatewayRole::Administrator);
        $selected = ['reuse_saved_credential' => 'yes'];

        self::assertTrue(TargetCredentialReuse::selectedByOwner($selected, $owner));
        $documentField = 'rest_doc_reuse_saved_credential';
        $documentSelected = [$documentField => 'yes'];
        self::assertSame([$documentField => ['nullable', 'in:yes']], TargetCredentialReuse::configurationRules($documentField));
        self::assertTrue(TargetCredentialReuse::selectedByOwner($documentSelected, $owner, $documentField));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($selected, $owner, $documentField));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($documentSelected, $owner));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($documentSelected, $administrator, $documentField));
        self::assertFalse(TargetCredentialReuse::selectedByOwner([], $owner));
        self::assertFalse(TargetCredentialReuse::selectedByOwner(['reuse_saved_credential' => 'no'], $owner));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($selected, null));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($selected, $administrator));

        User::query()->whereKey($owner->getKey())->update(['access_enabled' => false]);
        self::assertFalse(TargetCredentialReuse::selectedByOwner($selected, $owner));
        self::assertFalse(TargetCredentialReuse::selectedByOwner($documentSelected, $owner, $documentField));
        User::query()->whereKey($owner->getKey())->update([
            'access_enabled' => true, 'role' => GatewayRole::Administrator->value,
        ]);
        self::assertFalse(TargetCredentialReuse::selectedByOwner($selected, $owner));
    }

    public function test_shared_https_edit_decision_combines_acknowledgement_and_compatibility(): void
    {
        $owner = $this->actor(GatewayRole::Owner);
        $administrator = $this->actor(GatewayRole::Administrator);
        $base = 'https://service.example.test/v1';
        $next = 'https://service.example.test/v2';
        $selected = ['reuse_saved_credential' => 'yes'];

        self::assertTrue(TargetCredentialReuse::selectedForHttpsBinding($selected, $owner, $base, $next));
        self::assertFalse(TargetCredentialReuse::selectedForHttpsBinding([], $owner, $base, $next));
        self::assertFalse(TargetCredentialReuse::selectedForHttpsBinding($selected, $administrator, $base, $next));
        self::assertFalse(TargetCredentialReuse::selectedForHttpsBinding($selected, $owner, $base, 'https://other.example.test/v2'));
    }

    public function test_shared_acknowledgement_is_unchecked_and_hidden_when_not_applicable(): void
    {
        $owner = $this->actor(GatewayRole::Owner);
        $administrator = $this->actor(GatewayRole::Administrator);
        $fields = ['hasCredential' => true, 'reuseId' => 'fixture-reuse', 'reuseHelp' => 'Fixture guidance', 'errors' => new ViewErrorBag];
        $view = 'admin.targets.partials.reuse-saved-credential';

        $this->actingAs($owner);
        request()->setUserResolver(static fn () => $owner);
        $html = view($view, $fields)->render();
        self::assertStringContainsString('name="reuse_saved_credential"', $html);
        self::assertStringContainsString('aria-describedby="fixture-reuse-help"', $html);
        self::assertDoesNotMatchRegularExpression('/<input[^>]*\bchecked\b/i', $html);
        self::assertStringNotContainsString('name="reuse_saved_credential"', view($view, [
            ...$fields, 'hasCredential' => false,
        ])->render());

        $this->actingAs($administrator);
        request()->setUserResolver(static fn () => $administrator);
        self::assertStringNotContainsString('name="reuse_saved_credential"', view($view, $fields)->render());
    }

    private function actor(GatewayRole $role): User
    {
        return User::query()->create([
            'name' => 'Policy fixture '.$role->value,
            'email' => Str::uuid().'@example.test',
            'password' => Str::random(32),
            'role' => $role->value,
            'access_enabled' => true,
        ]);
    }
}
