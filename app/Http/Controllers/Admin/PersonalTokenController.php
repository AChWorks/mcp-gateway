<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\PersonalTokenLifetime;
use App\Infrastructure\OAuth\PersonalTokens;
use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\Rule;
use Illuminate\View\View;

final readonly class PersonalTokenController
{
    public function __construct(
        private PersonalTokens $tokens,
        private ClientProfileRegistry $profiles,
        private AdministratorPasswordConfirmation $confirmation,
    ) {}

    public function index(Request $request): View
    {
        $user = $request->user();
        abort_unless($user instanceof User, 403);

        $profile = $this->profiles->active('personal');

        return view('admin.connection', [
            'lifetimes' => PersonalTokenLifetime::cases(),
            'personalTokens' => $this->tokens->current((int) $user->getKey(), $profile['generation'] ?? null),
            'canIssue' => $user->ai_access_enabled && $profile !== null,
        ]);
    }

    public function store(Request $request): Response
    {
        $user = $this->confirmation->confirm($request);
        abort_unless($user->ai_access_enabled && $this->profiles->active('personal') !== null, 403);
        $data = $request->validate([
            'label' => ['required', 'string', 'max:100'],
            'lifetime' => ['required', 'string', Rule::enum(PersonalTokenLifetime::class)],
        ]);
        $token = $this->tokens->issue((int) $user->getKey(), $data['label'], PersonalTokenLifetime::from($data['lifetime']));

        return response()->view('admin.token-created', [...$token, 'label' => $data['label']])
            ->header('Cache-Control', 'private, no-store')->header('Referrer-Policy', 'no-referrer');
    }

    public function destroy(Request $request, string $id): RedirectResponse
    {
        $user = $this->confirmation->confirm($request);
        $this->tokens->revoke((int) $user->getKey(), $id);

        return redirect()->route('admin.connection')->with('status', __('Token revoked.'));
    }
}
