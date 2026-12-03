<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AccessControl;
use App\Application\Discovery\CapabilityCatalog;
use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Discovery\DiscoveryProfiles;
use App\Application\Targets\TargetInventory;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\DiscoveryProfile;
use App\Http\Controllers\Controller;
use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\Rule;
use Illuminate\View\View;

final class DiscoveryController extends Controller
{
    public function __construct(
        private readonly CapabilityDiscovery $discovery,
        private readonly DiscoveryProfiles $profiles,
        private readonly CapabilityCatalog $catalog,
        private readonly TargetInventory $inventory,
        private readonly AccessControl $access,
    ) {}

    public function index(Request $request): View
    {
        $user = $this->actor($request);
        $filters = $this->filters($request);
        $result = $this->discovery->discover($user, $filters['view'], $filters['query'], $filters['target_id'],
            $filters['connector_type'], $filters['profile_id'], $filters['group_id'], $filters['category'], $filters['cursor']);

        return view('admin.discovery.index', [
            'filters' => $filters,
            'result' => $result,
            'profiles' => $this->profiles->visible($user)->orderBy('name')->orderBy('id')->get(['id', 'name', 'owner_user_id']),
            'groups' => $this->profiles->visibleGroups($user)->orderBy('name')->orderBy('id')->get(['id', 'name']),
            'connectors' => array_keys($this->catalog->providers()),
        ]);
    }

    public function detail(Request $request): View
    {
        $user = $this->actor($request);
        $data = $request->validate([
            'target_id' => ['required', 'string', 'max:64'],
            'identity' => ['required', 'array:kind,name,method,path'],
            'identity.kind' => ['required', Rule::in(['mcp', 'wordpress', 'ssh', 'http'])],
            'identity.name' => ['nullable', 'string'],
            'identity.method' => ['nullable', 'string'],
            'identity.path' => ['nullable', 'string'],
            'back' => ['nullable', 'array'],
            'back.*' => ['nullable', 'string'],
        ]);
        // Construct our own local destination from known query fields.
        $back = array_intersect_key($data['back'] ?? [], array_flip(['view', 'query', 'target_id', 'connector_type', 'profile_id', 'group_id', 'category', 'cursor']));
        $result = $this->discovery->detail($user, $data['target_id'], $data['identity']);

        return view('admin.discovery.detail', ['result' => $result, 'back' => $back, 'identity' => $data['identity']]);
    }

    public function profiles(Request $request): View
    {
        $user = $this->actor($request);
        $data = $request->validate(['search' => ['nullable', 'string', 'max:160']]);
        $search = $data['search'] ?? '';
        $visible = $this->profiles->visible($user)->select('id');
        $manageable = $this->profiles->manageable($user)->select('id');
        $profiles = DiscoveryProfile::query()->where(static fn ($query) => $query
            ->whereIn('id', $visible)->orWhereIn('id', $manageable))
            ->when($search !== '', static fn ($query) => $query->where('name', 'like', '%'.$search.'%'))
            ->orderBy('name')->orderBy('id')->simplePaginate(50)->withQueryString();

        return view('admin.discovery.profiles', [
            'profiles' => $profiles, 'search' => $search,
            'canManageWorkspace' => $this->access->allows($user, GatewayPermission::UsersManage),
            'actorId' => $user->getKey(),
            'visibleIds' => $this->profiles->visible($user)->whereIn('id', $profiles->pluck('id'))->pluck('id')->all(),
        ]);
    }

    public function create(Request $request): View
    {
        $user = $this->actor($request);
        $filters = $this->filters($request);
        // Seed only explicitly selected, currently visible filters. This
        // form creates a new view rather than implicitly copying a profile.
        $target = $filters['target_id'] === null ? null : $this->inventory->discoveryQuery($user)
            ->where('target_id', $filters['target_id'])->first();
        $group = $filters['group_id'] === null ? null : $this->profiles->visibleGroups($user)->whereKey($filters['group_id'])->first();

        abort_if(($filters['target_id'] !== null && $target === null) || ($filters['group_id'] !== null && $group === null), 404);

        return view('admin.discovery.profile-form', [
            'profile' => null,
            'seedTarget' => $target,
            'seedGroup' => $group,
            'seed' => $filters,
            'connectors' => array_keys($this->catalog->providers()),
            'canManageWorkspace' => $this->access->allows($user, GatewayPermission::UsersManage),
        ]);
    }

    public function store(Request $request): RedirectResponse
    {
        $user = $this->actor($request);
        $profile = $this->profiles->save($user, $this->profileFields($request));

        return redirect()->route('admin.discovery.profiles.edit', $profile->id)->with('status', __('Discovery profile created.'));
    }

    public function edit(Request $request, string $profile): View
    {
        $user = $this->actor($request);
        $model = $this->profiles->manageable($user)->whereKey($profile)->firstOrFail();
        $data = $request->validate(['members' => ['nullable', Rule::in(['targets', 'groups', 'audience'])],
            'search' => ['nullable', 'string', 'max:160']]);
        $type = $data['members'] ?? 'targets';
        $search = $data['search'] ?? '';
        if ($type === 'audience' && ($model->owner_user_id !== null || $model->audience === null)) {
            $type = 'targets';
        }
        $members = match ($type) {
            'groups' => $this->profiles->visibleGroups($user)->when($search !== '',
                static fn ($query) => $query->where('name', 'like', '%'.$search.'%'))->orderBy('name')->orderBy('id'),
            'audience' => User::query()->when($search !== '', static fn ($query) => $query
                ->where(static fn ($query) => $query->where('name', 'like', '%'.$search.'%')->orWhere('email', 'like', '%'.$search.'%')))
                ->orderBy('name')->orderBy('id'),
            default => $this->inventory->discoveryQuery($user, $search === '' ? null : $search)->orderBy('target_id'),
        };
        $selected = $type === 'audience' ? ($model->audience ?? []) : ($model->selection[$type] ?? []);

        return view('admin.discovery.profile-form', [
            'profile' => $model, 'seedTarget' => null, 'seedGroup' => null, 'seed' => [],
            'connectors' => array_keys($this->catalog->providers()),
            'canManageWorkspace' => $this->access->allows($user, GatewayPermission::UsersManage),
            'memberType' => $type, 'memberSearch' => $search,
            'members' => $members->simplePaginate(50)->withQueryString(),
            'selectedMembers' => array_map('strval', $selected),
        ]);
    }

    public function update(Request $request, string $profile): RedirectResponse
    {
        $user = $this->actor($request);
        $this->profiles->save($user, $this->profileFields($request), $profile);

        return redirect()->route('admin.discovery.profiles.edit', $profile)->with('status', __('Discovery profile saved.'));
    }

    public function members(Request $request, string $profile): RedirectResponse
    {
        $user = $this->actor($request);
        $fields = $request->validate([
            'revision' => ['required', 'string'],
            'members' => ['required', Rule::in(['targets', 'groups', 'audience'])],
            'action' => ['required', Rule::in(['add', 'remove', 'clear'])],
            'ids' => ['nullable', 'array'],
            'ids.*' => ['required', 'string'],
            'search' => ['nullable', 'string', 'max:160'],
            'page' => ['nullable', 'integer', 'min:1'],
        ]);
        $this->profiles->changeMembers($user, $profile, $fields['revision'], $fields['members'], $fields['action'], $fields['ids'] ?? []);

        return redirect()->route('admin.discovery.profiles.edit', ['profile' => $profile, 'members' => $fields['members'],
            'search' => $fields['search'] ?? null, 'page' => $fields['page'] ?? 1])->with('status', __('Profile selection saved.'));
    }

    public function destroy(Request $request, string $profile): RedirectResponse
    {
        $user = $this->actor($request);
        $data = $request->validate(['revision' => ['required', 'string']]);
        $this->profiles->remove($user, $profile, $data['revision']);

        return redirect()->route('admin.discovery.profiles')->with('status', __('Discovery profile removed.'));
    }

    private function actor(Request $request): User
    {
        Gate::authorize(GatewayPermission::TargetsView->value);
        $user = $request->user();
        abort_unless($user instanceof User, 403);

        return $user;
    }

    /** @return array<string,mixed> */
    private function filters(Request $request): array
    {
        $data = $request->validate([
            'view' => ['nullable', Rule::in(['targets', 'operations'])],
            'query' => ['nullable', 'string'],
            'target_id' => ['nullable', 'string', 'max:64'],
            'connector_type' => ['nullable', Rule::in(array_keys($this->catalog->providers()))],
            'profile_id' => ['nullable', 'string'],
            'group_id' => ['nullable', 'string'],
            'category' => ['nullable', 'string'],
            'cursor' => ['nullable', 'string'],
        ]);

        return [...['view' => 'targets', 'query' => null, 'target_id' => null, 'connector_type' => null,
            'profile_id' => null, 'group_id' => null, 'category' => null, 'cursor' => null], ...$data];
    }

    /** @return array<string,mixed> */
    private function profileFields(Request $request): array
    {
        return $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'revision' => ['nullable', 'string'],
            'kind' => ['nullable', Rule::in(['personal', 'workspace'])],
            'scope_mode' => ['required', Rule::in(['all', 'selected'])],
            'audience_mode' => ['nullable', Rule::in(['all', 'selected'])],
            'targets' => ['nullable', 'array'], 'targets.*' => ['required', 'string', 'max:64'],
            'groups' => ['nullable', 'array'], 'groups.*' => ['required', 'string'],
            'connectors' => ['nullable', 'array'], 'connectors.*' => [Rule::in(array_keys($this->catalog->providers()))],
            'query' => ['nullable', 'string'], 'category' => ['nullable', 'string'],
        ]);
    }
}
