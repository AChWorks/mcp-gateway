# Admin group and Target assignment workflows

The Owner-only access workspace uses the existing role, global-denial, group and direct-Target rules. The interface does not introduce another permission model or a public MCP access-management API.

## Find the correct context

- **Target groups:** click a group name to open its current member Targets. The group's **Targets**, **Users** and **Restrictions and settings** destinations share the same context.
- **Users:** open a user's **Targets** or **Groups** directly. Account and global restrictions remain separately reachable.
- **Create a group:** enter its name and confirm the current password. Advanced capability restrictions are optional. Continue to its member list to select Targets and users.

A member list starts with assigned items. **Add Targets**, **Add users** or **Assign groups** opens the available list. Search, connector filtering and 50-row pages avoid loading a full fleet into the browser.

## Select explicit items

Use native row checkboxes. **Select this page** covers eligible rows on that page, never all matching or future items. An explicit selection can span pages without a fixed total-count ceiling. Selected-only pages use stable identity order and include unavailable selected identities. The server works in bounded SQL chunks, with all changes and required Activity records committed in one transaction.

The server keeps a temporary selection per acting account, subject, operation and intent. Search, paging, **View selected** and **Review selected changes** submit the current page's checkboxes before continuing and retain choices on other pages. Native navigation without JavaScript follows the same path. The small progressive initializer updates the visible count and page-selection convenience only; it does not authorize or apply a change.

Changing a direct-Target action starts a new selection from the current page. Drafts expire after one hour, retain at most eight contexts, and contain no password. Selection is not a permission grant. Deleted or otherwise unavailable saved identifiers can be removed individually from the draft.

## Review and apply once

The review names the exact selected items in 50-row pages, current and requested states, changed/unchanged counts for the entire selection, and relevant SSH or publishing consequences. Paging retains the same server-owned review; Apply confirms the entire reviewed selection, not only the visible page. The encrypted review expires after ten minutes and is bound to the actor, context, intent, immutable identities and reviewed state.

Enter the current password once to apply the reviewed batch. Relevant SSH changes also require explicit acknowledgement. All selected changes apply together or none do. Missing, stale, blocked or unavailable selections are not silently omitted.

A password error retains the exact existing review and never retains the password. A changed or expired review returns to the saved selection for an explicit new review. Opening a newer review invalidates an older review in another tab; the old tab cannot apply a different selection.

If the browser cannot confirm completion, reopen the member list and inspect saved state before creating another review. The interface never automatically replays an uncertain mutation.

## Read saved User account restrictions

The User Account form loads the saved role, Target scope, human/AI access flags, the optional self-created Target scope toggle and global Deny checks. Its restriction summary distinguishes **Saved**, **Unsaved** and fresh-create **Defaults**, including zero checked controls; existing checked restrictions are visible when reopening the account. Counts describe the current rendered restriction controls, not hidden historical keys or effective permission grants.

An unsuccessful User create/edit save displays a prominent **not saved** alert above the form with the actual errors; the checked choices below are a draft, not proof of persistence. On an existing account, newly checking a Deny key outside the selected role (or a new Deny for Owner) is rejected visibly rather than quietly discarded by role normalization. Uncheck impossible new Deny choices or adjust the role before saving; unchanged saved checks do not block a role downgrade or Owner promotion. A successful edit redirects to the saved account, whose saved checks are loaded afresh from the database.

After a password or validation error, the displayed choices are an unsaved draft. An entirely unchecked list remains empty rather than restoring saved restrictions or fresh-create SSH defaults. Reopen the account to inspect saved state. Checked still means Deny; unchecked controls cannot bypass role ceilings, group/direct Target restrictions, scope or the required Owner SSH confirmation.

In User Create and Edit, the global Deny editor derives **restrictable capabilities** from the currently selected Role. Its separate **Already unavailable in this Role** read-only list explains missing capabilities instead of presenting misleading checkboxes; Owner has no meaningful global Deny controls. **Operator and Administrator are eligible for SSH commands, SFTP read and SFTP write**, so these three controls rightly remain editable, but **new accounts begin with all three SSH Denies checked**. This is intentional fail-closed protection, not evidence that SSH is currently authorized. For an existing SSH-eligible user, checked/unchecked instead reflects saved global Deny state on a fresh GET. Removing one checkbox's Deny is a deliberate *possible grant* only after an Owner-confirmed successful Save for either All or Selected Target scope, subject to all applicable actual Target/Group restrictions and downstream OS authority. A first unsaved promotion from Viewer/Owner to Operator/Administrator presents all three SSH Denies checked in both JavaScript and the native GET preview; subsequent Role switches preserve the owner's own unsaved checkbox choices.

JavaScript updates Role eligibility instantly and temporarily excludes incompatible checkboxes from submission while preserving draft choices if the Role is switched back. Without JavaScript, use **Role preview links** above Create/Edit User: each GET displays the chosen Role's eligible Deny controls without saving; complete the normal form and submit once. Preview navigation discards other unsaved form fields. The existing saved Role and access remain unchanged until successful POST. Stored Denies excluded by a downgraded role remain dormant. Changing from Selected to All while retaining SSH grants requires explicit Owner confirmation; migration preserves previously blocked All-scope SSH rights as ordinary Deny rows. The authoritative update validation still rejects newly submitted ineligible Deny keys (including forged/stale forms). This editor does not grant rights: Selected Target scope, group/direct Deny, SSH Owner confirmation, AI/OAuth admission and specific WordPress publishing grants remain separate. Internal section dividers and the trailing Role-unavailable disclosure use the same shared block-axis spacing as sibling permission editors.

## Interpret access correctly

- Group membership can supply reachability for **Selected targets** users. It does not grant a capability missing from the role or global ceiling.
- **Access self-created Targets** is an explicit Owner-controlled account toggle, default OFF. With **Selected targets** scope, a registered Target's immutable creating user can see/use their own Target **only under existing role and operation permissions**; no group or direct Allow is created. Other users, old Owner-attributed Targets and unrelated Targets are unaffected. Turning the toggle OFF removes this route immediately but preserves explicit/group grants. An open individual Target edit or batch review becomes stale if this account choice changes before applying it; reload and review the current effective scope.
- On upgrade, all legacy Targets are attributed to the oldest existing Owner, whose unrestricted recovery access is unchanged. The migration does not guess any other historical creator or create redundant direct Allow rows. On every future authenticated connector registration, the creator is captured at the transactional registration boundary.
- Group denials accumulate, and a direct Target deny still wins. Removing one group membership does not promise loss of access through another group or All targets scope.
- **Allow direct reachability**, **Deny direct reachability** and **Use inherited reachability** preserve each Target's existing capability denials. Normal bulk Allow does not silently replace an existing direct Deny; use its individual advanced editor to review that exception.
- A scope source is not a complete effective-capability simulation. Disabled accounts remain disabled; All/Selected scope, AI access and global SSH denials are not changed by membership selection. Owners retain unrestricted recovery access.
- Restriction checkboxes visibly say **Deny**. Checked means blocked, not granted.
- Existing group publishing grants may include a Target added to their named dynamic group. Removing a user from a group also removes that membership's publishing grants; reassignment does not restore them automatically.

The application services own fresh authorization, lock ordering, review-state comparison and required transactional Activity for each changed relationship. Controller/session selection and browser controls cannot waive those checks.
