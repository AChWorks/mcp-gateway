'use strict';

// Native User account round trips use the retained, doubly guarded loopback fixture.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { captureAdmin } = require('./admin-render-evidence.cjs');
const base = process.env.GATEWAY_BROWSER_BASE_URL;
if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base || '')) throw new Error('A local browser fixture is required.');
const ownerPassword = 'Group-Browser-Password!234';
const sshDenials = ['ssh.command.run', 'ssh.file.read', 'ssh.file.write'];
const mcpDenials = ['mcp.tools.execute', 'mcp.tools.inspect'];
const checks = page => page.locator('input[type="checkbox"][name="denied_permissions[]"]');
const checked = page => checks(page).evaluateAll(nodes => nodes.filter(node => node.checked).map(node => node.value).sort());

async function expand(page) {
    const disclosure = page.locator('details.permission-category-collapsible').first();
    if (await disclosure.getAttribute('open') === null) await disclosure.locator(':scope > summary').click();
}
async function setDenials(page, values) {
    await expand(page);
    for (const input of await checks(page).all()) {
        if (await input.isEnabled()) await input.uncheck();
    }
    for (const value of values) {
        const input = page.locator('input[name="denied_permissions[]"][value="' + value + '"]');
        assert.ok(await input.isEnabled(), 'Cannot Deny a role-ineligible capability: ' + value);
        await input.check();
    }
}
async function post(page, name) {
    const consent = page.locator('[data-admin-owner-approval-input]');
    if (await consent.count() && await consent.isVisible()
        && await page.locator('#current_password').inputValue()) {
        await consent.first().check();
    }
    const pending = page.waitForResponse(response => response.request().method() === 'POST'
        && new URL(response.url()).origin === base
        && new URL(response.url()).pathname.startsWith('/admin/users'));
    await page.getByRole('button', { name, exact: true }).click();
    const response = await pending;
    assert.equal(response.status(), 302, 'User submission must retain native POST/redirect/GET.');
    assert.ok(response.request().isNavigationRequest());
    assert.ok(new URLSearchParams(response.request().postData()).get('_token'));
    await page.waitForLoadState('networkidle');
}
async function reopen(page, name) {
    await page.getByRole('link', { name: 'Back to users', exact: true }).click();
    await page.getByRole('link', { name: 'Manage ' + name, exact: true }).click();
    await page.getByRole('heading', { name, exact: true }).waitFor();
}
async function assertGlobalDenyChoice(page, key, denied) {
    const checkbox = page.locator('input[name="denied_permissions[]"][value="' + key + '"]');
    const choice = checkbox.locator('..').locator('.permission-choice');
    assert.equal(await checkbox.isChecked(), denied);
    assert.equal(await choice.locator('[data-global-deny-choice="denied"]').isVisible(), denied);
    assert.equal(await choice.locator('[data-global-deny-choice="not-denied"]').isVisible(), !denied);
}
async function assertSectionSpacing(page, label) {
    const layout = await page.evaluate(() => {
        const root = document.querySelector('[data-user-role-restrictions]');
        if (!root) return null;
        const visible = node => getComputedStyle(node).display !== 'none';
        const categories = [...root.querySelectorAll(':scope > .permission-category')].filter(visible);
        const gaps = categories.slice(1).map((section, index) =>
            section.getBoundingClientRect().top - categories[index].getBoundingClientRect().bottom);
        const details = root.querySelector('[data-user-role-unavailable]');
        const unavailableGap = details && visible(details) && categories.length
            ? details.getBoundingClientRect().top - categories.at(-1).getBoundingClientRect().bottom
            : null;
        return { gaps, unavailableGap };
    });
    assert.ok(layout && layout.gaps.length >= 2, label + ': expected visible permission sections');
    layout.gaps.forEach(gap => assert.ok(gap >= 12,
        label + ': divider must have breathing room above it (measured ' + gap + 'px)'));
    assert.ok(layout.unavailableGap !== null && layout.unavailableGap >= 12,
        label + ': Role-unavailable disclosure must be separated (measured ' + layout.unavailableGap + 'px)');
}

async function state(page, expected) {
    assert.equal(await page.locator('#role').inputValue(), expected.role);
    assert.equal(await page.locator('#target_scope_mode').inputValue(), expected.scope);
    assert.equal(await page.locator('#access_enabled').isChecked(), expected.enabled);
    assert.equal(await page.locator('#ai_access_enabled').isChecked(), expected.ai);
    assert.deepEqual(await checked(page), [...expected.denials].sort());
}
async function assertRestrictionSummary(page, status, count) {
    const counter = page.locator('#user-permission-restrictions > summary [data-user-checked-count]');
    assert.equal(await counter.innerText(), status + ': ' + count + ' checked',
        'Restriction counter must truthfully reflect persisted/default/unsaved draft state');
}

async function run(browser, javaScriptEnabled) {
    const suffix = javaScriptEnabled ? 'JS' : 'native';
    const context = await browser.newContext({ javaScriptEnabled,
        viewport: { width: javaScriptEnabled ? 1440 : 390, height: 1000 }, reducedMotion: 'reduce' });
    const page = await context.newPage();
    const errors = [], external = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => { if (new URL(request.url()).origin !== base) external.push(request.url()); });
    // Discarding an unsaved error draft is deliberate in the fresh-GET no-mutation check.
    page.on('dialog', dialog => dialog.accept());
    try {
        assert.equal((await page.goto(base + '/__browser__/group-workflows/owner')).status(), 200);
        await page.goto(base + '/admin/users/create');
        await assertRestrictionSummary(page, 'Defaults', sshDenials.length + mcpDenials.length);
        const name = 'Browser saved user ' + suffix;
        const email = 'browser-saved-user-' + suffix.toLowerCase() + '@example.test';
        const saved = [...sshDenials, ...mcpDenials, 'activity.view', 'targets.view'];
        await page.locator('#name').fill(name);
        await page.locator('#email').fill(email);
        await page.locator('#password').fill('User-Browser-Password!234');
        await page.locator('#password_confirmation').fill('User-Browser-Password!234');
        await page.locator('#role').selectOption('operator');
        await page.locator('#target_scope_mode').selectOption('selected');
        await page.locator('#access_enabled').check();
        await page.locator('#ai_access_enabled').check();

        // Rejected Create with nonzero Deny draft: JavaScript must never
        // relabel flashed Unsaved input as Defaults.
        await setDenials(page, saved);
        await page.locator('#current_password').fill('Wrong-Owner-Password!234');
        await post(page, 'Create user');
        assert.equal(await page.locator('[data-user-save-failed]').count(), 1);
        assert.equal(await page.locator('#current_password-error').count(), 1);
        await assertRestrictionSummary(page, 'Unsaved', saved.length);

        // Ordinary validation rejection with explicitly empty Deny draft.
        // Password inputs are intentionally NOT flashed after a failed POST.
        await setDenials(page, []);
        await page.locator('#password').fill('User-Browser-Password!234');
        await page.locator('#password_confirmation').fill('Mismatched-User-Password!234');
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Create user');
        assert.equal(await page.locator('[data-user-save-failed]').count(), 1);
        assert.equal(await page.locator('#password-error').count(), 1);
        await assertRestrictionSummary(page, 'Unsaved', 0);
        await page.goto(base + '/admin/users');
        assert.equal(await page.getByRole('link', { name: 'Manage ' + name, exact: true }).count(), 0,
            'Rejected Create must not persist an account');
        await page.goto(base + '/admin/users/create');
        await assertRestrictionSummary(page, 'Defaults', sshDenials.length + mcpDenials.length);

        // A subsequent successful Create must use only the fresh form.
        await page.locator('#name').fill(name);
        await page.locator('#email').fill(email);
        await page.locator('#password').fill('User-Browser-Password!234');
        await page.locator('#password_confirmation').fill('User-Browser-Password!234');
        await page.locator('#role').selectOption('operator');
        await page.locator('#target_scope_mode').selectOption('selected');
        await page.locator('#access_enabled').check();
        await page.locator('#ai_access_enabled').check();
        await setDenials(page, saved);
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Create user');
        await page.getByRole('heading', { name, exact: true }).waitFor();
        // Native PRG can temporarily expose a one-time result query until
        // deferred navigation JS removes it. A saved canonical edit link must
        // never reuse that consumed token or turn preview_role into its value.
        const canonicalEdit = new URL(page.url());
        canonicalEdit.searchParams.delete('_admin_feedback');
        const editUrl = canonicalEdit.href;
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });
        await assertRestrictionSummary(page, 'Saved', saved.length);
        await reopen(page, name);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });
        await assertRestrictionSummary(page, 'Saved', saved.length);

        // GET Role preview is not persisted even with JavaScript enabled.
        await page.goto(editUrl + '?preview_role=administrator');
        assert.equal(await page.locator('#role').inputValue(), 'administrator');
        await assertRestrictionSummary(page, 'Unsaved', saved.length);
        await page.goto(editUrl);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });
        await assertRestrictionSummary(page, 'Saved', saved.length);
        // An unavailable role capability is not offered as a checkbox and
        // cannot enter a normal form submission. The original server guard
        // still rejects crafted ineligible requests in PHP feature tests.
        const userManage = page.locator('input[name="denied_permissions[]"][value="users.manage"]');
        const targetCreate = page.locator('input[name="denied_permissions[]"][value="targets.create"]');
        const sshCommand = page.locator('input[name="denied_permissions[]"][value="ssh.command.run"]');
        assert.ok(await userManage.isDisabled(), 'Operator cannot edit users.manage Deny');
        assert.equal(await userManage.locator('..').getAttribute('hidden'), '');
        assert.equal(await page.locator('[data-user-role-unavailable-item] code')
            .filter({ hasText: /^users\.manage$/ }).count(), 1);

        if (javaScriptEnabled) {
            await page.locator('#role').selectOption('administrator');
            assert.ok(await targetCreate.isEnabled(), 'Administrator can Deny targets.create');
            assert.ok(await userManage.isDisabled(), 'Administrator still cannot manage users');
            assert.equal(await page.locator('[data-user-permission-state="editing"]').count(), 1);
            await targetCreate.check();
            await page.locator('#role').selectOption('operator');
            assert.ok(await targetCreate.isDisabled());
            assert.ok(await targetCreate.isChecked(), 'Temporary draft returns when original Role is selected');
            const submitted = await page.locator('form[data-user-role-form]').evaluate(form =>
                new FormData(form).getAll('denied_permissions[]'));
            assert.ok(!submitted.includes('targets.create'), 'Role-ineligible Deny is never submitted');
            await page.locator('#role').selectOption('administrator');
            assert.ok(await targetCreate.isChecked(), 'Allowed draft restored when switching Role back');
            await targetCreate.uncheck();
            await page.locator('#role').selectOption('viewer');
            assert.ok(await sshCommand.isDisabled(), 'Viewer cannot edit SSH Deny');
            await page.locator('#role').selectOption('owner');
            assert.ok(await targetCreate.isDisabled(), 'Owner cannot set global Deny');
            assert.equal(await page.locator('[data-user-role-owner-note]').isVisible(), true);
            assert.equal(await page.locator('[data-user-role-unavailable]').isVisible(), false);
            assert.deepEqual(await page.locator('form[data-user-role-form]').evaluate(form =>
                new FormData(form).getAll('denied_permissions[]')), [],
                'Owner does not submit inapplicable Deny choices');
            await page.locator('#role').selectOption('operator');
            assert.ok(await sshCommand.isEnabled(), 'Operator can edit SSH Deny');
            assert.ok(await userManage.isDisabled());
            assert.deepEqual(await checked(page), [...saved].sort(), 'Role round trip retains unsaved checkbox state');
        }

        // The changed two-section permission presentation and its long
        // identifiers must reflow without horizontal document overflow.
        const roleViewport = page.viewportSize();
        for (const width of [360, 390, 768, 1366]) {
            for (const theme of ['light', 'dark']) {
                await page.setViewportSize({ width, height: 950 });
                await page.emulateMedia({ colorScheme: theme });
                const layout = await page.evaluate(() => {
                    const panel = document.querySelector('[data-user-role-restrictions]');
                    const region = panel.getBoundingClientRect();
                    return {
                        document: document.documentElement.scrollWidth,
                        viewport: document.documentElement.clientWidth,
                        panel: { x: region.x, right: region.right, width: region.width },
                        rowCount: [...panel.querySelectorAll('[data-user-role-choice]')]
                            .filter(el => !el.hidden && getComputedStyle(el).display !== 'none').length,
                    };
                });
                assert.ok(layout.document <= layout.viewport,
                    'Permission UI creates no overflow at ' + width + ' ' + theme);
                assert.ok(layout.panel.width > 170 && layout.panel.x >= -1
                    && layout.panel.right <= width + 2,
                    'Permission UI fits viewport at ' + width + ' ' + theme);
                assert.ok(layout.rowCount > 0, 'Role-capable controls remain visible');
                await assertSectionSpacing(page, 'Operator ' + width + 'px ' + theme);
                await captureAdmin(page, 'user-' + suffix + '-operator', (width === 1366 && theme === 'light') || (width === 390 && theme === 'dark'));
            }
        }
        await page.setViewportSize(roleViewport);
        await page.emulateMedia({ colorScheme: 'light' });

        // Unchecking a saved SSH Deny without the explicit confirmation also
        // returns a draft; a later list -> Account visit must show only saved
        // restrictions, never an apparent temporary grant.
        await page.locator('input[name="denied_permissions[]"][value="ssh.file.read"]').uncheck();
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        assert.equal(await page.locator('[data-user-save-failed]').count(), 1);
        assert.deepEqual(await checked(page), saved.filter(value => value !== 'ssh.file.read').sort());
        await assertRestrictionSummary(page, 'Unsaved', saved.length - 1);
        const originalViewport = page.viewportSize();
        for (const width of [390, 768, 1366]) {
            for (const theme of ['light', 'dark']) {
                await page.setViewportSize({ width, height: 950 });
                await page.emulateMedia({ colorScheme: theme });
                const geometry = await page.evaluate(() => ({
                    viewport: document.documentElement.clientWidth,
                    document: document.documentElement.scrollWidth,
                    alert: document.querySelector('[data-user-save-failed]').getBoundingClientRect().toJSON(),
                }));
                assert.ok(geometry.document <= geometry.viewport, 'No overflow at ' + width + ' ' + theme);
                assert.ok(geometry.alert.width > 180 && geometry.alert.x >= -1,
                    'Account save banner stays in flow at ' + width + ' ' + theme);
            }
        }
        await page.setViewportSize(originalViewport);
        await page.emulateMedia({ colorScheme: 'light' });
        await reopen(page, name);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });
        await page.locator('input[name="denied_permissions[]"][value="activity.view"]').uncheck();
        await assertGlobalDenyChoice(page, 'activity.view', false);
        await page.locator('input[name="denied_permissions[]"][value="activity.view"]').check();
        await assertGlobalDenyChoice(page, 'activity.view', true);

        // A failed password confirmation must display the empty draft, never saved/default Deny checks.
        await setDenials(page, []);
        await assertGlobalDenyChoice(page, 'activity.view', false);
        await page.locator('#access_enabled').uncheck();
        await page.locator('#ai_access_enabled').uncheck();
        await page.locator('#current_password').fill('Wrong-Owner-Password!234');
        await post(page, 'Save user access');
        assert.equal(await page.locator('#current_password-error').count(), 1);
        await state(page, { role: 'operator', scope: 'selected', enabled: false, ai: false, denials: [] });
        assert.equal(await page.locator('[data-user-permission-state="submitted"]').count(), 1);
        await assertRestrictionSummary(page, 'Unsaved', 0);
        await assertGlobalDenyChoice(page, 'activity.view', false);
        await page.goto(editUrl);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });
        assert.equal(await page.locator('[data-user-permission-state="saved"]').count(), 1);
        await assertRestrictionSummary(page, 'Saved', saved.length);
        await assertGlobalDenyChoice(page, 'activity.view', true);
        assert.notEqual(await page.locator('#user-permission-restrictions').getAttribute('open'), null);

        // Server validation is reached through valid native inputs with a mismatched password pair.
        await setDenials(page, []);
        await page.locator('#password').fill('Changed-User-Password!234');
        await page.locator('#password_confirmation').fill('Mismatched-User-Password!234');
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        assert.equal(await page.locator('#password-error').count(), 1);
        assert.deepEqual(await checked(page), []);
        await assertGlobalDenyChoice(page, 'activity.view', false);
        assert.equal(await page.locator('[data-user-permission-state="submitted"]').count(), 1);
        await assertRestrictionSummary(page, 'Unsaved', 0);
        await assertGlobalDenyChoice(page, 'activity.view', false);
        await page.goto(editUrl);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: true, denials: saved });

        // Positive flag/role/scope changes survive a real save and list → Account navigation.
        await page.locator('#role').selectOption('administrator');
        await page.locator('#target_scope_mode').selectOption('all');
        await page.locator('#access_enabled').uncheck();
        await page.locator('#ai_access_enabled').uncheck();
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        await reopen(page, name);
        await state(page, { role: 'administrator', scope: 'all', enabled: false, ai: false, denials: saved });

        // An intentionally empty SAVED set requires the existing explicit Owner SSH review.
        // Native role transitions use the actual rendered permission review for that role.
        if (javaScriptEnabled) {
            await page.locator('#role').selectOption('operator');
        } else {
            await page.locator('noscript a[href*="preview_role=operator"]').click();
            await page.waitForLoadState('networkidle');
        }
        await page.locator('#target_scope_mode').selectOption('selected');
        await setDenials(page, []);
        await page.locator('#confirm_ssh_permission_changes').check();
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        await reopen(page, name);
        await state(page, { role: 'operator', scope: 'selected', enabled: false, ai: false, denials: [] });
        await assertRestrictionSummary(page, 'Saved', 0);
        assert.equal(await page.locator('[data-user-permission-state="saved"]').count(), 1);
        await assertGlobalDenyChoice(page, 'activity.view', false);
        if (!javaScriptEnabled) {
            // A GET-only Role preview is the native fallback for a Role
            // transition: it changes just the displayed form, never storage.
            await page.goto(editUrl);
            await page.locator('noscript a[href*="preview_role=administrator"]').click();
            await page.waitForLoadState('networkidle');
            assert.equal(await page.locator('#role').inputValue(), 'administrator');
            assert.ok(await page.locator('input[value="targets.create"][name="denied_permissions[]"]').isEnabled());
            const previewViewport = page.viewportSize();
            await page.setViewportSize({ width: 360, height: 850 });
            assert.ok(await page.evaluate(() => document.documentElement.scrollWidth
                <= document.documentElement.clientWidth), 'Native Role preview fits 360px');
            await page.setViewportSize(previewViewport);
            assert.equal(await page.locator('[data-user-permission-state="editing"]').count(), 1);
            await assertRestrictionSummary(page, 'Unsaved', 0);
            await page.locator('#confirm_ssh_permission_changes').check();
            await page.locator('#current_password').fill(ownerPassword);
            await post(page, 'Save user access');
            await reopen(page, name);
            await state(page, { role: 'administrator', scope: 'selected', enabled: false, ai: false, denials: [] });
        }
        // An account demoted to Viewer has no stored SSH Denies. On first
        // promotion back to an SSH-capable Role, form controls must start DENIED,
        // not display three unsolicited grants. Native preview must agree.
        await page.goto(editUrl);
        if (javaScriptEnabled) {
            await page.locator('#role').selectOption('viewer');
        } else {
            await page.locator('noscript a[href*="preview_role=viewer"]').click();
            await page.waitForLoadState('networkidle');
        }
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        await reopen(page, name);
        await state(page, { role: 'viewer', scope: 'selected', enabled: false, ai: false, denials: [] });
        assert.equal(await page.locator('input[value="ssh.command.run"][name="denied_permissions[]"]').isDisabled(), true);

        if (javaScriptEnabled) {
            await page.locator('#role').selectOption('operator');
            await assertRestrictionSummary(page, 'Unsaved', 4);
            for (const key of [...sshDenials, 'mcp.tools.execute']) {
                const input = page.locator('input[name="denied_permissions[]"][value="' + key + '"]');
                assert.ok(await input.isChecked(), key + ' initially denied after Viewer promotion');
                assert.ok(await input.isEnabled(), key + ' editable by Owner');
            }
            await assertSectionSpacing(page, 'Viewer-to-Operator role change');
            await captureAdmin(page, 'user-js-promotion');
            const sftpRead = page.locator('input[name="denied_permissions[]"][value="ssh.file.read"]');
            await sftpRead.uncheck();
            await page.locator('#role').selectOption('viewer');
            await page.locator('#role').selectOption('operator');
            assert.equal(await sftpRead.isChecked(), false,
                'Deliberate unsaved SSH draft survives a later Role round trip');
            await assertRestrictionSummary(page, 'Unsaved', 3);
        } else {
            await page.locator('noscript a[href*="preview_role=operator"]').click();
            await page.waitForLoadState('networkidle');
            await assertRestrictionSummary(page, 'Unsaved', 4);
            for (const key of [...sshDenials, 'mcp.tools.execute']) {
                assert.ok(await page.locator('input[name="denied_permissions[]"][value="' + key + '"]').isChecked(),
                    key + ' defaults to DENY on native Viewer-to-Operator preview');
            }
            await assertSectionSpacing(page, 'Native Viewer-to-Operator preview');
        }
        await page.goto(editUrl);
        await state(page, { role: 'viewer', scope: 'selected', enabled: false, ai: false, denials: [] });

        // Do not follow a preview link here: reproduce native Role select
        // -> unrelated validation error -> corrected retry. JS intentionally
        // reviews the new Role and unchecks execute, while native has no
        // newly eligible checkbox until the server renders the failed draft.
        const reviewedRole = page.locator('input[name="generic_mcp_reviewed_role"]');
        await page.locator('#role').selectOption('operator');
        if (javaScriptEnabled) {
            assert.equal(await reviewedRole.inputValue(), 'operator');
            await page.locator('input[value="mcp.tools.execute"][name="denied_permissions[]"]').uncheck();
        } else {
            assert.equal(await reviewedRole.inputValue(), 'viewer');
            assert.ok(await page.locator('input[value="mcp.tools.execute"][name="denied_permissions[]"]').isDisabled());
        }
        await page.locator('#current_password').fill('Wrong-Owner-Password!234');
        await post(page, 'Save user access');
        assert.equal(await page.locator('#current_password-error').count(), 1);
        assert.equal(await reviewedRole.inputValue(), 'operator');
        const executionDeny = page.locator('input[value="mcp.tools.execute"][name="denied_permissions[]"]');
        assert.equal(await executionDeny.isChecked(), !javaScriptEnabled);
        assert.ok(await executionDeny.isEnabled());
        const corrected = [...sshDenials, ...(javaScriptEnabled ? [] : ['mcp.tools.execute'])];
        await setDenials(page, corrected);
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Save user access');
        await reopen(page, name);
        await state(page, { role: 'operator', scope: 'selected', enabled: false, ai: false, denials: corrected });

        // Same native mismatch on a fresh Create form; compare a deliberately
        // reviewed JS removal. Both retry the real server-rendered controls.
        const retryName = 'Browser role retry ' + suffix;
        await page.goto(base + '/admin/users/create?preview_role=viewer');
        await page.locator('#name').fill(retryName);
        await page.locator('#email').fill('browser-role-retry-' + suffix.toLowerCase() + '@example.test');
        await page.locator('#password').fill('User-Browser-Password!234');
        await page.locator('#password_confirmation').fill('User-Browser-Password!234');
        await page.locator('#role').selectOption('operator');
        if (javaScriptEnabled) {
            await expand(page);
            await page.locator('input[value="mcp.tools.execute"][name="denied_permissions[]"]').uncheck();
        } else {
            assert.equal(await reviewedRole.inputValue(), 'viewer');
        }
        await page.locator('#current_password').fill('Wrong-Owner-Password!234');
        await post(page, 'Create user');
        assert.equal(await page.locator('#current_password-error').count(), 1);
        assert.equal(await reviewedRole.inputValue(), 'operator');
        assert.equal(await executionDeny.isChecked(), !javaScriptEnabled);
        assert.ok(await page.locator('input[value="mcp.tools.inspect"][name="denied_permissions[]"]').isChecked());
        const createCorrected = [...corrected, 'mcp.tools.inspect'];
        await setDenials(page, createCorrected);
        await page.locator('#password').fill('User-Browser-Password!234');
        await page.locator('#password_confirmation').fill('User-Browser-Password!234');
        await page.locator('#current_password').fill(ownerPassword);
        await post(page, 'Create user');
        await reopen(page, retryName);
        await state(page, { role: 'operator', scope: 'selected', enabled: true, ai: false, denials: createCorrected });
        console.log('PASS: native unreviewed Role failure/retry and deliberate reviewed JS draft preservation on both Edit and Create; ' + suffix);

        // Group editors reuse the same permission-category divider style,
        // but must not inherit User role-specific SSH control initialization.
        await page.goto(base + '/admin/target-groups/create');
        const groupGap = await page.evaluate(() => {
            const visible = [...document.querySelectorAll('.permission-category')]
                .filter(node => getComputedStyle(node).display !== 'none');
            return visible.length >= 2
                ? visible[1].getBoundingClientRect().top - visible[0].getBoundingClientRect().bottom
                : null;
        });
        assert.ok(groupGap !== null && groupGap >= 12,
            'Shared Target Group permission divider has breathing room: ' + groupGap);
        assert.deepEqual(errors, []);
        assert.deepEqual(external, []);
        console.log('PASS: User Create/Edit safe SSH defaults, first Viewer-to-Operator promotion with new MCP execute denied, draft preservation, native Role preview, shared section/card spacing, Group sibling spacing, save/reopen and unsaved/failure recovery; ' + suffix);
    } finally { await context.close(); }
}
(async () => {
    const browser = await chromium.launch({ headless: true });
    try { await run(browser, true); await run(browser, false); }
    finally { await browser.close(); }
})().catch(error => {
    console.error('FAIL: User saved-state browser regression:', error.stack || error.message);
    process.exitCode = 1;
});
