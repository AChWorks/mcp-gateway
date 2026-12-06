'use strict';

const assert = require('node:assert/strict');

async function confirmOwnerPassword(page, selector, variant) {
    assert.ok(['js', 'native'].includes(variant), 'Expected explicit browser variant.');
    const password = page.locator(selector);
    const approval = password.locator('xpath=ancestor::form[1]').locator('[data-admin-owner-approval-input]:visible');
    // Native response markup may be visible before deferred scripts have
    // initialized. JS confirmation is mandatory; only the no-JS variant
    // intentionally lacks this client-side control.
    await page.waitForLoadState('domcontentloaded');
    if (variant === 'js') await approval.waitFor({state: 'visible'});
    else assert.equal(await approval.count(), 0, 'Native variant has no enhanced Owner confirmation.');
    await password.fill('isolated-browser-password');
    if (variant === 'js') {
        await approval.check();
        assert.equal(await approval.isChecked(), true, 'Explicit Owner confirmation must remain checked.');
    }
}

module.exports = { confirmOwnerPassword };
