'use strict';
// Common rendered-control assertions and opt-in evidence for guarded local
// synthetic fixtures. No field values, tokens or live provider data in logs.
const assert = require('node:assert/strict');
const { mkdirSync } = require('node:fs');
const { join } = require('node:path');

async function assertSharedControlGeometry(page, scenario) {
    const problems = await page.evaluate(() => {
        const root = getComputedStyle(document.documentElement);
        const rem = parseFloat(root.fontSize);
        const raw = root.getPropertyValue('--ui-control-height').trim();
        const min = parseFloat(raw) * (raw.endsWith('rem') ? rem : 1);
        return [...document.querySelectorAll('main input, main select, main textarea')]
            .filter(el => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden'
                && (el.tagName !== 'INPUT' || ['text', 'search', 'url', 'email', 'password', 'number', 'file'].includes(el.type)))
            .flatMap(el => {
                const css = getComputedStyle(el), box = el.getBoundingClientRect();
                return box.height + 1 < min || parseFloat(css.borderTopLeftRadius) < rem * .5
                    || parseFloat(css.borderTopWidth) < 1 || parseFloat(css.paddingLeft) < rem * .3
                    ? [{ id: el.id, type: el.type, height: box.height, minimum: min,
                        radius: css.borderTopLeftRadius, padding: css.paddingLeft, border: css.borderTopWidth }]
                    : [];
            });
    });
    assert.deepEqual(problems, [], 'Shared control anatomy: ' + scenario);
    const unlabelled = await page.evaluate(() => [...document.querySelectorAll('main input, main select, main textarea')]
        .filter(el => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden'
            && !['hidden', 'submit', 'button', 'reset', 'image'].includes(el.type)
            && !el.labels?.length && !el.getAttribute('aria-label')
            && !el.getAttribute('aria-labelledby'))
        .map(el => ({ id: el.id, name: el.name, type: el.type })));
    assert.deepEqual(unlabelled, [], 'Visible controls need accessible labels: ' + scenario);
}

async function captureAdmin(page, scenario, screenshot = true) {
    await page.waitForFunction(() => document.readyState === 'complete'
        && document.querySelector('main'));
    await assertSharedControlGeometry(page, scenario);
    const dimensions = await page.evaluate(() => ({
        width: innerWidth, overflow: document.documentElement.scrollWidth - innerWidth,
        theme: matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light',
        direction: document.documentElement.dir || 'ltr',
    }));
    assert.ok(dimensions.overflow <= 2, 'Admin reflow: ' + scenario + ' ' + JSON.stringify(dimensions));
    const root = process.env.GATEWAY_UI_ARTIFACT_DIR;
    if (!root || !screenshot) return;
    mkdirSync(root, { recursive: true });
    const name = scenario.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    await page.screenshot({
        path: join(root, 'workflow-' + name + '-' + dimensions.width + '-' + dimensions.theme + '-' + dimensions.direction + '.png'),
        fullPage: true,
    });
}

// Measure both controls in the same browser task and viewport. Separate
// Playwright boundingBox calls can straddle focus/scroll or layout changes.
// Report geometry only, never input values or credential-bearing markup.
async function controlBoxes(page, selectors) {
    return page.evaluate(selectors => selectors.map(selector => {
        const matches = document.querySelectorAll(selector);
        if (matches.length !== 1) return null;
        const element = matches[0];
        const rect = element.getBoundingClientRect();
        if (!element.getClientRects().length || !rect.width || !rect.height
            || getComputedStyle(element).visibility !== 'visible') return null;
        return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
    }), selectors);
}

module.exports = { assertSharedControlGeometry, captureAdmin, controlBoxes };
