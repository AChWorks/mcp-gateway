// Actual Chromium on the isolated HTTPS Owner page. No production credentials.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
    const origin = process.argv[2];
    const browser = await chromium.launch({headless: true});
    try {
        const context = await browser.newContext({ignoreHTTPSErrors: true});
        const page = await context.newPage();
        await page.goto(origin + '/admin/login');
        await page.locator('input[name=email]').fill('qa-owner@example.test');
        await page.locator('input[name=password]').fill('SyntheticOnlineQA!234');
        await page.locator('form button[type=submit]').click();
        await page.waitForURL(url => !url.pathname.endsWith('/login'));
        const backgrounds = {};
        for (const scheme of ['light', 'dark']) {
            await page.emulateMedia({colorScheme: scheme, reducedMotion: 'reduce'});
            for (const width of [360, 768, 1440]) {
                await page.setViewportSize({width, height: 900});
                await page.goto(origin + '/update/');
                await page.getByRole('heading', {name: 'Update MCP Gateway'}).waitFor();
                assert.equal(await page.getByRole('button', {name: 'Update MCP Gateway'}).count(), 1);
                assert.deepEqual(await page.locator('.updater-panel > h2').allTextContents(),
                    ['Versions', 'Update status', 'Release notes']);
                await page.getByRole('heading', {name: 'Release notes', exact: true}).waitFor();
                assert.ok(await page.locator('.release-notes').isVisible(), 'Release notes must be visible');
                assert.ok((await page.locator('.release-notes').textContent()).includes('Synthetic future release'));
                assert.ok(await page.locator('[data-version=installed]').isVisible());
                assert.ok(await page.locator('[data-version=destination]').isVisible());
                assert.equal(await page.locator('input[name=_token]').count(), 1);
                const layout = await page.evaluate(() => ({
                    scroll: document.documentElement.scrollWidth,
                    viewport: window.innerWidth,
                    background: getComputedStyle(document.body).backgroundColor,
                    button: document.querySelector('button[type=submit]').getBoundingClientRect().height,
                    canvas: getComputedStyle(document.documentElement).getPropertyValue('--ui-canvas').trim(),
                    panels: Array.from(document.querySelectorAll('.updater-panel'), node => {
                        const r = node.getBoundingClientRect();
                        return {top: r.top, bottom: r.bottom, left: r.left, right: r.right};
                    }),
                    primary: getComputedStyle(document.querySelector('button[type=submit]')).backgroundColor,
                    secondary: getComputedStyle(document.querySelector('a.button-secondary')).backgroundColor,
                }));
                assert.ok(layout.scroll <= layout.viewport + 1, 'Horizontal overflow: ' + width);
                assert.ok(layout.button >= 40, 'Update control is too small');
                assert.ok(layout.canvas, 'Gateway shared UI tokens were not loaded');
                assert.notEqual(layout.primary, layout.secondary, 'Primary and secondary actions are visually indistinct');
                assert.ok(layout.panels.every((panel, i) => i === 0 || panel.top - layout.panels[i - 1].bottom >= 16),
                    'Adjacent updater panels must have breathing room');
                if (process.env.GATEWAY_UPDATER_SCREENSHOT_DIR) {
                    await page.screenshot({path: process.env.GATEWAY_UPDATER_SCREENSHOT_DIR + '/available-' + width + '-' + scheme + '.png', fullPage: true});
                }
                backgrounds[scheme] = layout.background;
                console.log('PASS: Owner updater Chromium ' + width + 'px ' + scheme + ', shared tokens and responsive action.');
            }
        }
        assert.notEqual(backgrounds.light, backgrounds.dark, 'Dark palette did not change');
        await context.close();
    } finally {
        await browser.close();
    }
})().catch(error => { console.error(error.message); process.exit(1); });
