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
                await page.getByText('Release notes', {exact: true}).click();
                assert.equal(await page.locator('details[open]').count(), 1);
                assert.equal(await page.locator('input[name=_token]').count(), 1);
                const layout = await page.evaluate(() => ({
                    scroll: document.documentElement.scrollWidth,
                    viewport: window.innerWidth,
                    background: getComputedStyle(document.body).backgroundColor,
                    button: document.querySelector('button[type=submit]').getBoundingClientRect().height,
                    canvas: getComputedStyle(document.documentElement).getPropertyValue('--ui-canvas').trim(),
                }));
                assert.ok(layout.scroll <= layout.viewport + 1, 'Horizontal overflow: ' + width);
                assert.ok(layout.button >= 40, 'Update control is too small');
                assert.ok(layout.canvas, 'Gateway shared UI tokens were not loaded');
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
