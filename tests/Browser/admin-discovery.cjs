'use strict';
// Actual native forms and responsive layout against the disposable loopback fixture.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const base = process.env.GATEWAY_BROWSER_BASE_URL;
if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base || '')) throw Error('Local fixture only');
(async () => {
    const browser = await chromium.launch({headless:true});
    try {
        for (const variant of ['js', 'native']) {
            const context = await browser.newContext({viewport:{width:1440,height:950},javaScriptEnabled:variant==='js'});
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', e => errors.push(e.message));
            const assertLayout = async () => {
                await page.waitForFunction(() => document.readyState === 'complete');
                for (const width of [360, 390, 768, 1440]) {
                    await page.setViewportSize({width,height:950});
                    for (const colorScheme of ['light','dark']) {
                        await page.emulateMedia({colorScheme});
                        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
                        assert.ok(overflow <= 2, JSON.stringify({variant,width,colorScheme,overflow,path:page.url()}));
                    }
                }
            };
            assert.equal((await page.goto(base+'/__browser__/discovery/'+variant)).status(),200);
            await page.getByText('Local inventory only. Remote catalogs have not been scanned.').waitFor();
            await assertLayout();
            await page.getByRole('link',{name:'Browse capabilities'}).click();
            await page.getByText('ssh-command-run',{exact:true}).first().waitFor();
            await assertLayout();
            await page.getByRole('row').filter({has:page.getByText('ssh-command-run',{exact:true})}).getByRole('link',{name:'Details'}).click();
            await page.getByRole('heading',{name:'ssh-command-run',exact:true}).waitFor();
            await assertLayout();
            await page.getByRole('link',{name:'Back to results'}).click();
            await page.getByRole('link',{name:'Create profile from explicit filters'}).click();
            await page.getByLabel('Profile name').fill('Browser '+variant);
            await page.getByRole('button',{name:'Create profile',exact:true}).click();
            await page.getByRole('heading',{name:'Edit discovery profile'}).waitFor();
            await page.getByText('Profile selection',{exact:true}).waitFor();
            assert.equal(await page.getByLabel('Target selection').inputValue(),'selected');
            await assertLayout();
            await page.getByRole('link',{name:'Back to profiles'}).click();
            await page.getByText('Browser '+variant,{exact:true}).waitFor();
            await page.getByRole('row').filter({hasText:'Browser '+variant}).getByRole('link',{name:'Browse'}).click();
            await page.getByText('Discovery fixture '+variant,{exact:true}).waitFor();
            assert.deepEqual(errors,[]);
            await context.close();
            console.log('PASS: Discovery '+variant+' local list, exact native detail, saved view, narrow/tablet/desktop and light/dark');
        }
    } finally { await browser.close(); }
})().catch(e=>{ console.error(e.stack||String(e));process.exitCode=1; });
