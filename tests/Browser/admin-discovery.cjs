'use strict';
// Actual native forms and responsive layout against the disposable loopback fixture.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { captureAdmin } = require('./admin-render-evidence.cjs');
const base = process.env.GATEWAY_BROWSER_BASE_URL;
if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base || '')) throw Error('Local fixture only');
(async () => {
    const browser = await chromium.launch({headless:true});
    try {
        for (const variant of ['js', 'native']) {
            const context = await browser.newContext({viewport:{width:1440,height:950},javaScriptEnabled:variant==='js'});
            const page = await context.newPage();
            const sshCommandRow = page.getByRole('row').filter({has:page.locator('td code').filter({hasText:/^ssh-command-run$/})});
            const errors = [];
            page.on('pageerror', e => errors.push(e.message));
            const assertLayout = async label => {
                await page.waitForFunction(() => document.readyState === 'complete');
                for (const width of [360, 390, 768, 1440]) {
                    await page.setViewportSize({width,height:950});
                    for (const colorScheme of ['light','dark']) {
                        await page.emulateMedia({colorScheme});
                        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
                        assert.ok(overflow <= 2, JSON.stringify({variant,width,colorScheme,overflow,path:page.url()}));
                        await captureAdmin(page, 'discovery-' + variant + '-' + label, (width === 1440 && colorScheme === 'light') || (width === 390 && colorScheme === 'dark'));
                    }
                }
            };
            assert.equal((await page.goto(base+'/__browser__/discovery/'+variant)).status(),200);
            await page.getByText('Local inventory only. Remote catalogs have not been scanned.').waitFor();
            await assertLayout('inventory');
            await page.getByRole('link',{name:'Browse capabilities'}).click();
            await sshCommandRow.waitFor();
            assert.equal(await sshCommandRow.count(),1);
            await assertLayout('capabilities');
            await sshCommandRow.getByRole('link',{name:'Details'}).click();
            await page.getByRole('heading',{name:'ssh-command-run',exact:true}).waitFor();
            await assertLayout('detail');
            await page.getByRole('link',{name:'Back to results'}).click();
            await page.getByRole('link',{name:'Create profile from explicit filters'}).click();
            await page.getByLabel('Profile name').fill('Browser '+variant);
            await page.getByRole('button',{name:'Create profile',exact:true}).click();
            await page.getByRole('heading',{name:'Edit discovery profile'}).waitFor();
            await page.getByText('Profile selection',{exact:true}).waitFor();
            assert.equal(await page.getByLabel('Target selection').inputValue(),'selected');
            await assertLayout('profile-edit');

            // A second tab must not overwrite the first tab's saved revision.
            const stale = await context.newPage();
            stale.on('pageerror', e => errors.push(e.message));
            await stale.goto(page.url());
            await stale.getByLabel('Profile name').waitFor();
            await page.getByLabel('Profile name').fill('Browser '+variant+' updated');
            await page.getByRole('button',{name:'Save profile',exact:true}).click();
            await page.getByText('Discovery profile saved.',{exact:true}).waitFor();
            await stale.getByLabel('Profile name').fill('Stale '+variant);
            await stale.getByRole('button',{name:'Save profile',exact:true}).click();
            await stale.getByText('The saved profile changed. Current settings are shown; review before saving.').waitFor();
            assert.equal(await stale.getByLabel('Profile name').inputValue(),'Browser '+variant+' updated');
            await captureAdmin(stale, 'discovery-' + variant + '-stale-profile');
            await stale.close();

            await page.getByRole('link',{name:'Back to profiles'}).click();
            await page.getByText('Browser '+variant+' updated',{exact:true}).waitFor();
            await page.getByRole('row').filter({hasText:'Browser '+variant+' updated'}).getByRole('link',{name:'Browse'}).click();
            await page.getByText('Discovery fixture '+variant,{exact:true}).waitFor();
            // Keyboard-accessible scroll container at the narrow breakpoint.
            await page.setViewportSize({width:360,height:950});
            await page.locator('.table-wrap').focus();
            assert.equal(await page.evaluate(() => document.activeElement.classList.contains('table-wrap')),true);

            await page.goto(base+'/admin/discovery?view=operations&target_id=browser-discovery-nospec-'+variant);
            await page.getByText(/Configure an optional OpenAPI description URL/).waitFor();
            await page.getByText('Traversal ended with incomplete coverage.').waitFor();
            await assertLayout('incomplete');
            await page.goto(base+'/admin/discovery?view=operations&target_id=browser-discovery-'+variant+'&cursor=invalid');
            await page.getByRole('link',{name:'Restart search'}).click();
            await sshCommandRow.waitFor();
            assert.equal(await sshCommandRow.count(),1);
            assert.equal(await page.getByLabel('Target ID').inputValue(),'browser-discovery-'+variant);
            assert.deepEqual(errors,[]);
            await context.close();
            console.log('PASS: Discovery '+variant+' local list, exact native detail, saved view and stale recovery, unavailable catalog and cursor restart, keyboard focus, narrow/tablet/desktop and light/dark');
        }
    } finally { await browser.close(); }
})().catch(e=>{ console.error(e.stack||String(e));process.exitCode=1; });
