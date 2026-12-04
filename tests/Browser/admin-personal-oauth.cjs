'use strict';
// Real Chromium against the existing disposable loopback Laravel fixture.
const assert = require('node:assert/strict');
const {chromium}=require('playwright');
const { captureAdmin } = require('./admin-render-evidence.cjs');
const base=process.env.GATEWAY_BROWSER_BASE_URL;
if(!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base||'')) throw Error('Local fixture only');
const pass=x=>console.log('PASS: '+x);
(async()=>{
  const browser=await chromium.launch({headless:true});
  try {
    for (const variant of ['js','native']) {
      const personal = await browser.newContext({viewport:{width:1440,height:950},javaScriptEnabled:variant==='js'});
      const pp = await personal.newPage();
      const errors=[];
      pp.on('pageerror',e=>errors.push(e.message));
      await personal.route('https://provider.browser.test/personal/authorize**', async route => {
        const u=new URL(route.request().url());
        assert.equal(u.searchParams.get('resource'),'https://mcp.browser.test/personal');
        assert.equal(u.searchParams.get('code_challenge_method'),'S256');
        const cb=new URL(u.searchParams.get('redirect_uri'));
        await route.fulfill({status:302,headers:{location:base+cb.pathname+'?'+new URLSearchParams({state:u.searchParams.get('state'),code:'fixture-personal'})}});
      });
      assert.equal((await pp.goto(base+'/__browser__/personal-oauth/'+variant)).status(),200);
      await pp.locator('#target_id').fill('browser-personal-'+variant);
      await pp.locator('#display_name').fill('Browser Personal OAuth '+variant);
      await pp.locator('#mcp-create-endpoint').fill('https://mcp.browser.test/personal');
      await pp.locator('#mcp-create-auth').selectOption('user_oauth');
      if(variant==='js'){
        assert.equal(await pp.locator('#mcp-create-token').isEnabled(),false);
      }
      await pp.getByRole('button',{name:'Register Target',exact:true}).click();
      const target=base+'/admin/targets/browser-personal-'+variant;
      await pp.waitForURL(url=>url.pathname===new URL(target).pathname);
      await pp.getByRole('link',{name:'Discover provider',exact:true}).click();
      await pp.getByRole('button',{name:'Discover provider',exact:true}).click();
      await pp.getByRole('heading',{name:'Select authorization server'}).waitFor();
      await captureAdmin(pp, 'mcp-' + variant + '-provider-selection');
      await pp.locator('#oauth-issuer').selectOption('https://provider.browser.test/personal');
      await pp.getByRole('button',{name:'Review provider',exact:true}).click();
      await pp.getByRole('heading',{name:'Review discovered provider'}).waitFor();
      // Native navigation can expose headings before the linked stylesheet
      // has loaded. Require the actual production CSS, not an unstyled DOM.
      await pp.waitForFunction(()=>document.readyState==='complete' &&
        getComputedStyle(document.querySelector('.detail-list code')).overflowWrap==='anywhere');
      assert.equal(await pp.locator('#oauth-registration-mode').inputValue(),'cimd');
      for(const width of [360,390,768,1440]){
        await pp.setViewportSize({width,height:950});
        for(const theme of ['light','dark']){
          await pp.emulateMedia({colorScheme:theme});
          const overflow=await pp.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth);
          if(overflow>2) console.error(await pp.evaluate(()=>[...document.querySelectorAll('main *')].filter(el=>el.getBoundingClientRect().right>innerWidth+2).slice(0,10).map(el=>[el.tagName,el.id,el.className,Math.round(el.getBoundingClientRect().width)])));
          assert.ok(overflow<=2,JSON.stringify({variant,width,theme,overflow,page:'provider review'}));
          await captureAdmin(pp, 'mcp-' + variant + '-provider-review', (width === 1440 && theme === 'light') || (width === 390 && theme === 'dark'));
        }
      }
      await pp.locator('#oauth-provider-password').fill('isolated-browser-password');
      const confirm=pp.locator('[data-admin-owner-approval-input]');
      if(await confirm.count()) await confirm.check();
      await pp.getByRole('button',{name:'Save provider configuration'}).click();
      await pp.waitForURL(url=>url.pathname===new URL(target).pathname);
      await pp.getByRole('button',{name:'Link account',exact:true}).click();
      await pp.waitForURL(url=>url.pathname===new URL(target+'/oauth-account').pathname);
      await pp.getByText('Connected',{exact:true}).waitFor();
      assert.ok(!(await pp.content()).includes('browser-personal-access'));
      await pp.getByRole('button',{name:'Test my connection'}).click();
      await pp.getByText('Your account connection was verified using the live catalog. No tool was executed.').first().waitFor();
      await captureAdmin(pp, 'mcp-' + variant + '-account-verified');
      // Rediscovery must keep the existing issuer, but allow intentional review of another.
      await pp.goto(target+'/oauth-provider');
      await pp.getByRole('button',{name:'Discover provider',exact:true}).click();
      await pp.getByRole('heading',{name:'Review discovered provider'}).waitFor();
      assert.equal(await pp.locator('#oauth-issuer').inputValue(),'https://provider.browser.test/personal');
      await pp.locator('#oauth-issuer').selectOption('https://provider.browser.test/alternative');
      await pp.getByRole('button',{name:'Review provider',exact:true}).click();
      await pp.waitForFunction(()=>document.querySelector('#oauth-issuer')?.value==='https://provider.browser.test/alternative' &&
        document.querySelector('[aria-labelledby=provider-review-title]')?.innerText.includes('https://provider.browser.test/alternative/authorize'));
      // Do not save. Returning to the account leaves the original grant untouched.
      await pp.goto(target+'/oauth-account');
      await pp.getByText('Connected',{exact:true}).waitFor();
      await pp.getByText('Disconnect',{exact:true}).first().click();
      await pp.getByLabel('Disconnect my personal account').check();
      await pp.getByRole('button',{name:'Disconnect',exact:true}).click();
      await pp.getByText('Not linked',{exact:true}).waitFor();
      await captureAdmin(pp, 'mcp-' + variant + '-account-disconnected');
      await pp.goto(target+'/oauth-provider');
      await pp.getByRole('button',{name:'Discover provider',exact:true}).click();
      await pp.getByRole('heading',{name:'Review discovered provider'}).waitFor();
      await pp.locator('#oauth-issuer').selectOption('https://provider.browser.test/alternative');
      await pp.getByRole('button',{name:'Review provider',exact:true}).click();
      await pp.waitForFunction(()=>document.querySelector('[aria-labelledby=provider-review-title]')?.innerText.includes('https://provider.browser.test/alternative/authorize'));
      await pp.locator('#oauth-provider-password').fill('isolated-browser-password');
      if(await pp.locator('[data-admin-owner-approval-input]').count()) await pp.locator('[data-admin-owner-approval-input]').check();
      await pp.getByRole('button',{name:'Save provider configuration'}).click();
      await pp.waitForURL(url=>url.pathname===new URL(target).pathname);
      await pp.goto(target+'/oauth-provider');
      assert.ok((await pp.locator('[aria-labelledby=provider-title]').innerText()).includes('https://provider.browser.test/alternative'));

      assert.deepEqual(errors,[]);
      await personal.close();
      pass('personal OAuth '+variant+': native register/review/link/catalog/disconnect, mobile/tablet/desktop and light/dark');
    }
  } finally {await browser.close();}
})().catch(e=>{console.error(e.stack||String(e));process.exitCode=1;});
