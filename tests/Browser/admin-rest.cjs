'use strict';
// Existing disposable loopback fixture; all provider traffic is mocked.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const { captureAdmin } = require('./admin-render-evidence.cjs');
const { confirmOwnerPassword } = require('./admin-form-actions.cjs');
const base = process.env.GATEWAY_BROWSER_BASE_URL;
if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base || '')) throw Error('Local fixture only');

async function layout(page, label) {
    await page.waitForLoadState('load');
    await page.locator('main').waitFor({state: 'visible'});
    for (const width of [360, 390, 768, 1440]) {
        await page.setViewportSize({width, height: 950});
        for (const colorScheme of ['light', 'dark']) {
            await page.emulateMedia({colorScheme});
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            assert.ok(overflow <= 2, JSON.stringify({label, width, colorScheme, overflow}));
            await captureAdmin(page, 'rest-' + label, (width === 1440 && colorScheme === 'light') || (width === 390 && colorScheme === 'dark'));
        }
    }
}

async function manualProviderHelp(page, mode, variant) {
    await page.getByRole('heading', {name: 'Manual provider configuration', exact: true}).waitFor();
    const help = page.locator('section[aria-labelledby="provider-config"] > .field-help');
    const personalHelp = /Manual authorization-code setup requires PKCE S256 support/;
    const serviceHelp = 'Enter the documented issuer and token endpoint. Use the registered client ID and the client authentication method configured at the provider.';
    assert.equal(await help.count(), 1);
    const copy = await help.innerText();
    if (mode === 'user_oauth') {
        assert.match(copy, personalHelp);
        assert.match(copy, /issuer-bound callback URL/);
        assert.ok(!copy.includes(serviceHelp));
        assert.equal(await page.locator('#rest-oauth-authorization_endpoint').count(), 1);
    } else {
        assert.equal(copy, serviceHelp);
        assert.doesNotMatch(copy, /PKCE|callback/i);
        assert.equal(await page.locator('#rest-oauth-authorization_endpoint').count(), 0);
    }
    assert.equal(await page.locator('#rest-oauth-token_endpoint').count(), 1);
    await layout(page, variant + ' ' + mode + ' manual provider');
}

async function serviceWorkflow(page, variant) {
    const id = 'browser-rest-service-' + variant;
    const target = base + '/admin/targets/' + id;
    const ledger = path.join(process.env.LARAVEL_STORAGE_PATH, 'rest-service-events');
    const events = () => fs.existsSync(ledger) ? fs.readFileSync(ledger, 'utf8').trim().split('\n').filter(Boolean) : [];
    let offset = events().length;
    const expectEvents = expected => {
        const now = events();
        assert.deepEqual(now.slice(offset), expected, 'Unexpected service provider effects');
        offset = now.length;
    };
    const absentSecrets = async () => {
        const html = await page.content();
        for (const value of ['browser-service-secret-first','browser-service-secret-second','browser-service-secret-bad',
            'browser-service-token-first','browser-service-token-second']) assert.ok(!html.includes(value), 'Service credential appeared in HTML');
    };
    const atTarget = () => page.waitForURL(url => url.pathname === new URL(target).pathname);
    const verify = async expected => {
        await page.getByRole('button', {name: 'Verify configured GET request'}).click();
        await page.getByText(expected, {exact: true}).first().waitFor();
        await absentSecrets();
    };
    const configure = async (secret, discover, expected) => {
        await page.getByRole('link', {name: 'OAuth provider settings'}).click();
        if (discover) {
            await page.locator('#rest-discovery-issuer').fill('https://provider.browser.test/rest-service');
            await page.getByRole('button', {name: 'Discover provider', exact: true}).click();
            await page.getByRole('heading', {name: 'Review discovered provider'}).waitFor();
            expectEvents(['metadata']);
        } else {
            await manualProviderHelp(page, 'client_credentials', variant);
            await page.locator('#rest-oauth-issuer').fill('https://provider.browser.test/rest-service');
            await page.locator('#rest-oauth-token_endpoint').fill('https://provider.browser.test/rest-service/token');
        }
        assert.equal(await page.locator('#rest-oauth-oauth_client_secret').inputValue(), '');
        assert.equal(await page.locator('#rest-oauth-authorization_endpoint').count(), 0);
        await page.locator('#rest-oauth-client_id').fill('fixture-service');
        await page.locator('#rest-oauth-client-auth').selectOption('client_secret_basic');
        await page.locator('#rest-oauth-scopes').fill('read');
        if (secret !== null) await page.locator('#rest-oauth-oauth_client_secret').fill(secret);
        await confirmOwnerPassword(page, '#rest-oauth-current_password', variant);
        await page.getByRole('button', {name: 'Save provider configuration'}).click();
        await page.getByText(expected, {exact: true}).first().waitFor();
        await absentSecrets();
        expectEvents([]);
    };
    const saved = 'OAuth provider settings saved. This is not an API connection test.';
    const success = 'Configured read-only GET verification succeeded (HTTP 200).';
    await page.goto(base + '/admin/targets/create?connector_type=generic_rest');
    const field = name => page.locator('#rest-create-' + name);
    await page.locator('#target_id').fill(id);
    await page.locator('#display_name').fill('Browser REST service ' + variant);
    await field('rest_base_url').fill('https://rest.browser.test/service');
    await field('rest_auth_mode').selectOption('client_credentials');
    await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
    await field('rest_probe_path').fill('/health');
    await confirmOwnerPassword(page, '#rest-create-current_password', variant);
    await page.getByRole('button', {name: 'Register Target', exact: true}).click();
    await atTarget();
    assert.equal(await page.getByRole('link',{name:'Your connection',exact:true}).count(),0);
    assert.equal(await page.getByRole('button',{name:'Verify configured GET request'}).count(),0);
    expectEvents([]);
    // Missing secret is a real server-side validation failure. Saving does
    // not acquire a token or execute a downstream GET.
    await configure(null, false, 'OAuth provider setup could not complete. Review the settings and diagnostic reference.');
    await page.goto(target);
    await configure('browser-service-secret-first', true, saved);
    await atTarget();
    await verify(success);
    expectEvents(['token-first','health-first']);
    await verify(success);
    expectEvents(['health-first']);
    // Identical rediscovery with blank secret must retain the same grant.
    await configure(null, true, saved);
    await verify(success);
    expectEvents(['health-first']);
    // Replacement invalidates the prior grant. A rejected token request
    // must not dispatch the protected GET or silently reuse the old token.
    await configure('browser-service-secret-bad', true, saved);
    await verify('REST connection check failed: oauth_invalid_client.');
    expectEvents(['token-rejected']);
    await configure('browser-service-secret-second', true, saved);
    await verify(success);
    expectEvents(['token-second','health-second']);
    await layout(page, variant + ' service verified');
    await page.getByText('Remove stored credentials (advanced)',{exact:true}).click();
    await page.getByRole('button',{name:'Delete stored REST credentials'}).click();
    await page.getByText(/Stored REST credentials were removed locally/).first().waitFor();
    assert.equal(await page.getByRole('button',{name:'Verify configured GET request'}).count(),0);
    await absentSecrets();
    expectEvents([]);
    await page.getByRole('link',{name:'OAuth provider settings'}).click();
    assert.equal(await page.locator('#rest-oauth-oauth_client_secret').inputValue(),'');
    await page.getByText('Not configured',{exact:true}).first().waitFor();
    console.log('PASS: REST service ' + variant + ': server validation, discovery, blank retention, rotation, rejected token/no GET, recovery, local disconnect, no secret echo');
}

// Presentation-only coverage for the independent document credential.
async function documentEditor(page, variant) {
    const id = 'browser-rest-document-' + variant;
    const target = base + '/admin/targets/' + id;
    const create = name => page.locator('#rest-create-' + name);
    await page.goto(base + '/admin/targets/create?connector_type=generic_rest');
    await page.locator('#target_id').fill(id);
    await page.locator('#display_name').fill('Browser REST document ' + variant);
    await create('rest_base_url').fill('https://rest.browser.test/v1');
    await create('rest_auth_mode').selectOption('bearer');
    await create('rest_auth_secret').fill('browser-document-api-fixture');
    await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
    await create('rest_spec_source').selectOption('url');
    await create('rest_spec_url').fill('https://rest.browser.test/openapi.json');
    const tls = page.locator('input[type=checkbox][name=rest_verify_tls]');
    const docTls = page.locator('input[type=checkbox][name=rest_spec_verify_tls]');
    assert.equal(await tls.isChecked(), true);
    if (variant === 'js') {
        assert.equal(await docTls.isVisible(), false);
        await create('rest_spec_url').fill('https://rest.browser.test:4040/openapi.json');
        assert.equal(await docTls.isVisible(), true);
        await create('rest_spec_url').fill('https://rest.browser.test/openapi.json');
        await create('rest_base_url').fill('http://rest.browser.test/v1');
        assert.equal(await tls.isVisible(), false);
        await create('rest_base_url').fill('https://rest.browser.test/v1');
    }
    assert.equal(await create('rest_spec_timeout').getAttribute('placeholder'), '60');
    await create('rest_spec_timeout').fill('85');
    await tls.uncheck();
    await create('rest_doc_auth_mode').selectOption('api_key');
    await create('rest_doc_key_name').fill('X-Document-Fixture');
    await create('rest_doc_auth_secret').fill('browser-document-value-fixture');
    assert.equal(await page.locator('input[name="rest_doc_reuse_saved_credential"]').count(), 0);
    await confirmOwnerPassword(page, '#rest-create-current_password', variant);
    await page.getByRole('button', {name: 'Register Target', exact: true}).click();
    await page.waitForURL(url => url.pathname === new URL(target).pathname);
    await page.goto(target + '/edit?section=api-connection');
    await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
    assert.equal(await tls.isChecked(), false);
    assert.equal(await page.locator('#rest-edit-rest_spec_timeout').inputValue(), '85');
    const apiReuse = page.getByLabel('Reuse saved credential for compatible connection changes', {exact: true});
    const docReuse = page.getByLabel('Reuse saved document credential', {exact: true});
    assert.equal(await apiReuse.isChecked(), false);
    assert.equal(await docReuse.isChecked(), false);
    assert.equal(await page.locator('#rest-edit-rest_doc_auth_secret').inputValue(), '');
    assert.equal(await docReuse.getAttribute('aria-describedby'), 'rest-reuse-document-auth-help');
    assert.ok(!(await page.content()).includes('browser-document-value-fixture'));
    assert.ok(!(await page.content()).includes('browser-document-api-fixture'));
    await layout(page, variant + ' independent document credential');
    if (variant === 'js') {
        const mode = page.locator('#rest-edit-rest_doc_auth_mode');
        await mode.selectOption('none');
        assert.equal(await docReuse.isEnabled(), false);
        assert.equal(await docReuse.isVisible(), false);
        await mode.selectOption('api_key');
        assert.equal(await docReuse.isEnabled(), true);
    }
    await docReuse.check();
    assert.equal(await apiReuse.isChecked(), false);
    await docReuse.uncheck();
    // Do not save changed authentication metadata or dispatch any request.
    console.log('PASS: independent document credential presentation, ' + variant + ', responsive themes and separate unchecked intent');
}

(async () => {
    const browser = await chromium.launch({headless: true});
    try {
        for (const variant of ['js', 'native']) {
            const context = await browser.newContext({viewport: {width: 1440, height: 950}, javaScriptEnabled: variant === 'js'});
            const page = await context.newPage();
            const errors = [];
            page.on('pageerror', error => errors.push(error.message));
            let deny = true;
            await context.route('https://provider.browser.test/rest/authorize**', async route => {
                const url = new URL(route.request().url());
                assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
                const callback = new URL(url.searchParams.get('redirect_uri'));
                const query = new URLSearchParams({state: url.searchParams.get('state'), ...(deny ? {error: 'access_denied'} : {code: 'fixture-rest'})});
                await route.fulfill({status: 302, headers: {location: base + callback.pathname + '?' + query}});
            });
            await page.goto(base + '/__browser__/personal-oauth/' + variant);
            await page.goto(base + '/admin/targets/create?connector_type=generic_rest');
            const id = 'browser-rest-' + variant;
            const target = base + '/admin/targets/' + id;
            const field = name => page.locator('#rest-create-' + name);
            await page.locator('#target_id').fill(id);
            await page.locator('#display_name').fill('Browser REST ' + variant);
            await field('rest_base_url').fill('https://rest.browser.test/v1');
            if (variant === 'js') {
                assert.equal(await field('rest_auth_secret').isEnabled(), false);
                await field('rest_auth_mode').focus();
                await page.keyboard.press('ArrowDown');
                assert.equal(await field('rest_auth_mode').inputValue(), 'bearer');
            } else {
                await field('rest_auth_mode').selectOption('bearer');
            }
            await field('rest_auth_secret').fill('browser-rest-static');
            await page.getByText('Additional authentication bindings (optional)', {exact: true}).click();
            await page.locator('#rest-create-extra-0-mode').selectOption('api_key');
            await page.locator('#rest-create-extra-0-name').fill('X-Fixture');
            await page.locator('#rest-create-extra-0-secret').fill('browser-rest-extra');
            await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
            await field('rest_spec_source').selectOption('upload');
            await field('rest_spec_timeout').fill('32');
            await field('rest_spec_file').setInputFiles({
                name: 'fixture.json', mimeType: 'application/json',
                buffer: Buffer.from(JSON.stringify({openapi: '3.1.0', info: {title: 'REST fixture', version: '1'}, paths: {'/health': {get: {operationId: 'health', responses: {'200': {description: 'OK'}}}}}})),
            });
            await field('rest_probe_path').fill('/health');
            await layout(page, variant + ' enrollment');
            await confirmOwnerPassword(page, '#rest-create-current_password', variant);
            await page.getByRole('button', {name: 'Register Target', exact: true}).click();
            await page.waitForURL(url => url.pathname === new URL(target).pathname);
            assert.ok(!(await page.content()).includes('browser-rest-static'));
            assert.ok(!(await page.content()).includes('browser-rest-extra'));
            await page.getByRole('button', {name: 'Check HTTPS endpoint (no credential)'}).click();
            await page.getByRole('button', {name: 'Verify configured GET request'}).click();
            await page.getByText('Configured read-only GET verification succeeded (HTTP 200).', {exact: true}).first().waitFor();
            await page.getByRole('link', {name: 'Discover API operations'}).click();
            await page.waitForURL(url => url.pathname === '/admin/discovery');
            const health = page.getByRole('row').filter({hasText: id}).filter({hasText: '/health'});
            await health.waitFor();
            assert.equal(await health.count(), 1);
            await health.getByRole('link', {name: 'Details'}).click();
            await page.getByRole('heading', {name: 'GET /health', exact: true}).waitFor();
            await captureAdmin(page, 'rest-' + variant + '-discovery-detail');
            await page.goto(target + '/edit?section=api-connection');
            await page.getByText('Additional authentication bindings (optional)', {exact: true}).click();
            const saved = page.getByRole('group', {name: 'Saved additional credential 1'});
            await saved.waitFor();
            assert.match(await saved.innerText(), /X-Fixture/);
            assert.equal(await saved.getByLabel('Replacement credential value').inputValue(), '');
            assert.equal(await saved.getByLabel('Remove this saved binding').isChecked(), false);
            assert.equal(await page.getByLabel('Reuse saved credential for compatible connection changes').isChecked(), false);
            await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
            const uploadTimeout = page.locator('#rest-edit-rest_spec_timeout');
            assert.equal(await uploadTimeout.inputValue(), '32');
            assert.equal(await uploadTimeout.isEnabled(), true);
            await uploadTimeout.fill('45');
            await page.getByText('OpenAPI description and connection verification (optional)', {exact: true}).click();
            const documentMode = page.locator('#rest-edit-rest_doc_auth_mode');
            assert.equal(await documentMode.locator('option[value="api_credentials"]').count(), 1);
            // Inspect the editor without saving any changed destination or binding.
            await layout(page, variant + ' saved bindings');
            await page.getByText('Additional authentication bindings (optional)', {exact: true}).click();
            await captureAdmin(page, 'rest-' + variant + '-api-edit');
            await page.locator('#rest-edit-rest_auth_mode').selectOption('user_oauth');
            if (variant === 'js') assert.equal(await page.locator('#rest-edit-rest_auth_secret').isEnabled(), false);
            await confirmOwnerPassword(page, '#rest-edit-current_password', variant);
            await page.getByRole('button', {name: 'Save API connection settings'}).click();
            await page.waitForURL(url => url.pathname === new URL(target).pathname);
            await page.getByRole('link', {name: 'OAuth provider settings'}).click();
            await manualProviderHelp(page, 'user_oauth', variant);
            await page.locator('#rest-discovery-issuer').fill('https://provider.browser.test/rest');
            await page.getByRole('button', {name: 'Discover provider', exact: true}).click();
            await page.getByRole('heading', {name: 'Review discovered provider'}).waitFor();
            await layout(page, variant + ' provider review');
            await page.locator('#rest-oauth-client_id').fill('fixture-rest-client');
            await page.locator('#rest-oauth-client-auth').selectOption('none');
            await page.locator('#rest-oauth-scopes').fill('read');
            await confirmOwnerPassword(page, '#rest-oauth-current_password', variant);
            await page.getByRole('button', {name: 'Save provider configuration'}).click();
            await page.waitForURL(url => url.pathname === new URL(target).pathname);
            await page.getByRole('link', {name: 'Your connection'}).click();
            await page.getByRole('button', {name: 'Link account', exact: true}).click();
            await page.waitForURL(url => url.pathname === new URL(target + '/oauth-account').pathname);
            await page.getByText('Account authorization did not complete. Check your current connection status.').first().waitFor();
            await captureAdmin(page, 'rest-' + variant + '-account-denial');
            deny = false;
            await page.getByRole('button', {name: 'Link account', exact: true}).click();
            await page.waitForURL(url => url.pathname === new URL(target + '/oauth-account').pathname);
            await page.getByText('Connected', {exact: true}).first().waitFor();
            await layout(page, variant + ' personal account');
            assert.ok(!(await page.content()).includes('browser-rest-personal'));
            await page.getByRole('button', {name: 'Test my connection'}).click();
            await page.getByText('Your configured GET verification succeeded.', {exact: true}).first().waitFor();
            await page.getByText('Disconnect', {exact: true}).first().click();
            await page.getByLabel('Disconnect my personal account').check();
            await page.getByRole('button', {name: 'Disconnect', exact: true}).click();
            await page.getByText('Not linked', {exact: true}).first().waitFor();
            await captureAdmin(page, 'rest-' + variant + '-account-disconnected');
            await serviceWorkflow(page, variant);
            await documentEditor(page, variant);
            assert.deepEqual(errors, []);
            await context.close();
            console.log('PASS: REST ' + variant + ': enrollment, uploaded catalog, auth mode, provider review, denial/retry, personal disconnect, responsive themes');
        }
    } finally { await browser.close(); }
})().catch(error => { console.error(error.stack || String(error)); process.exitCode = 1; });
