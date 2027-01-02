'use strict';

// Real Laravel routes + real CSS/JS in the explicitly guarded loopback fixture.
// No production accounts, real downstream request, payload or credential logging.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { assertSharedControlGeometry, controlBoxes } = require('./admin-render-evidence.cjs');
const { readFileSync, mkdirSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { join } = require('node:path');
const base = process.env.GATEWAY_BROWSER_BASE_URL;
if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(base || '')) {
    throw new Error('A local-only GATEWAY_BROWSER_BASE_URL is required.');
}
const pass = (name) => console.log('PASS: ' + name);
const artifactDirectory = process.env.GATEWAY_UI_ARTIFACT_DIR;
if (artifactDirectory) mkdirSync(artifactDirectory, { recursive: true });
const lifecycleParagraphs = [
    'Configured profiles always appear above. DCR profiles are paginated and the Exact profile key filter below can find an older record.',
    'Registered identities remain immutable; only never-authorized clients older than 24 hours may be retired automatically under admission pressure.',
    'The administrator CLI can explicitly disable a DCR client and retire its unused registration after consent revocation. Retirement frees one slot without deleting identity history or restoring credentials; it cannot be reversed.',
];

async function create(browser, options = {}) {
    const context = await browser.newContext({
        viewport: { width: options.width || 1440, height: 900 },
        javaScriptEnabled: options.javaScriptEnabled !== false,
        colorScheme: options.dark ? 'dark' : 'light',
        reducedMotion: 'reduce',
    });
    const page = await context.newPage();
    const errors = [];
    const external = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => {
        if (new URL(request.url()).origin !== base) external.push(new URL(request.url()).origin);
    });
    return { context, page, errors, external };
}

async function enter(page, role = 'owner') {
    const response = await page.goto(base + '/__browser__/experience/' + role);
    assert.equal(response.status(), 200, 'Synthetic fixture entry failed: '+response.status()+' '+new URL(page.url()).pathname+' '+(await page.locator('body').innerText()).slice(0,160));
    await page.getByRole('heading', { name: 'Gateway overview', exact: true }).waitFor({ timeout: 5000 });
    if (await page.evaluate(() => typeof window.GatewayAdmin !== 'undefined')) {
        await page.waitForFunction(() => typeof window.Turbo !== 'undefined');
    }
}

async function nav(page, name, heading) {
    if (await page.locator('[data-admin-nav-toggle]').isVisible()
        && await page.locator('[data-admin-nav-toggle]').getAttribute('aria-expanded') === 'false') {
        await page.locator('[data-admin-nav-toggle]').click();
    }
    await page.locator('.admin-nav').getByRole('link', { name, exact: true }).click();
    await page.getByRole('heading', { name: heading, exact: true }).waitFor();
}

async function assertCenteredFrame(page, path) {
    const frame = await page.evaluate(() => {
        const main = document.getElementById('main-content');
        const workspace = main.closest('.admin-workspace');
        const header = workspace.querySelector('.header-inner');
        const rect = element => element.getBoundingClientRect();
        const mainBox = rect(main), workspaceBox = rect(workspace), headerBox = rect(header);
        const style = getComputedStyle(main), rtl = style.direction === 'rtl';
        const start = element => rtl ? rect(element).right : rect(element).left;
        const heading = main.querySelector('.page-heading');
        const breadcrumb = header.querySelector('.workspace-context');
        return {
            mainCenter: mainBox.left + mainBox.width / 2,
            workspaceCenter: workspaceBox.left + workspaceBox.width / 2,
            mainLeft: mainBox.left, mainWidth: mainBox.width,
            headerVisible: header.getClientRects().length > 0,
            headerLeft: headerBox.left, headerWidth: headerBox.width,
            contentStart: rtl ? mainBox.right - parseFloat(style.paddingRight) : mainBox.left + parseFloat(style.paddingLeft),
            breadcrumbStart: breadcrumb ? start(breadcrumb) : null,
            headingStart: heading ? start(heading) : null,
            contentLeft: mainBox.left + parseFloat(style.paddingLeft),
            contentRight: mainBox.right - parseFloat(style.paddingRight),
            panels: Array.from(main.querySelectorAll(':scope > .panel')).filter(panel => panel.getClientRects().length).map(panel => ({
                left: rect(panel).left, right: rect(panel).right,
                label: panel.getAttribute('aria-label') || panel.querySelector('h2')?.textContent,
            })),
        };
    });
    const close = (actual, expected, message) => assert.ok(Math.abs(actual - expected) <= 1,
        'Admin frame ' + path + ': ' + message + ' ' + JSON.stringify(frame));
    close(frame.mainCenter, frame.workspaceCenter, 'main must center in its available workspace');
    if (frame.headerVisible) {
        close(frame.headerLeft, frame.mainLeft, 'header and main must share their frame');
        close(frame.headerWidth, frame.mainWidth, 'header and main widths must agree');
        if (frame.breadcrumbStart !== null) close(frame.breadcrumbStart, frame.contentStart, 'breadcrumb must align with content');
    }
    if (frame.headingStart !== null) close(frame.headingStart, frame.contentStart, 'page heading must align with content');
    for (const panel of frame.panels) {
        close(panel.left, frame.contentLeft, 'standalone panel start ' + panel.label);
        close(panel.right, frame.contentRight, 'standalone panel end ' + panel.label);
    }
    return frame;
}

async function assertLifecycleCards(page) {
    const notes = page.getByRole('complementary', { name: 'Client profile management', exact: true });
    assert.equal(await notes.locator('h2#client-lifecycle-title').innerText(), 'Client profile management');
    assert.deepEqual(await notes.locator('.lifecycle-card h3').allTextContents(),
        ['Finding profiles', 'Automatic retirement', 'Administrator actions']);
    assert.deepEqual(await notes.locator('.lifecycle-card > p').allTextContents(), lifecycleParagraphs);
    assert.equal(await notes.locator('.lifecycle-icon[aria-hidden="true"] svg').count(), 3);
    const geometry = await notes.evaluate(element => {
        const grid = element.querySelector('.lifecycle-cards');
        const rectangle = node => {
            const box = node.getBoundingClientRect();
            return { left: box.left, right: box.right, top: box.top, bottom: box.bottom };
        };
        return {
            viewport: innerWidth,
            fontSize: parseFloat(getComputedStyle(document.documentElement).fontSize),
            columns: getComputedStyle(grid).gridTemplateColumns.trim().split(/\s+/).filter(track => parseFloat(track) > 1).length,
            grid: rectangle(grid),
            cards: Array.from(grid.querySelectorAll('.lifecycle-card')).map(card => ({
                ...rectangle(card), scroll: card.scrollWidth, width: card.clientWidth,
                heading: rectangle(card.querySelector('h3')),
                paragraph: rectangle(card.querySelector('p')),
            })),
        };
    });
    assert.equal(geometry.cards.length, 3);
    assert.ok(geometry.columns >= 1 && geometry.columns <= 3, 'Guidance must use one to three responsive columns.');
    if (geometry.viewport <= 390) assert.equal(geometry.columns, 1, 'Phone guidance must stack.');
    if (geometry.viewport >= 1440 && geometry.fontSize < 20) assert.equal(geometry.columns, 3, 'Wide guidance should show three cards.');
    for (const [index, card] of geometry.cards.entries()) {
        assert.ok(card.left >= geometry.grid.left - 1 && card.right <= geometry.grid.right + 1,
            'Lifecycle card escaped its shared grid: ' + JSON.stringify(geometry));
        assert.ok(card.scroll <= card.width + 1,
            'Lifecycle card text overflowed at this text size: ' + JSON.stringify(geometry));
        assert.ok(card.paragraph.top >= card.heading.bottom,
            'Card heading must precede its explanation.');
        if (index > 0) {
            const previous = geometry.cards[index - 1];
            if (Math.abs(card.top - previous.top) <= 1) {
                assert.ok(card.left > previous.right, 'Adjacent guidance cards must not overlap.');
            } else {
                assert.ok(card.top >= previous.bottom, 'Wrapped guidance cards must retain reading order.');
            }
        }
    }
}

let supportedSettingNames;
async function submittedSettings(form) {
    // Read the same checked-out PHP allowlist used by the controller.
    // No second list of setting keys or additional HTTP endpoint.
    supportedSettingNames ??= JSON.parse(execFileSync('php', ['-r',
        "require 'vendor/autoload.php'; echo json_encode(array_keys(\\App\\Application\\Operations\\OperationalSettings::allowed()), JSON_THROW_ON_ERROR);",
    ], {cwd: join(__dirname, '../..'), encoding: 'utf8'}))
        .map(key => 'values[' + key + ']').sort();
    const entries = await form.evaluate(el => Array.from(new FormData(el).entries())
        .filter(([name]) => name.startsWith('values[')));
    entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
    assert.deepEqual(entries.map(([name]) => name), supportedSettingNames,
        'Each supported setting must occur exactly once, including hidden categories.');
    return entries;
}

async function selectSettingsCategory(page, id) {
    const link = page.locator('[data-operations-link="settings-' + id + '"]');
    await link.click();
    assert.equal(await link.getAttribute('aria-current'), 'location');
    assert.equal(await page.locator('[data-operations-category]:visible').count(), 1);
    assert.equal(await page.locator('[data-operations-category="settings-' + id + '"]').isVisible(), true);
    assert.equal(await page.locator('#settings-confirmation').isVisible(), true);
}

// Check the shared control anatomy, not just the absence of page overflow.
// Include implicit text inputs; checkbox/radio and button variants have their
// own semantics. Never collect input values or credentials in diagnostics.
async function designSystem(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        const open = async path => {
            const response = await page.goto(base + path);
            assert.equal(response.status(), 200, path);
            assert.equal(await page.locator('main h1').count(), 1, 'Expected rendered Admin page: ' + path);
        };
        let observations = 0;
        const observe = async label => {
            await assertSharedControlGeometry(page, label);
            assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
                'Overflow: ' + label);
            if (artifactDirectory) await page.screenshot({ path: join(artifactDirectory, 'design-' + label + '.png') });
            observations++;
        };
        const pair = async (a, b, wide) => {
            const [x, y] = await controlBoxes(page, [a, b]);
            assert.ok(x && y, 'Expected visible controls: ' + a + ', ' + b);
            if (wide) {
                assert.ok(Math.abs(x.y - y.y) <= 2 && x.x + x.width < y.x
                    && Math.abs(x.width - y.width) <= 2, 'Balanced control row: ' + a + ', ' + b + ' ' + JSON.stringify({wide, x, y}));
            } else {
                assert.ok(y.y >= x.y + x.height - 1, 'Stacked controls: ' + a + ', ' + b + ' ' + JSON.stringify({wide, x, y}));
            }
        };
        const full = async (a, container) => {
            const [x, y] = await controlBoxes(page, [a, container]);
            assert.ok(x && y && Math.abs(x.width - y.width) <= 2, 'Full-span control: ' + a + ' ' + JSON.stringify({x, y}));
        };
        for (const [width, dark] of [[390, true], [768, false], [1440, false], [1440, true]]) {
            await page.setViewportSize({width, height: 900});
            await page.emulateMedia({ colorScheme: dark ? 'dark' : 'light' });
            const tag = width + '-' + (dark ? 'dark' : 'light');
            for (const path of ['/admin', '/admin/targets', '/admin/targets/create?connector_type=wp_ai_bridge',
                '/admin/targets/create?connector_type=ssh_direct', '/admin/targets/create?connector_type=arvancloud',
                '/admin/targets/ui-wp-connected', '/admin/targets/ui-ssh-connected',
                '/admin/targets/ui-wp-connected/edit', '/admin/targets/ui-ssh-connected/edit',
                '/admin/users', '/admin/users/create', '/admin/target-groups', '/admin/target-groups/create',
                '/admin/access', '/admin/oauth-clients', '/admin/activity',
                '/admin/connection', '/admin/settings/connection-relays', '/admin/settings/reverse-ssh',
                '/admin/discovery/profiles/create', '/admin/discovery/profiles']) {
                await open(path);
                await observe(tag + '-' + path.replace(/[^a-z0-9]+/gi, '-'));
            }
            await open('/admin/targets/create?connector_type=generic_mcp');
            const transport = page.locator('#mcp-create-transport');
            for (const mode of ['https', 'ssh_subsystem', 'ssh_stdio', 'ssh_http']) {
                await transport.selectOption(mode);
                await page.locator('[data-generic-mcp-fields]').evaluate(el => el.scrollIntoView({block: 'start'}));
                await observe(tag + '-mcp-' + mode);
                if (mode === 'https') {
                    if (width !== 768) await pair('#mcp-create-transport', '#mcp-create-auth', width >= 1440);
                    await full('#mcp-create-endpoint', '[data-generic-mcp-fields]');
                }
                if (mode === 'ssh_http') {
                    await page.locator('#mcp-create-socket-kind').selectOption('unix');
                    await observe(tag + '-mcp-unix');
                }
            }
            await open('/admin/targets/create?connector_type=generic_rest');
            await page.locator('#rest-create-rest_auth_mode').selectOption('basic');
            if (width !== 768) await pair('#rest-create-rest_auth_username', '#rest-create-rest_auth_secret', width >= 1440);
            const apiAuth = page.locator('#rest-create-rest_auth_mode');
            for (const mode of ['none', 'bearer', 'api_key', 'user_oauth', 'client_credentials']) {
                await apiAuth.selectOption(mode);
                await apiAuth.scrollIntoViewIfNeeded();
                await observe(tag + '-rest-auth-' + mode);
            }
            await apiAuth.selectOption('basic');
            await page.getByText('Additional authentication bindings (optional)', { exact: true }).click();
            const binding = page.locator('[data-rest-extra-list] [data-rest-extra]').first();
            for (const mode of ['', 'api_key', 'basic', 'bearer']) {
                await binding.locator('[data-rest-extra-mode]').selectOption(mode);
                await binding.scrollIntoViewIfNeeded();
                await full('#rest-create-extra-0-mode', '[data-rest-extra-list] [data-rest-extra]');
                if (mode === 'basic' && width !== 768) await pair('#rest-create-extra-0-username', '#rest-create-extra-0-secret', width >= 1440);
                if (mode === 'api_key' && width !== 768) await pair('#rest-create-extra-0-location', '#rest-create-extra-0-name', width >= 1440);
                if (mode === 'api_key' || mode === 'bearer') await full('#rest-create-extra-0-secret', '[data-rest-extra-list] [data-rest-extra]');
                assert.equal(await binding.locator('[name$="[username]"]').isEnabled(), mode === 'basic');
                assert.equal(await binding.locator('[name$="[secret]"]').isEnabled(), mode !== '');
                await observe(tag + '-rest-binding-' + (mode || 'unused'));
            }
            await page.getByText('Additional authentication bindings (optional)', { exact: true }).click();
            await page.getByText('OpenAPI description and connection verification (optional)', { exact: true }).click();
            const source = page.locator('#rest-create-rest_spec_source');
            for (const mode of ['none', 'url', 'upload']) {
                await source.selectOption(mode);
                if (mode === 'url') {
                    for (const auth of ['none', 'bearer', 'api_key']) {
                        await page.locator('#rest-create-rest_doc_auth_mode').selectOption(auth);
                        await observe(tag + '-rest-doc-' + auth);
                    }
                    await page.locator('#rest-create-rest_doc_auth_mode').selectOption('basic');
                    if (width !== 768) {
                        await pair('#rest-create-rest_spec_source', '#rest-create-rest_doc_auth_mode', width >= 1440);
                        await pair('#rest-create-rest_doc_auth_username', '#rest-create-rest_doc_auth_secret', width >= 1440);
                    }
                }
                if (mode === 'upload') {
                    const file = page.locator('#rest-create-rest_spec_file');
                    await file.focus();
                    assert.equal(await file.evaluate(el => getComputedStyle(el).outlineWidth), '3px');
                }
                await observe(tag + '-rest-' + mode);
            }
            await open('/admin/discovery');
            const category = page.locator('#category');
            assert.equal(await category.isVisible(), false);
            await page.locator('#view').selectOption('operations');
            await category.fill('fixture-category');
            await observe(tag + '-discovery-capabilities');
            await page.locator('#view').selectOption('targets');
            assert.equal(await category.isVisible(), false);
            assert.equal(await category.inputValue(), 'fixture-category');
            assert.equal(await category.isEnabled(), true);
            assert.equal(await page.locator('[data-discovery-retained-category]').isVisible(), true);
            await observe(tag + '-discovery-inventory');
            await open('/admin/operations');
            await observe(tag + '-settings-initial');
            for (const id of ['wordpress-responses', 'oauth-dcr', 'ssh-commands', 'ssh-jobs', 'ssh-transfers', 'target-batch']) {
                await selectSettingsCategory(page, id);
                const single = await page.locator('[data-operations-category]:visible .operations-field-grid').evaluateAll(grids =>
                    grids.filter(grid => grid.children.length % 2 === 1).map(grid => ({
                        grid: grid.getBoundingClientRect().width,
                        last: grid.lastElementChild.getBoundingClientRect().width,
                    })));
                assert.ok(single.every(row => Math.abs(row.grid - row.last) <= 2), 'Incomplete setting rows must fill the grid');
                if (width >= 1440) {
                    const local = page.locator('.operations-sections');
                    assert.equal(await local.evaluate(el => getComputedStyle(el).position), 'sticky');
                    const rect = await local.boundingBox();
                    assert.ok(rect.y >= -1 && rect.y + rect.height <= 901, 'Local settings navigation must remain reachable');
                }
                await observe(tag + '-settings-' + id);
            }
        }
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass(observations + ' cross-surface control and layout observations; conditional pairing and visibility');
    } finally {
        await run.context.close();
    }
}

async function matrix(browser) {
    const run = await create(browser);
    try {
        await enter(run.page);
        const assets = await run.page.locator('script[src],link[rel="stylesheet"]').evaluateAll(elements =>
            elements.map(element => element.src || element.href));
        for (const url of assets) {
            const response = await run.page.request.get(url);
            assert.equal(response.status(), 200, 'A real local asset failed to load.');
            assert.match(response.headers()['content-type'], /javascript|css/);
        }
        assert.equal(await run.page.locator('meta[name="turbo-cache-control"]').getAttribute('content'), 'no-cache');
        assert.equal(await run.page.locator('meta[name="turbo-prefetch"]').getAttribute('content'), 'false');
        assert.equal(await run.page.evaluate(() => Turbo.config.forms.mode), 'off');
        assert.equal(await run.page.evaluate(() => Turbo.session.drive), false);
        assert.equal(await run.page.locator('#needs-review-title').count(), 1);
        assert.equal(await run.page.locator('[aria-labelledby="needs-review-title"] tbody tr').count(), 5);
        assert.deepEqual(await run.page.locator('.stat-label').allTextContents(),
            ['Visible Targets', 'Recorded connected', 'Needs review', 'Paused']);
        const rowCount = await run.page.locator('[aria-labelledby="needs-review-title"] tbody').innerText();
        assert.ok(!rowCount.includes('UI pending authorization'));
        assert.ok(!rowCount.includes('UI SSH build host'));

        await run.page.goto(base + '/admin/users');
        const accountPath = new URL(await run.page.getByRole('link', { name: /^Manage / }).first().getAttribute('href'), base).pathname;
        let renders = 0;
        for (const width of [320, 390, 768, 1440, 2048]) {
            for (const colorScheme of ['light', 'dark']) {
                await run.page.setViewportSize({ width, height: 900 });
                await run.page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
                let sharedFrame;
                for (const path of ['/admin', '/admin/targets', '/admin/targets/create?connector_type=ssh_direct',
                    '/admin/targets/ui-ssh-connected/edit', '/admin/users/create', accountPath, '/admin/target-groups/create', '/admin/oauth-clients', '/admin/operations']) {
                    await run.page.goto(base + path);
                    await run.page.locator('#main-content h1').waitFor();
                    const frame = await assertCenteredFrame(run.page, path);
                    if (sharedFrame) {
                        assert.ok(Math.abs(frame.mainLeft - sharedFrame.mainLeft) <= 1
                            && Math.abs(frame.mainWidth - sharedFrame.mainWidth) <= 1,
                        'Same-viewport Admin pages must share one outer canvas: ' + JSON.stringify({ width, path, sharedFrame, frame }));
                    } else sharedFrame = frame;
                    if (path === '/admin/oauth-clients') await assertLifecycleCards(run.page);
                    if (path === '/admin/operations') {
                        await selectSettingsCategory(run.page, 'ssh-jobs');
                        const jobs = run.page.locator('#settings-ssh-jobs');
                        const help = jobs.locator('.operations-group-intro');
                        assert.equal(await help.count(), 1);
                        assert.match(await help.innerText(), /New Job capture: [0-9,]+ bytes per stream \(SSH_JOB_OUTPUT_CAPTURE_BYTES\)\. Existing Jobs keep their capture budget; read windows are independent\./);
                        assert.equal(await jobs.locator('input').count(), 7, 'Capture budget must remain read-only.');
                        const fits = await help.evaluate(el => {
                            const grid = el.nextElementSibling;
                            return el.scrollWidth <= el.clientWidth + 1 &&
                                grid.getBoundingClientRect().top >= el.getBoundingClientRect().bottom;
                        });
                        assert.ok(fits, 'SSH Job capture help must wrap above the existing fields.');
                    }
                    if (path === '/admin/targets/ui-ssh-connected/edit') {
                        const geometry = await run.page.evaluate(() => {
                            const grid = document.querySelector('section[aria-label="Target identity"] .target-field-grid');
                            if (!grid || grid.children.length !== 3) return null;
                            const rect = el => {
                                const box = el.getBoundingClientRect();
                                return { left: box.left, right: box.right, top: box.top, bottom: box.bottom };
                            };
                            const [target, name, guidance] = grid.children;
                            return {
                                columns: getComputedStyle(grid).gridTemplateColumns.trim().split(/\s+/).length,
                                grid: rect(grid), target: rect(target), name: rect(name), guidance: rect(guidance),
                            };
                        });
                        assert.ok(geometry, 'Edit Target must use the three-field shared identity grid.');
                        const near = (a, b) => Math.abs(a - b) <= 2;
                        assert.ok(near(geometry.guidance.left, geometry.grid.left) &&
                            near(geometry.guidance.right, geometry.grid.right),
                        'AI guidance must span both columns: ' + JSON.stringify(geometry));
                        if (geometry.columns === 2) {
                            assert.ok(near(geometry.target.top, geometry.name.top) &&
                                near(geometry.target.left, geometry.guidance.left) &&
                                near(geometry.name.right, geometry.guidance.right) &&
                                geometry.target.right < geometry.name.left &&
                                geometry.guidance.top >= Math.max(geometry.target.bottom, geometry.name.bottom),
                            'Edit Target identity must fill two balanced desktop columns: ' + JSON.stringify(geometry));
                        } else {
                            assert.equal(geometry.columns, 1);
                            assert.ok(geometry.name.top >= geometry.target.bottom &&
                                geometry.guidance.top >= geometry.name.bottom,
                            'Mobile Edit Target identity must stack in source order.');
                        }
                    }
                    if (await run.page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) console.log('OVERFLOW', JSON.stringify(await run.page.evaluate(() => [...document.querySelectorAll('.admin-shell,.admin-workspace,main,.panel,.table-wrap')].map(e=>({tag:e.tagName,cls:e.className,right:Math.round(e.getBoundingClientRect().right),width:Math.round(e.getBoundingClientRect().width),scroll:e.scrollWidth,overflow:getComputedStyle(e).overflowX,min:getComputedStyle(e).minWidth,cols:getComputedStyle(e).gridTemplateColumns})))));;
                    assert.equal(await run.page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
                        false, 'Page overflow at ' + width + ' ' + path);
                    assert.equal(await run.page.locator('.admin-nav [aria-current="page"]').count(), 1);
                    if (artifactDirectory) {
                        const name = path === accountPath ? 'user-edit' : path.replace(/[^a-z0-9]+/gi, '-');
                        await run.page.screenshot({ path: join(artifactDirectory, width + '-' + colorScheme + '-' + name + '.png') });
                        if (path === '/admin/oauth-clients') await run.page
                            .getByRole('complementary', { name: 'Client profile management', exact: true })
                            .screenshot({ path: join(artifactDirectory, width + '-' + colorScheme + '-lifecycle-cards.png') });
                    }
                    renders++;
                }
                // Diagnostic/error surfaces do not carry panel-wide. Their
                // generic authenticated panel must still fill this same canvas.
                const panel = run.page.locator('#main-content > .panel').first();
                const classes = await panel.getAttribute('class');
                await panel.evaluate(element => element.classList.remove('panel-wide'));
                await assertCenteredFrame(run.page, 'generic panel default');
                await panel.evaluate((element, original) => element.setAttribute('class', original), classes);
            }
        }
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass(renders + ' real styled Admin viewport/theme renders; one cross-page canvas and full-width panels; labelled lifecycle cards; local assets; scoped summary and five-row review bound');
    } finally {
        await run.context.close();
    }
}

async function navigation(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await page.evaluate(() => window.__adminExperienceSentinel = 'same-document');
        let speculativeRequests = 0;
        page.on('request', request => {
            if (new URL(request.url()).pathname.includes('/external-authorization/')) speculativeRequests++;
        });
        await page.evaluate(() => {
            const link = document.createElement('a');
            link.id = 'fixture-no-prefetch';
            link.href = '/admin/targets/ui-wp-connected/external-authorization/' + '0'.repeat(32);
            link.textContent = 'Synthetic one-use path';
            document.querySelector('main').appendChild(link);
        });
        await page.locator('#fixture-no-prefetch').hover();
        await page.waitForTimeout(250);
        assert.equal(speculativeRequests, 0, 'Hover prefetched a stateful handoff path.');
        await page.locator('#fixture-no-prefetch').evaluate(element => element.remove());
        await nav(page, 'Targets', 'Targets');
        assert.equal(await page.evaluate(() => window.__adminExperienceSentinel), 'same-document');
        assert.match(await page.title(), /Targets/);
        assert.equal(await page.locator('.admin-nav [aria-current="page"]').innerText(), 'Targets');
        assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H1');
        await nav(page, 'Operational settings', 'Operational settings');
        const input = page.locator('input[name="values[wp_response_kib]"]');
        await input.fill('80');
        let dialogs = 0;
        const dismiss = async dialog => { dialogs++; await dialog.dismiss(); };
        page.on('dialog', dismiss);
        await page.locator('.admin-nav').getByRole('link', { name: 'Dashboard', exact: true }).click();
        assert.equal(dialogs, 1);
        assert.match(page.url(), /\/admin\/operations$/);
        assert.equal(await input.inputValue(), '80');

        // Back/Forward are popstate restoration, not before-visit events.
        await page.evaluate(() => history.back());
        await page.waitForTimeout(100);
        assert.equal(dialogs, 2);
        assert.match(page.url(), /\/admin\/operations$/);
        assert.equal(await input.inputValue(), '80');
        page.off('dialog', dismiss);
        const accept = async dialog => { dialogs++; await dialog.accept(); };
        page.on('dialog', accept);
        await page.evaluate(() => history.back());
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        page.off('dialog', accept);
        await page.goForward();
        await page.getByRole('heading', { name: 'Operational settings', exact: true }).waitFor();
        assert.equal(await input.inputValue(), '', 'A discarded edit was restored from a snapshot.');

        // Repeat shell readiness must not accumulate per-control handlers.
        await page.evaluate(() => {
            for (let i = 0; i < 5; i++) GatewayAdmin.init(document);
            const field = document.querySelector('input[name="values[wp_response_kib]"]');
            window.__resetInputs = 0;
            field.addEventListener('input', () => window.__resetInputs++);
            field.value = '90';
        });
        await page.locator('[data-clear-setting]').first().click();
        assert.equal(await input.inputValue(), '');
        assert.equal(await page.evaluate(() => window.__resetInputs), 1);
        page.on('dialog', async dialog => dialog.accept());
        await nav(page, 'Dashboard', 'Gateway overview');
        await page.getByRole('link', { name: 'Add Target', exact: true }).click();
        await page.getByRole('heading', { name: 'Add Target', exact: true }).waitFor();
        await page.locator('#connector_type').selectOption('ssh_direct');
        await page.locator('#ssh_auth_method').selectOption('private_key');
        assert.equal(await page.locator('#ssh_password').isDisabled(), true);
        assert.equal(await page.locator('#ssh_private_key').isDisabled(), false);
        await page.locator('#ssh_auth_method').selectOption('password');
        assert.equal(await page.locator('#ssh_password').isDisabled(), false);
        assert.equal(await page.locator('#ssh_private_key').isDisabled(), true);
        await page.locator('#ssh_host_key').fill('invalid fixture key');
        await page.locator('.target-help-details').filter({ has: page.locator('#show_host_fingerprint') }).locator('summary').click();
        await page.locator('#show_host_fingerprint').click();
        assert.match(await page.locator('#host_fingerprint').innerText(), /Paste one supported public host key/);
        await page.locator('#connector_type').selectOption('wp_ai_bridge');
        assert.equal(await page.locator('#ssh_password').isDisabled(), true);

        await page.goto(base + '/admin/targets/ui-ssh-connected/edit');
        const advancedConnector = page.locator('details.admin-collapsible-panel')
            .filter({has: page.locator('#ssh_edit_auth_method')});
        assert.equal(await advancedConnector.evaluate(el => el.open), false,
            'SSH credential rotation starts intentionally collapsed');
        assert.equal(await advancedConnector.getByRole('heading',
            {name: 'Advanced connector connection settings'}).count(), 1,
            'Collapsible connection settings retain a navigable heading');
        await advancedConnector.locator('summary').click();
        assert.equal(await page.locator('#ssh_edit_auth_method').isVisible(), true);
        await page.locator('#ssh_edit_auth_method').selectOption('private_key');
        assert.equal(await page.locator('#ssh_edit_password').isDisabled(), true);
        assert.equal(await page.locator('#ssh_edit_private_key').isDisabled(), false);
        assert.deepEqual(run.errors, []);
        pass('GET-only enhanced navigation preserves URL/title/current link/focus; unsaved link and Back cancellation; repeat-safe form widgets');
    } finally {
        await run.context.close();
    }
}

async function mobileAndNative(browser) {
    for (const javaScriptEnabled of [true, false]) {
        const run = await create(browser, { width: 360, javaScriptEnabled, dark: true });
        try {
            await enter(run.page);
            if (javaScriptEnabled) {
                await run.page.keyboard.press('Tab');
                assert.equal(await run.page.evaluate(() => document.activeElement.className), 'skip-link');
                await run.page.keyboard.press('Enter');
                assert.equal(await run.page.evaluate(() => document.activeElement.id), 'main-content');
                const toggle = run.page.locator('[data-admin-nav-toggle]');
                await toggle.click();
                assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
                await run.page.keyboard.press('Escape');
                assert.equal(await toggle.getAttribute('aria-expanded'), 'false');
                assert.equal(await toggle.evaluate(element => element === document.activeElement), true);
            } else {
                assert.equal(await run.page.locator('#admin-navigation').isVisible(), true);
            }
            // With scripting disabled a native navigation can expose the
            // heading while its blocking stylesheet is still in flight.
            if (!javaScriptEnabled) {
                await run.page.route('**/css/admin.css*', async route => {
                    await new Promise(resolve => setTimeout(resolve, 200));
                    await route.continue();
                }, { times: 1 });
            }
            await nav(run.page, 'Targets', 'Targets');
            await run.page.waitForLoadState('load');
            await run.page.evaluate(() => document.fonts.ready.then(() => true));
            assert.equal(await run.page.locator('.targets-table').evaluate(table => getComputedStyle(table).display), 'block');
            await assertReflow(run.page, '360px Targets, JS ' + javaScriptEnabled);
            let sharedFrame;
            for (const path of ['/admin/users/create', '/admin/operations', '/admin/oauth-clients']) {
                await run.page.goto(base + path);
                const frame = await assertCenteredFrame(run.page, path);
                if (sharedFrame) assert.ok(Math.abs(frame.mainWidth - sharedFrame.mainWidth) <= 1,
                    'Native/mobile pages selected different outer widths.');
                else sharedFrame = frame;
                await assertReflow(run.page, 'native/mobile ' + path);
                if (path === '/admin/oauth-clients') await assertLifecycleCards(run.page);
            }
            pass('360px dark keyboard/disclosure, native navigation and shared canvas/lifecycle cards with JavaScript ' + (javaScriptEnabled ? 'on' : 'off'));
        } finally {
            await run.context.close();
        }
    }
}

async function nativeFormsAndScope(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await nav(page, 'Operational settings', 'Operational settings');
        const batchGroup = page.locator('#settings-target-batch');
        assert.equal(await batchGroup.count(), 1, 'Owner Batch controls must be in the existing audited form.');
        for (const key of ['batch_max_parallelism', 'batch_global_active', 'batch_user_active',
            'batch_worker_max_children', 'batch_worker_max_seconds']) {
            assert.equal(await batchGroup.locator('input[name="values[' + key + ']"]').count(), 1,
                'Batch setting must have one labelled numeric control: ' + key);
        }
        const posts = [];
        page.on('request', request => {
            if (new URL(request.url()).pathname === '/admin/operations' && request.method() === 'PUT') {
                posts.push(request.resourceType());
            }
            if (new URL(request.url()).pathname === '/admin/operations' && request.method() === 'POST') {
                posts.push(request.resourceType());
            }
        });
        const commandRate = page.locator('#settings-ssh-commands input[name="values[ssh_command_operations_per_minute]"]');
        const fileRate = page.locator('#settings-ssh-inline input[name="values[ssh_file_operations_per_minute]"]');
        assert.equal(await commandRate.getAttribute('placeholder'), '30');
        assert.equal(await fileRate.getAttribute('placeholder'), '30');
        assert.equal(await page.locator('[data-operations-category]:visible').count(), 1);
        assert.equal(await page.locator('[data-operations-category="settings-wordpress-responses"]').isVisible(), true);
        await submittedSettings(page.locator('[data-operations-editor]'));
        await selectSettingsCategory(page, 'ssh-commands');
        await commandRate.fill('90');
        await selectSettingsCategory(page, 'ssh-transfers');
        await fileRate.fill('120');
        await selectSettingsCategory(page, 'wordpress-responses');
        await page.locator('input[name="values[wp_response_kib]"]').fill('80');
        assert.equal(await commandRate.inputValue(), '90');
        assert.equal(await fileRate.inputValue(), '120');
        assert.match(await page.locator('[data-operations-draft-summary]').innerText(), /3 changed settings/);
        assert.deepEqual(posts, [], 'Section navigation must never save drafts.');
        await page.locator('input[name="current_password"]').fill('isolated-browser-password');
        await page.locator('[data-admin-owner-approval-input]').check();
        await page.getByRole('button', { name: 'Save operational settings', exact: true }).click();
        await page.waitForLoadState('domcontentloaded');
        await page.getByRole('heading', { name: 'Operational settings', exact: true }).waitFor();
        assert.deepEqual(posts, ['document'], 'Settings submission was intercepted or replayed.');
        assert.equal(await page.locator('input[name="values[wp_response_kib]"]').inputValue(), '80');
        assert.equal(await commandRate.inputValue(), '90');
        assert.equal(await fileRate.inputValue(), '120');

        // Native validation must find the first invalid control even when
        // its category is not the currently displayed section.
        await selectSettingsCategory(page, 'ssh-commands');
        await commandRate.fill('0');
        await selectSettingsCategory(page, 'ssh-transfers');
        await fileRate.fill('0');
        await selectSettingsCategory(page, 'wordpress-responses');
        await page.locator('input[name="current_password"]').fill('isolated-browser-password');
        await page.locator('[data-admin-owner-approval-input]').check();
        await page.getByRole('button', { name: 'Save operational settings', exact: true }).click();
        assert.equal(await commandRate.isVisible(), true);
        assert.equal(await commandRate.evaluate(el => document.activeElement === el), true);
        assert.deepEqual(posts, ['document']);
        await commandRate.fill('90');
        await selectSettingsCategory(page, 'ssh-transfers');
        await fileRate.fill('120');
        await selectSettingsCategory(page, 'wordpress-responses');

        // Native reset button represents a real edit; revert clears the draft.
        const wp = page.locator('input[name="values[wp_response_kib]"]');
        await page.locator('[data-clear-setting="setting_wp_response_kib"]').click();
        assert.equal(await wp.inputValue(), '');
        assert.match(await page.locator('[data-operations-draft-summary]').innerText(), /1 changed settings/);
        await wp.fill('80');
        assert.match(await page.locator('[data-operations-draft-summary]').innerText(), /No draft changes/);

        await page.locator('input[name="values[wp_response_kib]"]').fill('4294967296');
        await selectSettingsCategory(page, 'ssh-commands');
        await commandRate.fill('0');
        await selectSettingsCategory(page, 'ssh-transfers');
        await page.locator('input[name="current_password"]').fill('isolated-browser-password');
        await page.locator('[data-admin-owner-approval-input]').check();
        await page.locator('form[action$="/admin/operations"]').evaluate(form => form.noValidate = true);
        const invalidPost = page.waitForResponse(r => r.request().method() === 'POST'
            && new URL(r.url()).pathname === '/admin/operations');
        await page.getByRole('button', { name: 'Save operational settings', exact: true }).click();
        const invalidReply = await invalidPost;
        assert.equal(invalidReply.status(), 302, 'Server validation must keep native POST/redirect/GET.');
        assert.ok(new URL(invalidReply.headers()['location'], base).searchParams.has('_admin_feedback'),
            'A framework-generated validation redirect must receive its own result token.');
        await page.waitForLoadState('networkidle');
        await page.locator('input[name="values[wp_response_kib]"][aria-invalid="true"]').waitFor();
        assert.equal(await page.locator('input[name="values[wp_response_kib]"]').inputValue(), '4294967296');
        assert.equal(await page.locator('input[name="current_password"]').inputValue(), '', 'The password was restored after invalid input.');
        assert.equal(await page.locator('[data-operations-category="settings-wordpress-responses"]').isVisible(), true);
        assert.equal(await page.locator('[data-operations-link="settings-ssh-commands"]').getByText('Review errors').isVisible(), true);
        await selectSettingsCategory(page, 'ssh-commands');
        assert.equal(await commandRate.getAttribute('aria-invalid'), 'true');
        assert.equal(await commandRate.inputValue(), '0');
        assert.equal(await fileRate.inputValue(), '120');
        assert.deepEqual(posts, ['document', 'document']);

        const editor = page.locator('[data-operations-editor]');
        assert.equal(await editor.getAttribute('data-admin-dirty'), 'true', 'Rejected nested values remain a guarded draft');
        await commandRate.fill('90');
        await selectSettingsCategory(page, 'wordpress-responses');
        await wp.fill('80');
        assert.equal(await editor.getAttribute('data-admin-dirty'), null, 'Reverting restored values clears the guard');

        // A denied CSRF request cannot expire a legitimate test session.
        const denied = await page.request.post(base + '/__browser__/experience-expire');
        assert.equal(denied.status(), 419);
        await page.request.get(base + '/__browser__/experience/viewer');
        await nav(page, 'Targets', 'Targets');
        assert.equal(await page.locator('.admin-nav').getByRole('link', { name: 'Operational settings', exact: true }).count(), 0);
        assert.equal(await page.locator('.admin-nav').getByRole('link', { name: 'Users', exact: true }).count(), 0);
        assert.equal(await page.locator('main').getByText('UI SSH build host', { exact: true }).count(), 0);
        assert.equal(await page.locator('main').getByText('UI Editorial WordPress', { exact: true }).count(), 1);
        const forbidden = await page.goto(base + '/admin/operations');
        assert.equal(forbidden.status(), 403);
        await enter(page, 'viewer');
        const token = await page.locator('form[action$="/admin/logout"] input[name="_token"]').inputValue();
        const expired = await page.request.post(base + '/__browser__/experience-expire', { form: { _token: token } });
        assert.equal(expired.status(), 204);
        await nav(page, 'Dashboard', 'Sign in');
        assert.match(page.url(), /\/admin\/login$/);
        assert.equal(await page.locator('.admin-sidebar').count(), 0);
        assert.deepEqual(run.errors, []);
        pass('native one-shot settings save; CSRF rejection; fresh scoped navigation; expired session returns to native login');
    } finally {
        await run.context.close();
    }
}

async function settingsRecovery(browser) {
    // All accounts and values here belong to the disposable loopback fixture.
    for (const js of [true, false]) {
        const run = await create(browser, {javaScriptEnabled: js, width: js ? 1440 : 390, dark: !js});
        const page = run.page;
        const field = (tab, key) => tab.locator('#setting_' + key);
        const revision = tab => tab.locator('[name="version"]').inputValue();
        const editor = tab => tab.locator('[data-operations-editor]');
        const ready = async tab => {
            if (js) await editor(tab).and(tab.locator('[data-enhanced]')).waitFor();
        };
        const open = async tab => {
            assert.equal((await tab.goto(base + '/admin/operations')).status(), 200);
            await ready(tab);
        };
        const choose = async (tab, category) => {
            if (js) await selectSettingsCategory(tab, category);
        };
        const save = async (tab, password, expected) => {
            await tab.bringToFront();
            await tab.locator('[name="current_password"]').fill(password);
            if (js) {
                const approval = tab.locator('[data-admin-owner-approval-input]');
                assert.equal(await approval.isChecked(), false);
                await approval.check();
            }
            const reply = tab.waitForResponse(r => r.request().method() === 'POST'
                && new URL(r.url()).pathname === '/admin/operations');
            await tab.getByRole('button', {name: 'Save operational settings', exact: true}).click();
            assert.equal((await reply).status(), 302);
            await tab.locator('#admin-feedback').getByText(expected, {exact: true}).waitFor();
            await ready(tab);
            assert.equal(await tab.locator('[name="current_password"]').inputValue(), '');
        };
        const fixturePassword = 'isolated-browser-password';
        const success = 'Operational settings saved. New requests use the updated limits.';
        try {
            await enter(page);
            await open(page);
            const rejected = [];
            for (const scenario of ['revision', 'password', 'field']) {
                const tab = await run.context.newPage();
                tab.on('pageerror', error => run.errors.push(error.message));
                tab.on('request', request => {
                    if (new URL(request.url()).origin !== base) run.external.push(new URL(request.url()).origin);
                });
                await open(tab);
                rejected.push({tab, scenario});
            }
            const stale = rejected[0].tab;
            const start = Number(await revision(page));
            const wpValue = js ? '141' : '142';
            const sshValue = js ? '111' : '112';
            const wp = field(page, 'wp_response_kib');
            const ssh = field(page, 'ssh_command_operations_per_minute');
            await choose(page, 'wordpress-responses');
            await wp.fill(wpValue);
            await choose(page, 'ssh-commands');
            await ssh.fill(sshValue);
            await submittedSettings(editor(page));
            await save(page, fixturePassword, success);
            assert.equal(Number(await revision(page)), start + 1);
            const persisted = await submittedSettings(editor(page));
            const recovery = 'Your earlier draft was not applied. Current saved settings are shown. Review and re-enter your intended changes, then confirm and save.';
            for (const {tab, scenario} of rejected) {
                await tab.bringToFront();
                await choose(tab, 'wordpress-responses');
                await field(tab, 'wp_response_kib').fill(scenario === 'field' ? '1' : '255');
                if (scenario === 'field') {
                    // Exercise actual server rejection before version comparison.
                    await editor(tab).evaluate(form => form.noValidate = true);
                }
                await save(tab, scenario === 'password' ? 'invalid-test-value' : fixturePassword, recovery);
                const feedback = tab.locator('#admin-feedback');
                assert.equal(await tab.locator('[data-admin-feedback]').count(), 1);
                assert.equal(await tab.locator('main [role="alert"]:visible').count(), 1);
                assert.equal(await tab.getByText(recovery, {exact: true}).count(), 1);
                assert.equal(await tab.getByText(/Reload the page before saving/).count(), 0);
                assert.equal(await feedback.getByText('Operational settings changed while you were editing.', {exact: true}).count(), 1);
                assert.equal(await feedback.getAttribute('autofocus'), '');
                if (scenario === 'password') {
                    assert.equal(await tab.getByText('The current password is invalid.', {exact: true}).count(), 1);
                    assert.match(await tab.locator('[name="current_password"]').getAttribute('aria-describedby'), /current-password-error/);
                    assert.equal(await feedback.locator('#current-password-error').count(), 1);
                } else if (scenario === 'field') {
                    assert.match(await feedback.innerText(), /wp response kib/);
                }
                assert.equal(await revision(tab), await revision(page));
                assert.deepEqual(await submittedSettings(editor(tab)), persisted);
                assert.equal(await editor(tab).locator('input[type="number"][aria-invalid="true"]').count(), 0);
                if (js) {
                    await tab.waitForFunction(() => document.activeElement?.id === 'admin-feedback');
                    assert.equal(await editor(tab).getAttribute('data-admin-dirty'), null);
                    assert.equal(await tab.locator('[data-admin-owner-approval-input]').isChecked(), false);
                }
                await assertReflow(tab, 'Settings conflict ' + scenario + ' ' + js);
                if (artifactDirectory) await tab.screenshot({
                    path: join(artifactDirectory, 'settings-conflict-' + scenario + '-' + js + '.png'), fullPage: true,
                });
                if (tab !== stale) await tab.close();
            }
            await stale.bringToFront();
            await choose(stale, 'ssh-commands');
            await field(stale, 'ssh_command_operations_per_minute').fill('119');
            if (js) {
                const password = stale.locator('[name="current_password"]');
                await password.fill(fixturePassword);
                const url = stale.url();
                await stale.getByRole('button', {name: 'Save operational settings', exact: true}).click();
                await editor(stale).getByText('After entering or choosing your current password, explicitly check this confirmation before submitting.', {exact: true}).waitFor();
                assert.equal(stale.url(), url);
                assert.equal(Number(await revision(stale)), start + 1);
            }
            await save(stale, 'invalid-test-value', 'The current password is invalid.');
            assert.equal(await revision(stale), await revision(page));
            assert.equal(await field(stale, 'ssh_command_operations_per_minute').inputValue(), '119');
            assert.equal(await field(stale, 'wp_response_kib').inputValue(), wpValue);
            if (js) {
                assert.equal(await editor(stale).getAttribute('data-admin-dirty'), 'true');
                assert.equal(await stale.locator('[data-admin-owner-approval-input]').isChecked(), false);
                await choose(stale, 'ssh-commands');
                await field(stale, 'ssh_command_operations_per_minute').fill(sshValue);
                assert.equal(await editor(stale).getAttribute('data-admin-dirty'), null);
                await field(stale, 'ssh_command_operations_per_minute').fill('119');
            }
            if (artifactDirectory) await stale.screenshot({
                path: join(artifactDirectory, 'settings-password-error-' + js + '.png'), fullPage: true,
            });
            await save(stale, fixturePassword, success);
            assert.equal(Number(await revision(stale)), start + 2);
            await open(page);
            assert.equal(await wp.inputValue(), wpValue);
            assert.equal(await ssh.inputValue(), '119');
            await choose(page, 'wordpress-responses');
            if (js) await page.locator('[data-clear-setting="setting_wp_response_kib"]').click();
            else await wp.fill('');
            await save(page, fixturePassword, success);
            assert.equal(Number(await revision(page)), start + 3);
            assert.equal(await wp.inputValue(), '');
            assert.equal(await ssh.inputValue(), '119');
            await stale.close();
            assert.deepEqual(run.errors, []);
            assert.deepEqual(run.external, []);
            pass('Settings concurrent revision/password/field recovery, one focused notice, exact allowlist values, re-confirmation, retry and reset; ' + (js ? 'JS' : 'native'));
        } finally {
            await run.context.close();
        }
    }
}

async function assertReflow(page, scenario) {
    const dimensions = await page.evaluate(() => ({
        viewport: innerWidth, document: document.documentElement.scrollWidth,
    }));
    if (dimensions.document > dimensions.viewport) {
        dimensions.overflow = await page.evaluate(() => Array.from(document.querySelectorAll('#main-content *'))
            .filter(element => element.getClientRects().length && element.getBoundingClientRect().right > innerWidth + 1)
            .slice(0, 16).map(element => ({
                tag: element.tagName, id: element.id, className: element.getAttribute('class'),
                right: Math.round(element.getBoundingClientRect().right),
                width: Math.round(element.getBoundingClientRect().width),
            })));
    }
    assert.ok(dimensions.document <= dimensions.viewport,
        scenario + ' widened the page: ' + JSON.stringify(dimensions));
}

async function adaptation(browser) {
    const run = await create(browser, { width: 320 });
    const page = run.page;
    try {
        await enter(page);
        // This is 320 CSS pixels, independent of device scale or a phone preset.
        assert.equal(await page.evaluate(() => innerWidth), 320);
        for (const path of ['/admin', '/admin/targets',
            '/admin/targets/create?connector_type=ssh_direct', '/admin/operations']) {
            await page.goto(base + path);
            await page.locator('#main-content h1').waitFor();
            await assertReflow(page, '320 CSS px ' + path);
        }

        await page.setViewportSize({ width: 1280, height: 900 });
        const field = page.locator('input[name="values[wp_response_kib]"]');
        const original = await field.evaluate(element => parseFloat(getComputedStyle(element).fontSize));
        const rootSize = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize));
        // A text-size fixture, not device scaling or a claim of browser zoom.
        await page.addStyleTag({ content: 'html { font-size: ' + rootSize * 2 + 'px !important; }' });
        await page.waitForFunction(expected => parseFloat(getComputedStyle(
            document.querySelector('input[name="values[wp_response_kib]"]')).fontSize) === expected,
        original * 2, { timeout: 2000 });
        const enlarged = await field.evaluate(element => parseFloat(getComputedStyle(element).fontSize));
        assert.equal(enlarged, original * 2, 'Form text did not resize to 200%.');
        await assertReflow(page, '200% text settings');
        assert.notEqual(await page.locator('.operations-sections').evaluate(element => getComputedStyle(element).position), 'sticky',
            'Local navigation must stack when the scaled editor canvas cannot accommodate both columns.');
        if (artifactDirectory) await page.screenshot({ path: join(artifactDirectory, 'operations-200pct-text.png') });
        assert.equal(await field.isVisible(), true);
        assert.equal(await page.getByRole('button', { name: 'Save operational settings', exact: true }).isVisible(), true);
        assert.equal(await page.locator('label[for="setting_wp_response_kib"]').count(), 1);

        for (const path of ['/admin/users/create', '/admin/oauth-clients']) {
            await page.goto(base + path);
            const sizes = await page.evaluate(() => ({
                root: parseFloat(getComputedStyle(document.documentElement).fontSize),
                main: parseFloat(getComputedStyle(document.querySelector('main')).fontSize),
                note: document.querySelector('.lifecycle-card p')
                    ? parseFloat(getComputedStyle(document.querySelector('.lifecycle-card p')).fontSize) : null,
            }));
            await page.addStyleTag({ content: 'html { font-size: ' + sizes.root * 2 + 'px !important; }' });
            await page.waitForFunction(({ main, note }) =>
                parseFloat(getComputedStyle(document.querySelector('main')).fontSize) === main * 2
                && (note === null || parseFloat(getComputedStyle(document.querySelector('.lifecycle-card p')).fontSize) === note * 2),
            sizes, { timeout: 2000 });
            await assertCenteredFrame(page, '200% text ' + path);
            await assertReflow(page, '200% text ' + path);
            if (path === '/admin/oauth-clients') await assertLifecycleCards(page);
        }

        await page.setViewportSize({ width: 320, height: 900 });
        await page.goto(base + '/admin/targets');
        // Change only fixture content/direction in an actual rendered inventory.
        // No translated application or second implementation is introduced.
        const longName = 'درگاه تحریریه — WordPress / محیط آزمایش ' + 'LongConnectorName'.repeat(12);
        await page.locator('.target-display-name').first().evaluate((element, text) => {
            document.documentElement.dir = 'rtl';
            element.textContent = text;
        }, longName);
        assert.equal(await page.locator('.target-display-name').first().innerText(), longName);
        await assertReflow(page, 'RTL mixed-script long Target name');
        const identity = await page.locator('.target-cell-identity').first().evaluate(element => {
            const name = element.querySelector('.target-display-name').getBoundingClientRect();
            const cell = element.getBoundingClientRect();
            return { direction: getComputedStyle(element).direction,
                contained: name.left >= cell.left - 1 && name.right <= cell.right + 1 };
        });
        assert.equal(identity.direction, 'rtl');
        assert.equal(identity.contained, true, 'Long mixed-script name escaped its inventory cell.');

        await page.goto(base + '/admin');
        await page.evaluate(() => { document.documentElement.dir = 'rtl'; });
        const technicalId = 'ui-error-1:connector/v2?scope=read-only';
        await page.locator('[aria-labelledby="needs-review-title"] bdi code').first()
            .evaluate((element, text) => { element.textContent = text; }, technicalId);
        const isolation = await page.locator('[aria-labelledby="needs-review-title"] bdi').first()
            .evaluate(element => ({ direction: getComputedStyle(element).direction,
                bidi: getComputedStyle(element).unicodeBidi, text: element.textContent }));
        assert.equal(isolation.direction, 'ltr');
        assert.equal(isolation.bidi, 'isolate');
        assert.equal(isolation.text, technicalId);
        await assertReflow(page, 'RTL Dashboard with isolated technical identifier');
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('320 CSS px reflow; measured 200% settings/User/lifecycle text; RTL mixed-script long names and isolated technical IDs');
    } finally {
        await run.context.close();
    }
}

function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}

async function deadline(promise, label) {
    let timer;
    try {
        return await Promise.race([promise, new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('Timed out waiting for ' + label)), 5000);
        })]);
    } finally { clearTimeout(timer); }
}

async function enhancedTargetsReady(page) {
    await page.waitForFunction(() => document.querySelector('.admin-nav a[href$="/targets"]')?.getAttribute('data-turbo') === 'true');
}

async function resilience(browser) {
    const run = await create(browser);
    const page = run.page;
    let release = () => {};
    try {
        await enter(page);
        await enhancedTargetsReady(page);
        await page.evaluate(() => { window.__resilienceDocument = 'original'; });
        const held = deferred();
        release = held.resolve;
        await page.route(base + '/admin/targets', async route => {
            await held.promise;
            await route.continue();
        });
        const started = page.waitForRequest(base + '/admin/targets');
        await page.locator('.admin-nav').getByRole('link', { name: 'Targets', exact: true }).click();
        await started;
        await page.waitForFunction(() => document.getElementById('main-content').getAttribute('aria-busy') === 'true');
        const status = page.locator('#admin-navigation-status');
        assert.equal(await status.getAttribute('role'), 'status');
        assert.equal(await status.getAttribute('aria-live'), 'polite');
        assert.equal(await status.innerText(), await page.locator('body').getAttribute('data-loading-message'));
        assert.equal(await page.getByRole('heading', { name: 'Gateway overview', exact: true }).isVisible(), true);
        held.resolve();
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        assert.equal(await page.locator('#main-content').getAttribute('aria-busy'), null);
        assert.equal(await status.innerText(), await page.title());
        assert.equal(await page.evaluate(() => window.__resilienceDocument), 'original');
        await page.unroute(base + '/admin/targets');
        pass('held enhanced GET retains current content and exposes live loading/busy state');

        await nav(page, 'Dashboard', 'Gateway overview');
        await enhancedTargetsReady(page);
        const oldResponse = deferred();
        const responseReady = deferred();
        const delivered = deferred();
        release = oldResponse.resolve;
        await page.route(base + '/admin/targets', async route => {
            // Fetch real Laravel HTML, then hold only its delivery to the browser.
            const response = await route.fetch();
            responseReady.resolve({ status: response.status(), navigation: route.request().isNavigationRequest() });
            await oldResponse.promise;
            try { await route.fulfill({ response }); } finally { delivered.resolve(); }
        });
        await page.locator('.admin-nav').getByRole('link', { name: 'Targets', exact: true }).click();
        const delayedResponse = await deadline(responseReady.promise, 'delayed Laravel response');
        assert.equal(delayedResponse.status, 200);
        assert.equal(delayedResponse.navigation, false, 'Stale response case must hold an enhanced GET.');
        await nav(page, 'Activity', 'Operator activity view');
        await page.waitForFunction(() => document.getElementById('admin-navigation-status').textContent === document.title);
        const latestTitle = await page.title();
        oldResponse.resolve();
        await deadline(delivered.promise, 'delivery of delayed response');
        await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
        assert.match(page.url(), /\/admin\/activity$/);
        assert.equal(await page.title(), latestTitle);
        assert.equal(await page.locator('#admin-navigation-status').innerText(), latestTitle);
        assert.equal(await page.evaluate(() => window.__resilienceDocument), 'original');
        assert.equal(await page.locator('.admin-nav [aria-current="page"]').innerText(), 'Activity');
        assert.equal(await page.getByRole('heading', { name: 'Operator activity view', exact: true }).isVisible(), true);
        assert.equal(await page.locator('#main-content').getAttribute('aria-busy'), null);
        await page.unroute(base + '/admin/targets');
        await enhancedTargetsReady(page);

        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('enhanced GET live loading state; delayed older HTML cannot overwrite latest destination');
    } finally {
        release();
        await run.context.close();
    }
}

async function networkFailure(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await enhancedTargetsReady(page);
        await page.evaluate(() => { window.__beforeFailureDocument = true; });
        const errorStates = [];
        const mutations = [];
        page.on('request', request => { if (request.method() !== 'GET') mutations.push(request.method()); });
        await page.exposeFunction('__recordNavigationError', state => { errorStates.push(state); });
        await page.evaluate(() => {
            // Passive observation after the product handler; never cancel Turbo's
            // event or replace its error behavior with fixture markup.
            document.addEventListener('turbo:fetch-request-error', () => {
                const status = document.getElementById('admin-navigation-status');
                window.__recordNavigationError({ text: status.textContent,
                    expected: document.body.dataset.navigationErrorMessage,
                    role: status.getAttribute('role'), live: status.getAttribute('aria-live'),
                    busy: document.getElementById('main-content').getAttribute('aria-busy') });
            });
        });
        let failures = 0;
        let nativeFallbacks = 0;
        await page.route(base + '/admin/targets', async route => {
            if (route.request().resourceType() === 'document') {
                nativeFallbacks++;
                await route.continue();
            } else {
                failures++;
                await route.abort('failed');
            }
        });
        const fallback = page.waitForRequest(request => request.url() === base + '/admin/targets'
            && request.resourceType() === 'document' && request.isNavigationRequest());
        await page.locator('.admin-nav').getByRole('link', { name: 'Targets', exact: true }).click();
        await fallback;
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        assert.equal(failures, 1, 'Only the enhanced GET must be aborted.');
        assert.equal(nativeFallbacks, 1, 'Failed enhanced GET must fall back to one real native GET.');
        assert.match(page.url(), /\/admin\/targets$/);
        assert.match(await page.title(), /Targets/);
        const currentLink = page.locator('.admin-nav a[aria-current="page"]');
        assert.equal(await currentLink.count(), 1, 'Exactly one current navigation link must remain after fallback.');
        assert.equal((await currentLink.innerText()).trim(), 'Targets');
        assert.equal(await page.evaluate(() => window.__beforeFailureDocument), undefined);
        assert.equal(await page.locator('#main-content').getAttribute('aria-busy'), null);
        assert.equal(errorStates.length, 1, 'The product did not expose its navigation error state.');
        assert.equal(errorStates[0].text, errorStates[0].expected);
        assert.ok(errorStates[0].text.length > 0);
        assert.equal(errorStates[0].role, 'status');
        assert.equal(errorStates[0].live, 'polite');
        assert.equal(errorStates[0].busy, null);
        assert.deepEqual(mutations, [], 'A read failure must not replay any mutation.');
        // Pinned Turbo rethrows this one injected network failure after announcing
        // and initiating native fallback. Unexpected page errors still fail.
        assert.deepEqual(run.errors, ['Failed to fetch']);
        assert.deepEqual(run.external, []);
        pass('failed enhanced GET announces error, clears busy state and performs one real native GET with fresh shell');
    } finally {
        await run.context.close();
    }
}

async function fragmentHistory(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await nav(page, 'Targets', 'Targets');
        await nav(page, 'Operational settings', 'Operational settings');
        await enhancedTargetsReady(page);
        const field = page.locator('input[name="values[wp_response_kib]"]');
        const initialValue = await field.inputValue();
        await field.fill('79');
        await page.evaluate(() => { window.__fragmentDocument = 'dirty-settings'; });
        const initial = await page.evaluate(() => ({ length: history.length, state: history.state, title: document.title }));
        const reads = [];
        page.on('request', request => {
            if (new URL(request.url()).pathname === '/admin/operations') reads.push(request.method());
        });
        for (const id of ['settings-wordpress-responses', 'settings-ssh-commands', 'settings-ssh-jobs']) {
            await selectSettingsCategory(page, id.replace('settings-', ''));
            assert.equal(new URL(page.url()).hash, '#' + id);
            assert.equal(await field.inputValue(), '79');
            assert.equal(await page.locator('#' + id).evaluate(element => document.activeElement === element), true);
            assert.equal(await page.evaluate(() => history.length), initial.length, 'A section link added an unindexed history entry.');
            assert.deepEqual(await page.evaluate(() => history.state), initial.state);
            assert.equal(await page.title(), initial.title);
            assert.equal(await page.locator('.admin-nav [aria-current="page"]').innerText(), 'Operational settings');
        }
        const sectionLocation = page.url();
        const cancelled = deferred();
        page.once('dialog', async dialog => { await dialog.dismiss(); cancelled.resolve(); });
        await page.evaluate(() => history.back());
        await deadline(cancelled.promise, 'dirty section Back confirmation');
        await page.waitForURL(sectionLocation);
        assert.equal(await field.inputValue(), '79', 'Cancelled section Back erased the dirty setting.');
        assert.equal(await page.evaluate(() => window.__fragmentDocument), 'dirty-settings');
        assert.equal(await page.locator('#settings-ssh-jobs').evaluate(element => document.activeElement === element), true);
        assert.deepEqual(reads, [], 'Section links or cancelled Back issued an unnecessary read.');
        page.once('dialog', dialog => dialog.accept());
        await page.evaluate(() => history.back());
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        await page.goForward();
        await page.getByRole('heading', { name: 'Operational settings', exact: true }).waitFor();
        await enhancedTargetsReady(page);
        assert.equal(await field.inputValue(), initialValue, 'Forward restored a discarded section edit.');
        assert.equal(new URL(page.url()).hash, '#settings-ssh-jobs');

        assert.equal(await page.locator('[data-operations-category="settings-ssh-jobs"]').isVisible(), true);
        // The actual keyboard skip link shares fragment handling and must not
        // introduce a second history model or clear the native form dirty flag.
        await selectSettingsCategory(page, 'wordpress-responses');
        await field.fill('83');
        const beforeSkip = await page.evaluate(() => ({ length: history.length, state: history.state }));
        await page.locator('.skip-link').focus();
        await page.keyboard.press('Enter');
        assert.equal(new URL(page.url()).hash, '#main-content');
        assert.equal(await page.evaluate(() => document.activeElement.id), 'main-content');
        assert.equal(await page.evaluate(() => history.length), beforeSkip.length);
        assert.deepEqual(await page.evaluate(() => history.state), beforeSkip.state);
        assert.equal(await field.inputValue(), '83');
        assert.equal(await page.title(), initial.title);
        assert.equal(await page.locator('.admin-nav [aria-current="page"]').innerText(), 'Operational settings');
        const skipLocation = page.url();
        const skipCancelled = deferred();
        page.once('dialog', async dialog => { await dialog.dismiss(); skipCancelled.resolve(); });
        await page.evaluate(() => history.back());
        await deadline(skipCancelled.promise, 'dirty skip-link Back confirmation');
        await page.waitForURL(skipLocation);
        assert.equal(await field.inputValue(), '83');
        page.once('dialog', dialog => dialog.accept());
        await page.evaluate(() => history.back());
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        await page.goForward();
        await page.getByRole('heading', { name: 'Operational settings', exact: true }).waitFor();
        assert.equal(await field.inputValue(), initialValue, 'Forward restored a discarded skip-link edit.');
        assert.equal(new URL(page.url()).hash, '#main-content');
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('declared section and keyboard skip links preserve Turbo history, focus and dirty Back/Forward guards');
    } finally {
        await run.context.close();
    }

    const native = await create(browser, { javaScriptEnabled: false });
    try {
        await enter(native.page);
        await native.page.goto(base + '/admin/operations');
        const initialLength = await native.page.evaluate(() => history.length);
        assert.equal(await native.page.locator('[data-operations-category]:visible').count(), 6);
        await native.page.locator('.section-nav').getByRole('link', { name: 'WordPress', exact: true }).click();
        assert.equal(new URL(native.page.url()).hash, '#settings-wordpress-responses');
        assert.equal(await native.page.evaluate(() => history.length), initialLength + 1);
        await native.page.locator('.skip-link').focus();
        await native.page.keyboard.press('Enter');
        assert.equal(new URL(native.page.url()).hash, '#main-content');
        assert.equal(await native.page.evaluate(() => document.activeElement.id), 'main-content');
        assert.deepEqual(native.external, []);
        pass('JavaScript-off declared section and keyboard skip links retain native fragment behavior');
    } finally {
        await native.context.close();
    }
}

async function coherentAssetRefresh(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await enhancedTargetsReady(page);
        const originalCss = readFileSync(join(__dirname, '../../public/css/admin.css'), 'utf8');
        const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
        const marker = 'coherent-review-136';
        const changedCss = originalCss + '\n:root { --admin-browser-asset-refresh: ' + marker + '; }\n';
        const changedDigest = sha256(changedCss);
        const originalHref = await page.locator('link[rel="stylesheet"][data-turbo-track="reload"]').getAttribute('href');
        const changedUrl = new URL(originalHref);
        const originalVersion = changedUrl.searchParams.get('v');
        assert.ok(originalVersion.endsWith('-' + sha256(originalCss).slice(0, 12)), 'Original stylesheet URL did not fingerprint its real bytes.');
        changedUrl.searchParams.set('v', originalVersion.slice(0, -12) + changedDigest.slice(0, 12));
        const changedHref = changedUrl.href;
        assert.notEqual(changedHref, originalHref);
        assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement)
            .getPropertyValue('--admin-browser-asset-refresh').trim()), '');
        await page.evaluate(() => { window.__assetRefreshDocument = 'old-document'; });
        const reads = [];
        const mutations = [];
        page.on('request', request => { if (request.method() !== 'GET') mutations.push(request.method()); });
        await page.route(changedHref, route => route.fulfill({
            status: 200, contentType: 'text/css', headers: { 'Cache-Control': 'no-store' }, body: changedCss,
        }));
        await page.route(base + '/admin/targets', async route => {
            // Every response remains real Laravel HTML. Apply the identical
            // coherent tracked-asset head to enhanced and native fallback GETs.
            const response = await route.fetch();
            assert.equal(response.status(), 200);
            const html = await response.text();
            assert.ok(html.includes(originalHref), 'Real server HTML lacked its original tracked stylesheet.');
            reads.push(route.request().isNavigationRequest() ? 'native' : 'enhanced');
            await route.fulfill({ response, body: html.replaceAll(originalHref, changedHref) });
        });
        const cssResponse = page.waitForResponse(changedHref);
        const nativeRequest = page.waitForRequest(request => request.url() === base + '/admin/targets'
            && request.isNavigationRequest());
        await page.locator('.admin-nav').getByRole('link', { name: 'Targets', exact: true }).click();
        await nativeRequest;
        await page.getByRole('heading', { name: 'Targets', exact: true }).waitFor();
        await page.waitForFunction(expected => getComputedStyle(document.documentElement)
            .getPropertyValue('--admin-browser-asset-refresh').trim() === expected, marker);
        const deliveredCss = await (await cssResponse).body();
        assert.equal(sha256(deliveredCss), changedDigest, 'New fingerprint did not serve the expected modified real CSS bytes.');
        assert.equal(await page.locator('link[rel="stylesheet"][data-turbo-track="reload"]').getAttribute('href'), changedHref);
        assert.equal(await page.evaluate(() => window.__assetRefreshDocument), undefined, 'Tracked asset change retained the old document.');
        assert.match(page.url(), /\/admin\/targets$/);
        assert.match(await page.title(), /Targets/);
        assert.equal(await page.locator('.admin-nav [aria-current="page"]').innerText(), 'Targets');
        assert.deepEqual(reads, ['enhanced', 'native']);
        assert.deepEqual(mutations, []);
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('coherent intercepted asset update reloads document and uses new SHA256-fingerprinted real CSS bytes');
    } finally {
        await run.context.close();
    }
}

async function attachmentUnload(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page);
        await page.goto(base + '/admin/targets/ui-ssh-connected');
        // Resume is an actual local-only inventory mutation; no connector call.
        await page.getByRole('button', { name: 'Resume Target operations', exact: true }).click();
        const fileDisclosure = page.locator('details.admin-collapsible-panel')
            .filter({has: page.locator('#ssh_download_path')});
        const removalDisclosure = page.locator('details.admin-collapsible-panel')
            .filter({has: page.locator('#forget_target_id')});
        assert.equal(await fileDisclosure.evaluate(el => el.open), false,
            'SSH file transfer starts collapsed without suppressing primary Verify');
        assert.equal(await removalDisclosure.evaluate(el => el.open), false,
            'Destructive Target operations start collapsed');
        await fileDisclosure.locator('summary').click();
        await removalDisclosure.locator('summary').click();
        assert.equal(await page.locator('#ssh_download_path').isVisible(), true);
        assert.equal(await page.locator('#forget_target_id').isVisible(), true);
        const upload = page.locator('form').filter({ has: page.locator('#ssh_upload_file') });
        const downloadForm = page.locator('form').filter({ has: page.locator('#ssh_download_path') });
        const forget = page.locator('form').filter({ has: page.locator('#forget_target_id') });
        const downloadAction = await downloadForm.getAttribute('action');
        const token = await downloadForm.locator('input[name="_token"]').inputValue();
        const posts = [];
        const forbidden = [];
        for (const form of [upload, forget]) {
            await page.route(await form.getAttribute('action'), async route => {
                forbidden.push(route.request().method());
                await route.abort('blockedbyclient');
            });
        }
        await page.route(downloadAction, async route => {
            const request = route.request();
            const data = new URLSearchParams(request.postData());
            posts.push({ method: request.method(), native: request.isNavigationRequest(),
                type: request.resourceType(), keys: [...data.keys()].sort(),
                csrf: data.get('_token') === token, path: data.get('path') });
            // Never forward this request: no PHP file controller or SSH executes.
            await route.fulfill({ status: 200, contentType: 'application/octet-stream',
                headers: { 'Content-Disposition': 'attachment; filename="browser-attachment-fixture.txt"',
                    'X-Content-Type-Options': 'nosniff' }, body: 'Harmless isolated browser attachment.\n' });
        });
        await page.locator('#ssh_upload_file').setInputFiles({ name: 'unsaved-upload.txt',
            mimeType: 'text/plain', buffer: Buffer.from('Unsaved synthetic upload.\n') });
        await page.locator('#ssh_upload_destination').fill('/fixture/unsaved-upload.txt');
        await page.locator('#ssh_upload_staging').fill('/fixture/private-staging');
        await page.locator('#forget_target_id').fill('keep-this-local-draft');
        await page.locator('#ssh_download_path').fill('/fixture/read-only.txt');
        await page.evaluate(() => { window.__attachmentDocument = 'original-target'; });
        const first = deferred();
        const dialogs = [];
        const dismiss = async dialog => {
            dialogs.push(dialog.type()); await dialog.dismiss(); first.resolve('cancelled');
        };
        const downloaded = () => first.resolve('attachment');
        page.once('dialog', dismiss);
        page.once('download', downloaded);
        await downloadForm.getByRole('button', { name: 'Download verified file', exact: true }).click();
        const result = await deadline(first.promise, 'native download cancellation or attachment');
        page.off('dialog', dismiss);
        page.off('download', downloaded);
        let failureState;
        if (result === 'attachment') {
            await page.reload();
            failureState = { dialogs, posts: posts.length,
                sentinel: await page.evaluate(() => window.__attachmentDocument || null),
                forgottenDraft: await page.locator('#forget_target_id').inputValue(),
                uploadDraft: await page.locator('#ssh_upload_destination').inputValue() };
        }
        assert.equal(result, 'cancelled', 'Native download bypassed other drafts; reload state: ' + JSON.stringify(failureState));
        assert.deepEqual(dialogs, ['beforeunload']);
        assert.deepEqual(posts, [], 'Cancelled departure dispatched the native POST.');
        assert.equal(await downloadForm.getAttribute('data-admin-dirty'), 'true', 'Cancelled unload falsely marked the submitted draft saved.');
        assert.equal(await page.locator('#ssh_download_path').inputValue(), '/fixture/read-only.txt');
        assert.equal(await page.locator('#forget_target_id').inputValue(), 'keep-this-local-draft');
        assert.equal(await page.locator('#ssh_upload_destination').inputValue(), '/fixture/unsaved-upload.txt');
        assert.equal(await page.locator('#ssh_upload_file').evaluate(element => element.files[0]?.name), 'unsaved-upload.txt');
        const attachment = page.waitForEvent('download');
        const accepted = deferred();
        page.once('dialog', async dialog => {
            dialogs.push(dialog.type()); await dialog.accept(); accepted.resolve();
        });
        await downloadForm.getByRole('button', { name: 'Download verified file', exact: true }).click();
        await deadline(accepted.promise, 'accepted native attachment departure');
        const file = await attachment;
        assert.equal(file.suggestedFilename(), 'browser-attachment-fixture.txt');
        assert.equal(await file.failure(), null);
        const chunks = [];
        for await (const chunk of await file.createReadStream()) chunks.push(chunk);
        assert.equal(Buffer.concat(chunks).toString('utf8'), 'Harmless isolated browser attachment.\n');
        assert.deepEqual(posts, [{ method: 'POST', native: true, type: 'document',
            keys: ['_token', 'path'], csrf: true, path: '/fixture/read-only.txt' }]);
        assert.deepEqual(dialogs, ['beforeunload', 'beforeunload']);
        const assertRetained = async () => {
            assert.equal(await page.evaluate(() => window.__attachmentDocument), 'original-target');
            assert.match(page.url(), /\/admin\/targets\/ui-ssh-connected$/);
            assert.equal(await page.locator('#forget_target_id').inputValue(), 'keep-this-local-draft');
            assert.equal(await page.locator('#ssh_upload_destination').inputValue(), '/fixture/unsaved-upload.txt');
            assert.equal(await page.locator('#ssh_upload_staging').inputValue(), '/fixture/private-staging');
            assert.equal(await page.locator('#ssh_upload_file').evaluate(element => element.files[0]?.name), 'unsaved-upload.txt');
            assert.equal(await upload.getAttribute('data-admin-dirty'), 'true');
            assert.equal(await forget.getAttribute('data-admin-dirty'), 'true');
        };
        await assertRetained();
        const reloadCancelled = deferred();
        page.once('dialog', async dialog => {
            dialogs.push(dialog.type()); await dialog.dismiss(); reloadCancelled.resolve();
        });
        // A cancelled reload has no commit for Playwright's navigation waiter.
        await page.evaluate(() => { location.reload(); });
        await deadline(reloadCancelled.promise, 'retained attachment document reload guard');
        await assertRetained();
        const closeCancelled = deferred();
        page.once('dialog', async dialog => {
            dialogs.push(dialog.type()); await dialog.dismiss(); closeCancelled.resolve();
        });
        const close = page.close({ runBeforeUnload: true });
        await deadline(closeCancelled.promise, 'retained attachment document close guard');
        await close;
        assert.equal(page.isClosed(), false);
        await assertRetained();
        assert.deepEqual(dialogs, Array(4).fill('beforeunload'));
        assert.equal(posts.length, 1, 'Attachment or cancelled departures replayed the native POST.');
        assert.deepEqual(forbidden, []);
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('native SSH attachment cancellation sends no POST; accepted one-shot download retains other drafts and reload/close guards');
    } finally {
        await run.context.close();
    }
}

async function semanticDirtyForms(browser) {
    const run = await create(browser);
    try {
        const { page } = run;
        await enter(page);
        const prompts = [];
        page.on('dialog', async dialog => {
            prompts.push(dialog.type());
            await dialog.accept();
        });

        await page.goto(base + '/admin/targets/ui-ssh-connected/edit');
        const identityForm = page.locator('form').filter({ has: page.locator('#display_name') });
        const name = page.locator('#display_name');
        const original = await name.inputValue();
        assert.equal(await identityForm.getAttribute('data-admin-dirty'), null, 'Target edit starts pristine');
        await name.evaluate(element => element.dispatchEvent(new Event('change', { bubbles: true })));
        assert.equal(await identityForm.getAttribute('data-admin-dirty'), null, 'Synthetic unchanged event is not a draft');
        await name.fill(original + ' changed');
        assert.equal(await identityForm.getAttribute('data-admin-dirty'), 'true');
        await name.fill(original);
        assert.equal(await identityForm.getAttribute('data-admin-dirty'), null, 'Reverted edit must clear dirty state');

        const sshForm = page.locator('#ssh-reconfiguration');
        const connectorDisclosure = page.locator('details.admin-collapsible-panel').filter({has: sshForm});
        assert.equal(await connectorDisclosure.evaluate(el => el.open), false);
        await connectorDisclosure.locator('summary').click();
        assert.equal(await sshForm.isVisible(), true);
        const trust = page.locator('#ssh_edit_trust_confirmed');
        assert.equal(await sshForm.getAttribute('data-admin-dirty'), null, 'SSH edit initializes clean');
        await trust.check();
        assert.equal(await sshForm.getAttribute('data-admin-dirty'), 'true', 'Checkbox change is an unsaved edit');
        await trust.uncheck();
        assert.equal(await sshForm.getAttribute('data-admin-dirty'), null, 'Reverted checkbox must clear dirty state');

        // A browser/password manager can fill the confirmation-only password
        // after the form's initial baseline, without any user configuration edit.
        await page.goto(base + '/admin/targets/ui-ssh-connected');
        const forgetPassword = page.locator('#forget_owner_password');
        await forgetPassword.evaluate(input => {
            input.value = 'synthetic-autofill-not-a-target-edit';
            input.dispatchEvent(new Event('change', { bubbles: true }));
        });
        assert.equal(await forgetPassword.locator('xpath=ancestor::form').getAttribute('data-admin-dirty'), null,
            'Autofilled confirmation-only password must not mark Target details dirty');
        await page.getByRole('link', { name: 'Edit Target', exact: true }).click();
        // The enhanced GET is asynchronous. Verify the destination before
        // starting another navigation; otherwise the old page can race it.
        await page.waitForURL(base + '/admin/targets/ui-ssh-connected/edit');
        await page.getByRole('heading', { name: 'Edit Target', exact: true }).waitFor();
        assert.equal(prompts.length, 0, 'Edit Target must not warn for a background password fill');

        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(prompts, [], 'Pristine/reverted forms must not warn during Turbo navigation');

        await page.goto(base + '/admin/users/create');
        const userForm = page.locator('form[data-user-role-form]');
        assert.equal(await userForm.getAttribute('data-admin-dirty'), null, 'User create initializes clean');
        await page.locator('#current_password').evaluate(input => {
            input.value = 'synthetic-autofill-not-a-user-edit';
            input.dispatchEvent(new Event('change', { bubbles: true }));
        });
        assert.equal(await userForm.getAttribute('data-admin-dirty'), null,
            'Autofilled current password must not appear as an unsaved User change');
        const email = page.locator('#email');
        await email.evaluate(element => element.dispatchEvent(new Event('input', { bubbles: true })));
        assert.equal(await userForm.getAttribute('data-admin-dirty'), null);
        await email.fill('edited@example.test');
        assert.equal(await userForm.getAttribute('data-admin-dirty'), 'true');
        await email.fill('');
        assert.equal(await userForm.getAttribute('data-admin-dirty'), null, 'Reverted User input must clear dirty state');
        const access = page.locator('#access_enabled');
        const initialAccess = await access.isChecked();
        if (initialAccess) await access.uncheck(); else await access.check();
        assert.equal(await userForm.getAttribute('data-admin-dirty'), 'true', 'User checkbox is meaningful');
        if (initialAccess) await access.check(); else await access.uncheck();
        assert.equal(await userForm.getAttribute('data-admin-dirty'), null);

        await page.goto(base + '/admin/targets/ui-ssh-connected/edit');
        await name.fill(original + ' updated');
        const update = page.waitForResponse(response => response.request().method() === 'POST'
            && new URL(response.url()).pathname.endsWith('/admin/targets/ui-ssh-connected'));
        await page.getByRole('button', { name: 'Save Target details', exact: true }).click();
        assert.equal((await update).status(), 302);
        await page.getByRole('heading', { name: original + ' updated', exact: true }).waitFor();
        await page.goto(base + '/admin/targets/ui-ssh-connected/edit');
        assert.equal(await name.inputValue(), original + ' updated');
        assert.equal(await identityForm.getAttribute('data-admin-dirty'), null, 'Saved/redirected form has new clean baseline');
        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(prompts, [], 'Successful form submission/save does not warn');

        await page.goto(base + '/admin/targets/create?connector_type=ssh_direct');
        assert.equal(await page.locator('#arvan-owner-password').isDisabled(), true,
            'Inactive connector Owner confirmation must not block another connector form');
        await page.locator('#target_id').fill('ui-invalid-pin');
        await page.locator('#display_name').fill('Invalid host key fixture');
        await page.locator('#ssh_host').fill('example.test');
        await page.locator('#ssh_port').fill('22');
        await page.locator('#ssh_username').fill('test');
        await page.locator('#ssh_host_key').fill('ssh-ed25519 malformed');
        await page.locator('#ssh_password').fill('synthetic-browser-only-secret');
        await page.locator('#ssh_trust_confirmed').check();
        await page.getByRole('button', { name: 'Register Target', exact: true }).click();
        await page.locator('#target-registration-errors').waitFor();
        assert.equal(new URL(page.url()).pathname, '/admin/targets/create');
        assert.equal(new URL(page.url()).searchParams.get('connector_type'), 'ssh_direct');
        assert.equal(await page.locator('#ssh_password').inputValue(), '', 'Never restore SSH secrets');
        assert.equal(await page.locator('#connector_type').inputValue(), 'ssh_direct');
        assert.equal(await page.locator('#target_id').inputValue(), 'ui-invalid-pin');
        await page.waitForFunction(() =>
            document.querySelector('#target-create-form')?.dataset.adminDirty === 'true');
        assert.equal(await page.locator('#target-create-form').getAttribute('data-admin-dirty'), 'true',
            'A rejected server-rendered draft must still guard genuine data loss');

        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(prompts, ['confirm'], 'Only the retained failed draft must warn');
        assert.deepEqual(run.errors, []);
        pass('semantic dirty baseline: synthetic events/reverts/checkboxes clean, save clean, failed registration draft guarded');
    } finally {
        await run.context.close();
    }
}

async function roleSensitiveDirtyForms(browser) {
    const run = await create(browser);
    try {
        const { page } = run;
        const warnings = [];
        page.on('dialog', async dialog => { warnings.push(dialog.type()); await dialog.accept(); });
        // The Account link performs a native document navigation. Playwright
        // may expose the new form before deferred admin-forms.js has attached
        // Role listeners. An early selectOption would falsely report missing
        // fail-closed defaults. Observe the real application readiness event,
        // after all of its synchronous initialization listeners have run.
        await run.context.addInitScript(() => {
            document.addEventListener('gateway:admin-ready', () => {
                queueMicrotask(() => { document.body.dataset.browserAdminReady = 'true'; });
            });
        });
        const openUser = async name => {
            await page.goto(base + '/admin/users');
            await page.getByRole('link', { name: 'Manage ' + name, exact: true }).click();
            await page.locator('body[data-browser-admin-ready="true"]').waitFor({ timeout: 5000 });
            await page.locator('form[data-user-role-form]').waitFor();
        };

        // Create both accounts through the isolated loopback fixture, then
        // exercise the actual saved-user editor (not a synthetic DOM fragment).
        await enter(page, 'viewer');
        await enter(page, 'owner');
        await openUser('UI Fixture Viewer');

        const form = page.locator('form[data-user-role-form]');
        const role = page.locator('#role');
        const chooseRole = async value => {
            // Use actual native keyboard selection: Playwright selectOption()
            // dispatches an untrusted event and is not proof of user intent.
            const indices=await role.evaluate((select,next) => ({
                from:select.selectedIndex,
                to:Array.from(select.options).findIndex(option=>option.value===next),
            }),value);
            assert.ok(indices.to>=0,'Unknown role '+value);
            for (let step=indices.from;step!==indices.to;) {
                const increment=indices.to>step?1:-1;
                // Retarget each real keypress to the actual native control;
                // role-dependent UI changes may shift focus between steps.
                await role.press(increment>0?'ArrowDown':'ArrowUp');
                step+=increment;
                assert.equal(await role.evaluate(select => select.selectedIndex), step,
                    'Each native Role keystroke must select the intended option');
            }
            assert.equal(await role.inputValue(),value);
        };
        const ssh = page.locator('input[name="denied_permissions[]"][value="ssh.file.read"]');
        assert.equal(await form.getAttribute('data-admin-dirty'), null, 'Viewer begins clean');
        await page.locator('#current_password').evaluate(input => {
            input.value = 'synthetic-autofill-not-an-account-edit';
            input.dispatchEvent(new Event('change', { bubbles: true }));
        });
        assert.equal(await form.getAttribute('data-admin-dirty'), null,
            'Account Edit must ignore background confirmation-password autofill');
        await chooseRole('operator');
        assert.equal(await form.getAttribute('data-admin-dirty'), 'true', 'Real Role change must guard navigation');
        assert.equal(await ssh.isChecked(), true, 'First promotion retains fail-closed SSH defaults');
        await chooseRole('viewer');
        assert.equal(await form.getAttribute('data-admin-dirty'), null,
            'Viewer -> Operator -> Viewer must not warn for automatically seeded disabled SSH choices');

        await chooseRole('operator');
        await ssh.uncheck();
        assert.equal(await form.getAttribute('data-admin-dirty'), 'true', 'Deliberate SSH Deny edit is unsaved');
        await chooseRole('viewer');
        assert.equal(await form.getAttribute('data-admin-dirty'), 'true',
            'Intentionally staged SSH choice must remain guarded while temporarily disabled');
        await chooseRole('operator');
        assert.equal(await ssh.isChecked(), false, 'Staged SSH choice survives Role round-trip');
        await ssh.check();
        await chooseRole('viewer');
        assert.equal(await form.getAttribute('data-admin-dirty'), null,
            'Reverting the deliberate SSH edit and Role clears the guard');
        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(warnings, [], 'Reverted Viewer/Operator role switching must not ask to discard');

        await openUser('UI Fixture Owner');
        const ownerForm = page.locator('form[data-user-role-form]');
        assert.equal(await ownerForm.getAttribute('data-admin-dirty'), null, 'Owner begins clean');
        await chooseRole('operator');
        // A changed select value alone is not evidence that its trusted
        // native input/change event reached the semantic dirty guard.
        // Wait for the real observable guard; never synthesize that event.
        await page.waitForFunction(() => document.querySelector('form[data-user-role-form]')?.dataset.adminDirty === 'true',
            null, {timeout: 5000});
        assert.equal(await ownerForm.getAttribute('data-admin-dirty'), 'true');
        await chooseRole('owner');
        assert.equal(await ownerForm.getAttribute('data-admin-dirty'), null,
            'Owner -> Operator -> Owner must not warn for auto-seeded SSH choices');
        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(warnings, []);

        // Save establishes a fresh baseline; an unsuccessful subsequent
        // validation keeps the server-flashed unsaved User draft protected.
        await openUser('UI Fixture Viewer');
        const savedName = 'UI Fixture Viewer saved';
        await page.locator('#name').fill(savedName);
        await page.locator('#current_password').fill('isolated-browser-password');
        await page.locator('[data-admin-owner-approval-input]').check();
        const waitSave = page.waitForResponse(response => response.request().method() === 'POST'
            && new URL(response.url()).pathname.startsWith('/admin/users/'));
        await page.getByRole('button', { name: 'Save user access', exact: true }).click();
        assert.equal((await waitSave).status(), 302, 'User save must use native POST/redirect/GET');
        await page.waitForLoadState('load');
        const outcome = await page.evaluate(() => ({
            heading: document.querySelector('main h1')?.textContent?.trim(),
            rejected: Boolean(document.querySelector('[data-user-save-failed]')),
            invalidFields: [...document.querySelectorAll('form[data-user-role-form] [aria-invalid="true"]')].map(field => field.id),
        }));
        assert.equal(outcome.rejected, false, 'Fixture user rename was rejected: ' + JSON.stringify(outcome));
        await page.getByRole('heading', { name: savedName, exact: true }).waitFor();
        assert.equal(await page.locator('form[data-user-role-form]').getAttribute('data-admin-dirty'), null);
        await page.reload();
        assert.equal(await page.locator('form[data-user-role-form]').getAttribute('data-admin-dirty'), null,
            'Saved User must reload with a clean baseline');

        await page.locator('#name').fill(savedName + ' rejected');
        await page.locator('#current_password').fill('incorrect-browser-password');
        await page.locator('[data-admin-owner-approval-input]').check();
        const waitReject = page.waitForResponse(response => response.request().method() === 'POST'
            && new URL(response.url()).pathname.startsWith('/admin/users/'));
        await page.getByRole('button', { name: 'Save user access', exact: true }).click();
        assert.equal((await waitReject).status(), 302);
        await page.locator('[data-user-save-failed]').waitFor();
        // The server-rendered alert can appear before the deferred dirty-state
        // initialization has completed. Observe the actual ready state rather
        // than racing the DOM parser on fast or heavily loaded CI workers.
        await page.waitForFunction(() =>
            document.querySelector('form[data-user-role-form]')?.dataset.adminDirty === 'true');
        assert.equal(await page.locator('form[data-user-role-form]').getAttribute('data-admin-dirty'), 'true',
            'Server-flashed failed User draft must retain unsaved guard');
        await nav(page, 'Dashboard', 'Gateway overview');
        assert.deepEqual(warnings, ['confirm'], 'Only the rejected User draft should warn');
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass('real User Role round trips: auto-seed clean, deliberate SSH draft protected, successful save/reset and failed validation guarded');
    } finally {
        await run.context.close();
    }
}

async function actionFeedback(browser) {
    for (const javaScriptEnabled of [true, false]) {
        const run = await create(browser, { width: javaScriptEnabled ? 1440 : 360,
            javaScriptEnabled, dark: !javaScriptEnabled });
        const page = run.page;
        try {
            await enter(page);

            // Real native Save/redirect/GET, including a lower-page action.
            await page.goto(base + '/admin/targets/ui-ssh-connected');
            const pauseAction = page.getByRole('button', {
                name: /Pause Target operations|Resume Target operations/,
            });
            // The isolated fixture starts paused; restore that state if another
            // group changed it, without contacting the remote SSH endpoint.
            if ((await pauseAction.innerText()).includes('Pause')) {
                await pauseAction.click();
                await page.locator('#admin-feedback').waitFor();
            }

            // The normal Verify button is intentionally not offered when
            // paused. Submit the production endpoint with a test-only native
            // form, so the paused gate is tested without dialing real SSH.
            await page.evaluate(() => {
                const form = document.createElement('form');
                form.method = 'POST';
                form.action = '/admin/targets/ui-ssh-connected/test';
                const token = document.querySelector('form input[name="_token"]');
                const input = document.createElement('input');
                input.name = '_token';
                input.type = 'hidden';
                input.value = token.value;
                form.append(input);
                document.body.append(form);
                form.submit();
            });
            const failure = page.locator('#admin-feedback');
            await failure.waitFor();
            assert.equal(await failure.locator('[role="alert"]').count(), 1);
            assert.match(await failure.innerText(), /Resume Target operations before starting a new connection test/);
            assert.equal(await failure.isVisible(), true);
            if (javaScriptEnabled) {
                await page.waitForFunction(() => document.activeElement?.id === 'admin-feedback');
                assert.equal(await failure.evaluate(node =>
                    node.getBoundingClientRect().top >= -2 && node.getBoundingClientRect().top < innerHeight), true,
                'Verify error must be in the visible viewport.');
            }
            const freshTab = await run.context.newPage();
            await freshTab.goto(base + '/admin/targets');
            assert.equal(await freshTab.locator('#admin-feedback').count(), 0,
                'Consumed Verify flash must not move into an unrelated new tab.');
            await freshTab.close();
            await page.reload();
            assert.equal(await failure.count(), 0, 'Verify result is one-shot, not a persistent stale flash.');

            // The real Target action must report success after its native
            // redirect, and reloading must not replay its old result.
            await page.getByRole('button', { name: 'Resume Target operations' }).click();
            await failure.waitFor();
            assert.match(await failure.innerText(), /Target operations resumed/);
            assert.equal(await failure.locator('[role="status"]').count(), 1);
            if (javaScriptEnabled) {
                await page.waitForFunction(() => document.activeElement?.id === 'admin-feedback');
            }
            await page.reload();
            assert.equal(await failure.count(), 0);

            // The invalid preflight returns to Add Target, not inventory,
            // with an accurate operation-specific error summary.
            await page.goto(base + '/admin/targets/create?connector_type=ssh_direct');
            await page.getByRole('button', { name: 'Check endpoint from Gateway (no registration)' }).click();
            const preflight = page.locator('#target-registration-errors');
            await preflight.waitFor();
            assert.match(await preflight.innerText(), /Endpoint check could not be completed/);
            assert.equal(new URL(page.url()).pathname, '/admin/targets/create');
        assert.equal(new URL(page.url()).searchParams.get('connector_type'), 'ssh_direct');
            if (javaScriptEnabled) {
                await page.waitForFunction(() => document.activeElement?.id === 'target-registration-errors');
            }
            assert.deepEqual(run.errors, []);
            assert.deepEqual(run.external, []);
            pass('native Verify error, Save success, preflight validation, one-shot flash and focus '
                + (javaScriptEnabled ? 'with JavaScript' : 'without JavaScript'));
        } finally {
            await run.context.close();
        }
    }
}


async function connectionRelays(browser) {
    const run = await create(browser);
    const page = run.page;
    try {
        await enter(page, 'owner');
        let renders = 0;
        for (const width of [360, 390, 768, 1440, 2048]) {
            for (const dark of [false, true]) {
                await page.setViewportSize({width, height: 920});
                await page.emulateMedia({colorScheme: dark ? 'dark' : 'light', reducedMotion: 'reduce'});
                for (const path of [
                    '/admin/settings/connection-relays',
                    '/admin/targets/create?connector_type=ssh_direct',
                    '/admin/targets/create?connector_type=wp_ai_bridge',
                    '/admin/targets/ui-ssh-connected/edit',
                ]) {
                    const response = await page.goto(base + path);
                    assert.equal(response.status(), 200);
                    await assertCenteredFrame(page, path);
                    const evidence = await page.evaluate(() => {
                        const main = document.querySelector('#main-content');
                        const panels = [...main.querySelectorAll(':scope > .panel')].filter(panel => panel.getClientRects().length);
                        const boxes = panels.map(panel => panel.getBoundingClientRect());
                        const controls = [...main.querySelectorAll('.field > input, .field > select, .field > textarea')];
                        return {
                            overflow: document.documentElement.scrollWidth - innerWidth,
                            panelGaps: boxes.slice(1).map((box, i) => Math.round(box.top - boxes[i].bottom)),
                            orphanedControls: controls.filter(c => !document.querySelector('label[for="' + c.id + '"]') && !c.hasAttribute('aria-label')).map(c=>c.id),
                            narrowControl: controls.filter(c => c.getBoundingClientRect().width > main.clientWidth).map(c=>c.id),
                        };
                    });
                    assert.ok(evidence.overflow <= 1, 'Relay/Admin horizontal overflow '+JSON.stringify({width,path,evidence}));
                    assert.ok(evidence.panelGaps.every(gap => gap >= 17), 'Independent panels touch: '+JSON.stringify({width,path,evidence}));
                    assert.deepEqual(evidence.orphanedControls, [], 'Unlabelled relay field: '+path);
                    assert.deepEqual(evidence.narrowControl, [], 'Field wider than canvas: '+path);
                    if (artifactDirectory && width <= 390) await page.screenshot({
                        path: join(artifactDirectory, width+'-'+(dark?'dark':'light')+'-'+path.replace(/[^a-z0-9]/gi,'-')+'.png')
                    });
                    renders++;
                }
            }
        }

        const examples = page.locator('[data-guidance-examples]');
        const guidance = page.locator('#ai_guidance');
        const saved = await guidance.inputValue();
        await examples.locator('select').selectOption({index: 1});
        if (saved.trim()) page.once('dialog', dialog => dialog.accept());
        await examples.locator('button').click();
        assert.match(await guidance.inputValue(), /Production server/);
        assert.equal(await guidance.evaluate(input => input.form.dataset.adminDirty), 'true');
        page.once('dialog', dialog => dialog.dismiss());
        await page.getByText('Back to Target', {exact:true}).first().click();
        assert.match(await guidance.inputValue(), /Production server/);
        await examples.locator('select').selectOption({index: 2});
        page.once('dialog', dialog => dialog.dismiss());
        await examples.locator('button').click();
        assert.match(await guidance.inputValue(), /Production server/);
        page.once('dialog', dialog => dialog.accept());
        await examples.locator('button').click();
        assert.match(await guidance.inputValue(), /Inspect configuration/);
        await guidance.fill(saved);
        assert.equal(await guidance.evaluate(input => input.form.dataset.adminDirty), undefined);
        await page.goto(base + '/admin/settings/connection-relays');
        const size = page.locator('[name="per_page"]');
        await size.selectOption('100');
        await page.waitForURL(/per_page=100/);
        await page.goto(base + '/admin/targets');
        assert.equal(await size.inputValue(), '25');
        await page.goto(base + '/admin/settings/connection-relays');
        await page.reload();
        assert.equal(await size.inputValue(), '100');
        const filter = page.locator('[data-route-filters]');
        assert.ok(await filter.locator('input').evaluate(input =>
            Math.abs(input.offsetWidth - input.parentElement.clientWidth) <= 1),
            'Relay search fills the available space beside the filters');
        await filter.locator('input').fill('Two-command');
        await filter.locator('input').press('Enter');
        await page.waitForURL(/search=Two-command/);
        assert.equal(await page.locator('.relay-grid tbody tr').count(), 1);
        await filter.locator('[name="status"]').selectOption('enabled');
        await page.getByText('No matching Relays', {exact:false}).first().waitFor();
        await page.getByText('Clear filters').click();
        await page.locator('.relay-grid tbody').waitFor();
        const openRelay = async name => {
            await page.goto(base + '/admin/settings/connection-relays');
            await page.getByRole('link', {name:'Manage ' + name, exact:true}).click();
            await page.locator('dialog[open] article').waitFor();
        };
        assert.equal(await page.locator('[data-relay-drawer]').count(), 0);
        await page.locator('.relay-grid tr').filter({hasText:'Iran intermediary — synthetic browser fixture'})
            .getByRole('button', {name:/^Test /}).click();
        await page.locator('[data-admin-feedback]').waitFor();
        assert.equal(await page.locator('input[type=password]:visible').count(), 0);
        await openRelay('Iran intermediary — synthetic browser fixture');
        const enabledFixture = page.locator('article.target-subsection')
            .filter({hasText:'Iran intermediary — synthetic browser fixture'});
        assert.equal(await enabledFixture.getByText('Enabled for Targets', {exact:true}).count(), 1,
            'An enabled Relay is presented as a routing choice, not connectivity proof');
        assert.ok(await enabledFixture.getByText('Test local Relay connection', {exact:false}).count(),
            'Normal Relay Test must remain available');

        const technical = enabledFixture.locator('details.relay-setup-details').first();
        assert.equal(await technical.evaluate(node => node.open), true,
            'Legacy Relay must open its preparation guidance before two commands exist');
        await technical.locator(':scope > summary').focus();
        await page.keyboard.press('Enter');
        assert.equal(await technical.evaluate(node => node.open), false);
        await page.keyboard.press('Enter');
        assert.equal(await technical.evaluate(node => node.open), true);
        assert.equal(await enabledFixture.locator('input[type=password]:visible').count(), 0);
        await technical.getByText('Prepare setup commands', {exact:true}).click();
        assert.equal(await enabledFixture.locator('input[type=password]:visible').count(), 1);
        assert.equal(await technical.getByRole('button',
            {name:'Prepare the two complete setup commands'}).count(), 1);
        assert.equal(await technical.locator('textarea[readonly]').count(), 0,
            'No command may be fabricated before the legacy key is prepared');

        await enabledFixture.getByText('Rename Relay', {exact:true}).click();
        assert.equal(await enabledFixture.locator('input[type=password]:visible').count(), 1);
        await openRelay('Unverified enabled intermediary');
        const secondEnabledFixture = page.locator('article.target-subsection')
            .filter({hasText:'Unverified enabled intermediary'});
        assert.equal(await secondEnabledFixture.getByText('Enabled for Targets', {exact:true}).count(), 1,
            'Enabled status is not a fabricated remote-host readiness attestation');
        assert.ok(await secondEnabledFixture.getByText('Test local Relay connection', {exact:false}).count(),
            'An enabled Relay uses the same normal Test action');

        await openRelay('Two-command onboarding browser fixture');
        const generated = page.locator('article.target-subsection')
            .filter({hasText:'Two-command onboarding browser fixture'});
        const setup = generated.locator('details.relay-setup-details');
        assert.equal(await setup.evaluate(node => node.open), false,
            'Prepared two-command setup should be collapsible');
        await setup.locator(':scope > summary').click();
        const generatedCommands = await setup.locator('textarea[readonly]').evaluateAll(controls =>
            controls.map(control => control.value));
        assert.equal(generatedCommands.length, 2, 'One complete command must be shown per host');
        assert.ok(generatedCommands[0].includes('authorized_keys'));
        assert.ok(generatedCommands[1].includes('gateway:relay-install'));
        assert.ok(generatedCommands.every(value => !value.includes('BEGIN OPENSSH PRIVATE KEY')));
        assert.equal(await setup.locator('[data-copy-command]').count(), 2);
        // Related textareas and Copy actions form one compact group, unlike
        // explanatory copy or independent host setup steps.
        for (const width of [360, 768, 1440]) {
            await page.setViewportSize({width, height: 920});
            for (const dir of ['ltr', 'rtl']) {
                await page.evaluate(value => { document.documentElement.dir = value; }, dir);
                const spacing = await setup.evaluate(node => {
                    const entries = [...node.querySelectorAll('.relay-setup-steps > li')];
                    const rect = element => element.getBoundingClientRect();
                    return {
                        overflow: document.documentElement.scrollWidth - innerWidth,
                        stepGap: rect(entries[1]).top - rect(entries[0]).bottom,
                        groups: entries.map(entry => {
                            const group = entry.querySelector('.field-control-actions');
                            const textarea = group.querySelector('textarea');
                            const action = group.querySelector('.action-row');
                            const help = group.nextElementSibling;
                            return {
                                controlGap: rect(action).top - rect(textarea).bottom,
                                helpGap: rect(help).top - rect(action).bottom,
                                actionMargin: getComputedStyle(action).marginTop,
                                inBounds: rect(action).left >= rect(group).left - 1 &&
                                    rect(action).right <= rect(group).right + 1,
                            };
                        }),
                    };
                });
                assert.ok(spacing.overflow <= 1, 'Relay command viewport overflow ' + JSON.stringify({width, dir, spacing}));
                assert.ok(spacing.stepGap >= 16, 'Separate host steps are too close ' + JSON.stringify({width, dir, spacing}));
                assert.equal(spacing.groups.length, 2);
                for (const group of spacing.groups) {
                    assert.ok(group.controlGap >= 3 && group.controlGap <= 10,
                        'Copy action is detached from textarea ' + JSON.stringify({width, dir, group}));
                    assert.ok(group.helpGap >= group.controlGap + 2,
                        'Explanation must be more distinct than attached Copy ' + JSON.stringify({width, dir, group}));
                    assert.equal(group.actionMargin, '0px');
                    assert.ok(group.inBounds, 'Copy action escaped command group');
                }
            }
        }
        await page.evaluate(() => {
            document.documentElement.dir = 'ltr';
            window.__fixtureCopiedRelayCommand = null;
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: {writeText: async value => { window.__fixtureCopiedRelayCommand = value; }},
            });
        });
        await setup.locator('button[data-copy-command]').first().click();
        await page.waitForFunction(() => window.__fixtureCopiedRelayCommand !== null);
        assert.equal(await page.evaluate(() => window.__fixtureCopiedRelayCommand), generatedCommands[0],
            'Copy Relay must copy exactly the adjacent command after its layout grouping changes');
        assert.equal(await generated.getByText('Disabled for Targets', {exact:true}).count(), 1);
        await page.locator('[data-close-drawer]').click();
        await page.locator('[data-relay-drawer]').waitFor({ state: 'detached' });
        const add = page.locator('form[method="post"][action$="/settings/connection-relays"]');
        const ownerPassword = add.locator('input[name="current_password"]');
        assert.equal(await ownerPassword.count(), 1);
        assert.equal(await ownerPassword.getAttribute('data-admin-requires-intent'), '');
        assert.equal(await add.locator('[data-admin-owner-approval-input]').count(), 1);
        for (const name of ['relay_id', 'display_name', 'control_host', 'control_port',
            'control_user', 'local_socks_port', 'control_host_key']) {
            assert.equal(await add.locator('[name="'+name+'"]').count(), 1);
        }

        // A trusted keyboard switch to SSH is a mode choice. Preserve the
        // beforeunload warning only when the inactive form has a real draft.
        const prompts = [];
        const accept = async dialog => { prompts.push(dialog.type()); await dialog.accept(); };
        page.on('dialog', accept);
        for (const draft of [false, true]) {
            await page.goto(base + '/admin/settings/connection-relays');
            await page.locator('a[href="#relay-add-heading"]').click();
            prompts.length = 0;
            if (draft) {
                const config = page.locator('#relay-configuration');
                await config.fill('# comment\n  ; comment\n[Interface]\n');
                assert.equal(await page.locator('#relay-format').innerText(), 'Detected WireGuard');
                await config.fill('HTTP://relay.test:8080');
                assert.equal(await page.locator('#relay-format').innerText(), 'Detected HTTP');
            }
            await page.locator('#relay-type').press('End');
            assert.equal(await page.locator('#relay-type').inputValue(), 'ssh');
            assert.equal(await page.locator('#relay-configuration').isVisible(), false);
            for (const [field, value] of Object.entries({id:'0', name:'Browser SSH', host:'relay.example.com',
                user:'mcp-relay', key:'synthetic invalid host key'})) {
                await page.locator('#relay-add-' + field).fill(value);
            }
            await ownerPassword.fill('isolated-browser-password');
            await add.locator('[data-admin-owner-approval-input]').check();
            await Promise.all([page.waitForNavigation(), add.locator('button[type="submit"]').click()]);
            assert.deepEqual(prompts, draft ? ['beforeunload'] : []);
            assert.equal(await page.locator('form[action$="/import"]').getAttribute('data-admin-dirty'), null);
            assert.equal(await page.locator('form[data-admin-dirty]').count(), 1);
            assert.ok(await page.locator('#relay-add-key-error').isVisible(), 'SSH errors remain visible for ID 0');
        }
        await page.goto(base + '/admin/settings/connection-relays');
        page.off('dialog', accept);

        await page.goto(base + '/admin/targets/create?connector_type=ssh_direct');
        const form = page.locator('#target-create-form');
        const relayChoice = page.locator('#connection_relay_id');
        assert.equal(await relayChoice.inputValue(), '');
        assert.ok(await relayChoice.locator('option[value="ui-iran"]').count() === 1);
        assert.equal(await page.locator('[data-relay-owner-group]').isVisible(), false);
        await relayChoice.selectOption('ui-iran');
        assert.equal(await page.locator('[data-relay-owner-group]').isVisible(), true);
        assert.equal(await page.locator('[data-relay-owner-password]').isEnabled(), true);
        assert.equal(await page.locator('[data-relay-owner-password]').getAttribute('required'), '');
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 1);
        await page.locator('#ssh_mode').selectOption('manual');
        assert.equal(await relayChoice.inputValue(), '', 'Reverse switch must abandon old Relay draft');
        assert.equal(await relayChoice.isDisabled(), true);
        assert.equal(await page.locator('[data-relay-owner-group]').isVisible(), false);
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 1);
        await page.locator('#ssh_mode').selectOption('managed');
        assert.equal(await relayChoice.isDisabled(), true);
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 1);
        assert.ok((await form.getAttribute('action')).includes('/managed-reverse'));
        await page.locator('#ssh_mode').selectOption('direct');
        assert.equal(await relayChoice.isEnabled(), true);
        assert.equal(await relayChoice.inputValue(), '');
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 0);
        assert.ok(!(await form.getAttribute('action')).includes('/managed-reverse'));
        await relayChoice.selectOption('ui-iran');
        await page.locator('#connector_type').selectOption('wp_ai_bridge');
        assert.equal(await relayChoice.isEnabled(), true);
        assert.equal(await page.locator('[data-relay-owner-group]').isVisible(), true);
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 1);

        await page.locator('#connector_type').selectOption('arvancloud');
        assert.equal(await relayChoice.isEnabled(), true);
        await relayChoice.selectOption('ui-iran');
        assert.equal(await relayChoice.inputValue(), 'ui-iran');
        assert.equal(await form.locator('[name="current_password"]:enabled').count(), 1);

        // Validation retry goes through real Laravel with cookies and CSRF;
        // neither a hidden password nor a remote connection is submitted.
        const token = await form.locator('input[name="_token"]').inputValue();
        const response = await page.request.post(base + '/admin/targets', {
            form: { _token:token, connector_type:'ssh_direct', target_id:'ui-invalid-relay',
                display_name:'Retry with Relay', connection_relay_id:'ui-iran' },
            maxRedirects: 0,
        });
        assert.equal(response.status(), 302);
        await page.goto(new URL(response.headers()['location'], base).toString());
        assert.equal(await page.locator('#connection_relay_id').inputValue(), 'ui-iran');
        assert.equal(await page.locator('[data-relay-owner-group]').isVisible(), true);
        assert.equal(await page.locator('#target-registration-errors').isVisible(), true);

        // A historical binding to an unavailable Relay must NOT be presented
        // as silently switched to Direct in Edit Target.
        await page.goto(base + '/__browser__/relay-unavailable-target');
        assert.equal(await page.locator('#target-edit-connection-relay').inputValue(), 'ui-iran-offline');
        assert.ok(await page.getByText(/cannot be used.*Choose Direct/).count() > 0);
        await page.goto(base + '/admin/settings/connection-relays');
        await openRelay('Unusable saved intermediary');
        const disabledFixture = page.locator('article.target-subsection')
            .filter({has:page.getByRole('heading', {name:'Unusable saved intermediary', exact:true})});
        assert.equal(await disabledFixture.count(), 1);
        assert.equal(await disabledFixture.getByText('Disabled for Targets', {exact:true}).count(), 1,
            'A saved disabled Relay is labelled as routing-disabled, not disconnected');
        assert.ok(await disabledFixture.getByText('Test local Relay connection', {exact:false}).count(),
            'Local tunnel testing remains available without fake readiness state');

        const nonOwner = await create(browser);
        try {
            await enter(nonOwner.page, 'operator');
            const forbidden = await nonOwner.page.goto(base + '/admin/settings/connection-relays');
            assert.equal(forbidden.status(), 403);
            await nonOwner.page.goto(base + '/admin/targets/create?connector_type=ssh_direct');
            assert.equal(await nonOwner.page.locator('#connection_relay_id').count(), 0);
        } finally { await nonOwner.context.close(); }

        const delegated = await create(browser);
        try {
            await enter(delegated.page, 'administrator');
            for (const connector of ['wp_ai_bridge', 'ssh_direct', 'arvancloud']) {
                const response = await delegated.page.goto(base + '/admin/targets/create?connector_type=' + connector);
                assert.equal(response.status(), 200);
                const selector = delegated.page.locator('#connection_relay_id');
                assert.equal(await selector.isEnabled(), true);
                assert.equal(await selector.locator('option[value="ui-iran"]').count(), 1);
                await selector.selectOption('ui-iran');
                assert.equal(await selector.inputValue(), 'ui-iran');
                assert.equal(await delegated.page.locator('#target-create-form [name="current_password"]:enabled').count(), 1);
            }
        } finally { await delegated.context.close(); }

        for (const js of [true, false]) {
            const wp = await create(browser, {javaScriptEnabled:js, width:390});
            try {
                await enter(wp.page, 'administrator');
                const mode = js ? 'js' : 'native';
                await wp.page.goto(base + '/__browser__/wordpress-route/' + mode);
                const routeForm = wp.page.locator('form[action$="/relay-route"]');
                assert.equal(await routeForm.count(), 1);
                assert.equal(await wp.page.getByText(/preserves Target credentials and authorization/).count(), 1);
                await routeForm.locator('#target-edit-connection-relay').selectOption('ui-iran');
                await routeForm.locator('[name="current_password"]').fill('isolated-browser-password');
                if (js) await routeForm.locator('[data-admin-owner-approval-input]').check();
                await Promise.all([
                    wp.page.waitForNavigation({waitUntil:'domcontentloaded'}),
                    routeForm.getByRole('button', {name:'Save connection route'}).click(),
                ]);
                assert.equal(await wp.page.locator('#target-edit-connection-relay').inputValue(), 'ui-iran');
                assert.equal(await wp.page.getByText(/Target connection route changed/).count(), 1);
                await wp.page.goto(base + '/admin/targets/ui-wp-route-' + mode);
                assert.equal(await wp.page.getByRole('button', {name:'Authorize WordPress', exact:true}).count(), 0);
                assert.equal(await wp.page.getByRole('button', {name:'Disconnect WordPress', exact:true}).count(), 1);
                assert.deepEqual(wp.errors, []);
                assert.deepEqual(wp.external, []);
            } finally { await wp.context.close(); }
        }

        const native = await create(browser, {javaScriptEnabled:false, width:390});
        try {
            await enter(native.page, 'owner');
            await native.page.goto(base + '/admin/targets/create?connector_type=ssh_direct&ssh_mode=manual');
            assert.equal(await native.page.locator('#connection_relay_id').isDisabled(), true);
            await native.page.goto(base + '/admin/targets/create?connector_type=ssh_direct&ssh_mode=direct');
            assert.equal(await native.page.locator('#connection_relay_id').isEnabled(), true);
            assert.equal(await native.page.locator('input[name="current_password"][data-relay-owner-password]').count(), 1);
            assert.equal(await native.page.locator('option[value="ui-iran"]').count(), 1);
        } finally { await native.context.close(); }
        assert.deepEqual(run.errors, []);
        assert.deepEqual(run.external, []);
        pass(renders + ' Relay/Admin responsive light/dark renders, labels, panel rhythm, no overflow, Owner form intent, all SSH modes, validation retry, native fallback, unavailable route and non-Owner denial');
    } finally {
        await run.context.close();
    }
}

(async () => {
    const browser = await chromium.launch({ headless: true });
    try {
        const group = process.env.GATEWAY_UI_TEST_GROUP || 'all';
        assert.ok(['all', 'matrix', 'design-system', 'navigation', 'mobile', 'forms', 'settings-recovery', 'adaptation', 'resilience', 'fragments', 'assets', 'attachments', 'dirty', 'feedback', 'relays'].includes(group), 'Unknown UI test group.');
        if (group === 'all' || group === 'matrix') await matrix(browser);
        if (group === 'all' || group === 'design-system') await designSystem(browser);
        if (group === 'all' || group === 'navigation') await navigation(browser);
        if (group === 'all' || group === 'mobile') await mobileAndNative(browser);
        if (group === 'all' || group === 'forms') await nativeFormsAndScope(browser);
        if (group === 'all' || group === 'forms' || group === 'settings-recovery') await settingsRecovery(browser);
        if (group === 'all' || group === 'adaptation') await adaptation(browser);
        if (group === 'all' || group === 'fragments') await fragmentHistory(browser);
        if (group === 'all' || group === 'assets') await coherentAssetRefresh(browser);
        if (group === 'all' || group === 'attachments') await attachmentUnload(browser);
        if (group === 'all' || group === 'resilience') {
            await resilience(browser);
            await networkFailure(browser);
        }
        if (group === 'all' || group === 'dirty') await semanticDirtyForms(browser);
        if (group === 'all' || group === 'dirty') await roleSensitiveDirtyForms(browser);
        if (group === 'all' || group === 'feedback') await actionFeedback(browser);
        if (group === 'all' || group === 'relays') await connectionRelays(browser);
    } finally {
        await browser.close();
    }
})().catch(error => {
    console.error('FAIL: Admin experience regression:', error.stack || error.message);
    process.exitCode = 1;
});
