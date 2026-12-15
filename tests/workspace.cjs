const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { AxeBuilder } = require('@axe-core/playwright');

const viewports = [[1920, 1080], [1440, 900], [1366, 768], [1280, 800], [1024, 768], [768, 1024], [390, 844]];
const sections = ['overview', 'updates', 'scans', 'users', 'firewall', 'quarantine', 'sites', 'reports', 'settings', 'admin-shield', 'network', 'migration', 'antivirus', 'components', 'traffic'];
const base = new URL(process.env.AEGIVORN_TEST_URL);
const target = (section, params = {}) => {
	const url = new URL('/wp-admin/admin.php', base);
	url.search = new URLSearchParams({page: 'aegivorn-security', section, ...params});
	return url.href;
};
const folder = process.env.AEGIVORN_TEST_SCREENSHOTS;
const rtl = process.env.AEGIVORN_TEST_RTL === '1';

async function open(page, section, extra) {
	await page.goto(target(section, extra), {waitUntil: 'load'});
	await page.locator('.ag-workspace #ag-content h1').waitFor();
	await page.evaluate(() => document.fonts.ready);
	assert.equal(await page.locator('.ag-nav [aria-current="page"]').count(), 1);
}

async function shot(page, name) {
	if (folder) await page.screenshot({path: path.join(folder, name + '.png'), fullPage: true, animations: 'disabled'});
}

async function assertNoOverlap(page) {
	assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2), true, 'Horizontal page overflow');
}

async function axe(page, label) {
	const results = await new AxeBuilder({page}).include('.ag-workspace').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
	assert.deepEqual(results.violations.map(({id, nodes}) => ({id, nodes: nodes.map((node) => node.target)})), [], label);
}

async function preferences(page, options) {
	await open(page, 'settings');
	const form = page.locator('form').filter({has: page.locator('input[name="operation"][value="appearance"]')});
	for (const [field, value] of Object.entries(options)) {
		await form.locator('select[name="' + field + '"]').selectOption(value);
	}
	await Promise.all([page.waitForURL(/result=completed/), form.locator('button').click()]);
}

async function submit(page, form, result = 'completed') {
	await Promise.all([
		page.waitForEvent('framenavigated', (frame) => frame === page.mainFrame()),
		form.locator('button').click(),
	]);
	assert.equal(new URL(page.url()).searchParams.get('result'), result);
}

async function run() {
	if (base.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(base.hostname)) {
		throw new Error('Use an isolated WordPress site on loopback.');
	}
	if (folder) await fs.mkdir(folder, {recursive: true});
	const browser = await chromium.launch({executablePath: process.env.AEGIVORN_TEST_CHROME, headless: true, args: ['--no-sandbox']});
	try {
		const context = await browser.newContext({viewport: {width: 1440, height: 900}, reducedMotion: 'reduce'});
		await context.route('**/*', (route) => new URL(route.request().url()).origin === base.origin ? route.continue() : route.abort());
		const page = await context.newPage();
		await page.goto(new URL('/wp-login.php', base).href);
		await page.locator('#user_login').fill(process.env.AEGIVORN_TEST_USER);
		await page.locator('#user_pass').fill(process.env.AEGIVORN_TEST_PASSWORD);
		await Promise.all([page.waitForURL(/\/wp-admin\/?$/), page.locator('#wp-submit').click()]);
		await open(page, 'updates');
		assert.equal(await page.evaluate(() => document.documentElement.dir === 'rtl'), rtl);
		assert.ok(await page.locator('.ag-updates-table tbody tr').count(), 'Expected update rows from the lab cache');
		await axe(page, rtl ? 'Persian Updates' : 'English Updates');

		if (rtl) {
			await shot(page, 'updates-fa-1440');
			await open(page, 'overview');
			await shot(page, 'dashboard-fa-1440');
			await open(page, 'network');
			await assertNoOverlap(page);
			await shot(page, 'network-fa-1440');
			await open(page, 'admin-shield');
			await assertNoOverlap(page);
			await axe(page, 'Persian Admin Shield');
			await shot(page, 'admin-shield-fa-1440');
			await open(page, 'traffic');
			await axe(page, 'Persian traffic');
			await shot(page, 'traffic-fa-1440');
			await page.setViewportSize({width: 390, height: 844});
			await open(page, 'traffic');
			await assertNoOverlap(page);
			await shot(page, 'traffic-fa-390');
			await open(page, 'admin-shield');
			await assertNoOverlap(page);
			await shot(page, 'admin-shield-fa-390');
			await page.setViewportSize({width: 1440, height: 900});
			await open(page, 'antivirus');
			await assertNoOverlap(page);
			await shot(page, 'antivirus-fa-1440');
			await page.setViewportSize({width: 390, height: 844});
			await open(page, 'updates');
			await assertNoOverlap(page);
			await shot(page, 'updates-fa-390');
			console.log('PASS Persian RTL dashboard, Updates and mobile viewport');
			return;
		}

		await page.keyboard.press('Control+k');
		await page.keyboard.press('Escape');
		assert.equal(await page.locator('#ag-command-search').isVisible(), false);
		await page.keyboard.press('Control+k');
		await page.locator('#ag-command-search').fill('Firewall');
		await page.keyboard.press('ArrowDown');
		await Promise.all([page.waitForURL(/section=firewall/), page.keyboard.press('Enter')]);
		assert.ok(await page.locator('text=/waf_active_url_parameter/').count());
		await page.locator('select[name="simulate"]').selectOption('strict');
		await Promise.all([page.waitForURL(/simulate=strict/), page.getByRole('button', {name: 'Compare decisions'}).click()]);
		console.log('PASS Keyboard palette and read-only firewall simulation');

		await open(page, 'updates', {kind: 'plugin'});
		const all = page.locator('#ag-select-all');
		await all.check();
		assert.ok(await page.locator('input[data-ag-item]:checked').count() >= 2);
		await Promise.all([page.waitForURL(/selected/), page.getByRole('button', {name: 'Review selection'}).click()]);
		assert.ok(await page.getByText('Minimum requirements are not met').count());
		assert.ok(await page.getByRole('link', {name: 'Open WordPress updater'}).count());
		await open(page, 'updates', {review: '0'.repeat(24)});
		assert.ok(await page.getByText('These updates are no longer in the WordPress cache.').count());
		await open(page, 'updates', {kind: 'security'});
		assert.ok(await page.getByText('No updates in this view.').count());
		console.log('PASS Cached update filtering, bulk selection, impact review and compatibility gating');

		await open(page, 'network');
		const network = page.locator('form').filter({has: page.locator('input[name="operation"][value="network_mode"]')});
		await network.locator('select').selectOption('air_gapped');
		await submit(page, network);
		assert.equal(await page.getByRole('button', {name: 'Queue checksum download'}).count(), 0);
		await network.locator('select').selectOption('wordpress');
		await submit(page, network);
		await page.getByRole('button', {name: 'Queue checksum download'}).waitFor();
		await axe(page, 'Network resilience');

		await open(page, 'admin-shield');
		const peer = (await page.locator('#ag-admin-peer').textContent()).trim();
		const shield = page.locator('form').filter({has: page.locator('input[name="operation"][value="admin_ip_policy"]')});
		const policy = shield.locator('textarea');
		await policy.fill('wrong-address');
		await submit(page, shield, 'error');
		await policy.fill(peer);
		await submit(page, shield);
		assert.match(await policy.inputValue(), /\/(32|128)$/);
		await open(page, 'settings');
		const settings = page.locator('form').filter({has: page.locator('input[name="operation"][value="save"]')});
		await submit(page, settings);
		await open(page, 'admin-shield');
		assert.match(await policy.inputValue(), /\/(32|128)$/);
		await policy.fill('');
		await submit(page, shield);
		assert.equal(await policy.inputValue(), '');
		await axe(page, 'Admin Shield');
		await shot(page, 'admin-shield-en-1440');
		await open(page, 'traffic');
		await axe(page, 'Traffic');
		await shot(page, 'traffic-en-1440');
		console.log('PASS Network mode controls and Admin Shield settings round trip');

		await open(page, 'firewall');
		const shadow = page.locator('form').filter({has: page.locator('input[name="operation"][value="firewall_shadow"]')});
		const rule = shadow.locator('[name="shadow_waf_path_traversal"]');
		await rule.check();
		await shadow.locator('[name="confirm"]').check();
		await submit(page, shadow);
		assert.equal(await rule.isChecked(), true);
		await rule.uncheck();
		await shadow.locator('[name="confirm"]').check();
		await submit(page, shadow);
		assert.equal(await rule.isChecked(), false);
		console.log('PASS Firewall rule shadow preferences can be applied and cleared');

		for (const [width, height] of viewports) {
			await page.setViewportSize({width, height});
			await open(page, 'updates');
			await assertNoOverlap(page);
			await shot(page, 'updates-en-' + width);
		}
		await page.locator('[data-ag-sidebar]').click();
		assert.equal(await page.locator('#ag-sidebar').isVisible(), true);
		await page.setViewportSize({width: 1440, height: 900});
		for (const section of sections) {
			await open(page, section);
			await assertNoOverlap(page);
			if (section === 'antivirus' || section === 'components') await axe(page, section);
			await shot(page, section + '-en-1440');
		}
		console.log('PASS Seven responsive viewport sizes and ' + sections.length + ' working admin views');

		await open(page, 'updates');
		await page.emulateMedia({reducedMotion: 'no-preference'});
		const transition = () => page.locator('.ag-metric').first().evaluate((el) => getComputedStyle(el).transitionDuration);
		assert.match(await transition(), /^0\.15s/);
		await preferences(page, {theme: 'dark', density: 'compact', motion: 'reduced'});
		await open(page, 'updates');
		assert.equal(await page.locator('.ag-workspace').getAttribute('data-ag-theme'), 'dark');
		assert.equal(await transition(), '0s');
		await page.locator('[data-ag-sidebar]').click();
		assert.equal(await page.locator('.ag-workspace').evaluate((node) => node.classList.contains('ag-sidebar-collapsed')), true);
		await axe(page, 'Dark Updates');
		await shot(page, 'updates-dark-compact-collapsed-1440');

		await preferences(page, {layout: 'native', theme: 'contrast'});
		await open(page, 'overview');
		assert.equal(await page.locator('.ag-native').count(), 1);
		assert.equal(await page.locator('#adminmenu').isVisible(), true);
		await axe(page, 'Native high contrast');
		await shot(page, 'overview-native-contrast-1440');
		await page.goto(new URL('/wp-admin/index.php', base).href);
		assert.equal(await page.locator('#aegivorn-security-center-css').count(), 0);
		assert.equal(await page.locator('body').evaluate((node) => node.classList.contains('aegivorn-full')), false);
		await preferences(page, {layout: 'workspace', theme: 'light', density: 'comfortable', motion: 'system'});
		console.log('PASS Per-user appearance, dark and native modes, and CSS isolation');
	} finally {
		await browser.close();
	}
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
