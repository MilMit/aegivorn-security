const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

const site = new URL(process.env.AEGIVORN_TEST_URL);
const loginURL = '/secure-shield-qa/';
const adminURL = '/wp-admin/admin.php?page=aegivorn-security&section=admin-shield';
const user = process.env.AEGIVORN_TEST_USER;
const password = process.env.AEGIVORN_TEST_PASSWORD;
const customer = process.env.AEGIVORN_TEST_CUSTOMER;
const newPassword = process.env.AEGIVORN_TEST_CUSTOMER_PASSWORD;
const resetKey = process.env.AEGIVORN_TEST_RESET_KEY;
const address = (relative) => new URL(relative, site).href;

async function session(browser) {
	const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: site.protocol === 'https:' });
	await context.route('**/*', (route) => new URL(route.request().url()).origin === site.origin ? route.continue() : route.abort());
	return context.newPage();
}

async function signIn(page, route, destination) {
	await page.goto(address(route));
	await page.locator('#user_login').fill(user);
	await page.locator('#user_pass').fill(password);
	await Promise.all([page.waitForURL(destination), page.locator('#wp-submit').click()]);
}

function form(page, operation) {
	return page.locator('form').filter({ has: page.locator('input[name="operation"][value="' + operation + '"]') });
}

async function submit(page, action, result = 'completed') {
	await Promise.all([
		page.waitForEvent('framenavigated', (frame) => frame === page.mainFrame()),
		action.locator('button').click(),
	]);
	assert.equal(new URL(page.url()).searchParams.get('result'), result);
}

async function status(page, route, expected) {
	const response = await page.request.get(address(route), { maxRedirects: 0 });
	assert.equal(response.status(), expected, route);
	return response;
}

async function main() {
	assert.ok(['localhost', '127.0.0.1'].includes(site.hostname), 'Use a disposable WordPress site on loopback.');
	assert.ok(user && password && customer && newPassword && resetKey, 'Supply disposable account fixtures.');
	const browser = await chromium.launch({ executablePath: process.env.AEGIVORN_TEST_CHROME, args: ['--no-sandbox'] });
	try {
		const admin = await session(browser);
		const guest = await session(browser);
		const redirect = await guest.request.get(address('/wp-admin/'), { maxRedirects: 0 });
		assert.equal(redirect.status(), 302);
		assert.equal(new URL(redirect.headers().location).pathname, '/wp-login.php');
		await signIn(admin, '/wp-login.php', /\/wp-admin\/?$/);
		await admin.goto(address(adminURL));
		await admin.locator('#ag-login-route').waitFor();
		const route = form(admin, 'admin_login_route');
		await route.locator('[name=login_slug]').fill('secure-shield-qa');
		await route.locator('[name=confirm]').check();
		await route.locator('[name=aegivorn_current_password]').fill(password);
		await submit(admin, route);
		await status(guest, '/wp-login.php', 200);
		assert.equal(await admin.locator('#ag-custom-login-link').getAttribute('href'), address(loginURL));
		await route.locator('[name=hide_default_login]').check();
		await route.locator('[name=confirm]').check();
		await route.locator('[name=aegivorn_current_password]').fill(password);
		await submit(admin, route);
		await status(guest, '/wp-login.php', 404);
		const nativeLogin = await status(guest, loginURL, 200);
		assert.match(nativeLogin.headers()['cache-control'], /no-store/);
		assert.equal(new URL((await guest.request.get(address('/wp-admin/'), { maxRedirects: 0 })).headers().location).pathname, loginURL);

		const secondAdmin = await session(browser);
		await signIn(secondAdmin, loginURL, /\/wp-admin\/?$/);
		const lock = form(admin, 'admin_lock');
		await lock.locator('[name=confirm]').check();
		await lock.locator('[name=aegivorn_current_password]').fill(password);
		await submit(admin, lock);
		await status(admin, '/wp-admin/', 200);
		await status(secondAdmin, '/wp-admin/', 403);
		await status(guest, '/wp-admin/admin-ajax.php?action=aegivorn_shield_fixture', 200);
		await status(secondAdmin, '/wp-admin/admin-post.php?action=aegivorn_shield_fixture', 200);
		await status(guest, '/?wc-api=aegivorn_shield_fixture', 200);
		await status(guest, '/wp-json/wp/v2/posts', 200);
		const unlock = form(admin, 'admin_unlock');
		await unlock.locator('[name=aegivorn_current_password]').fill(password);
		await submit(admin, unlock);
		await status(secondAdmin, '/wp-admin/', 200);

		const controls = form(admin, 'admin_reauth');
		await controls.locator('[name=require_reauth]').check();
		await controls.locator('[name=restrict_enumeration]').check();
		await controls.locator('[name=session_hours]').selectOption('1');
		await controls.locator('[name=aegivorn_current_password]').fill(password);
		await submit(admin, controls);
		assert.equal(await controls.locator('[name=session_hours]').inputValue(), '1');
		await status(guest, '/?author=1', 404);
		await status(guest, '/wp-json/wp/v2/users', 401);
		await status(guest, '/?rest_route=/wp/v2/users/1', 401);
		await status(guest, '/author/' + user + '/', 200);
		await status(guest, '/wp-json/wp/v2/posts', 200);
		const ip = form(admin, 'admin_ip_policy');
		assert.equal(await ip.locator('[name=aegivorn_current_password]').count(), 1);
		const nonce = await ip.locator('[name=_wpnonce]').inputValue();
		const rejected = await admin.request.post(address('/wp-admin/admin-post.php'), {
			maxRedirects: 0,
			form: { action: 'aegivorn_action', operation: 'admin_ip_policy', section: 'admin-shield', _wpnonce: nonce, admin_ip_allowlist: '' },
		});
		assert.match(rejected.headers().location, /result=error/);

		const reset = new URL(address(loginURL));
		reset.search = new URLSearchParams({ action: 'rp', login: customer, key: resetKey });
		await guest.goto(reset.href);
		assert.equal(new URL(guest.url()).searchParams.has('key'), false);
		await guest.waitForFunction(() => document.querySelector('#pass1')?.value.length > 0);
		await guest.locator('#pass1').fill(newPassword);
		const [resetRequest] = await Promise.all([
			guest.waitForRequest((request) => request.isNavigationRequest() && request.method() === 'POST'),
			guest.waitForEvent('framenavigated', (frame) => frame === guest.mainFrame()),
			guest.locator('#wp-submit').click(),
		]);
		assert.ok(new URLSearchParams(resetRequest.postData()).get('pass1') === newPassword, 'Reset form submitted the selected password');
		await guest.locator('.message.reset-pass').filter({ hasText: 'Your password has been reset.' }).waitFor();
		await guest.goto(address(process.env.AEGIVORN_TEST_ACCOUNT_PATH || '/my-account/'));
		await guest.locator('input[name=username]').fill(customer);
		await guest.locator('input[name=password]').fill(newPassword);
		await Promise.all([guest.waitForEvent('framenavigated', (frame) => frame === guest.mainFrame()), guest.locator('button[name=login]').click()]);
		const wooError = guest.locator('.woocommerce-error');
		assert.equal(await wooError.count(), 0, await wooError.allTextContents());
		await guest.locator('.woocommerce-MyAccount-navigation').waitFor();
		const denied = await guest.request.get(address(adminURL), { maxRedirects: 0 });
		assert.ok([302, 403, 404].includes(denied.status()), 'A customer cannot access the Aegivorn dashboard');
		if (denied.status() === 302) {
			assert.ok(!new URL(denied.headers().location, site).pathname.startsWith('/wp-admin/'));
		}

		const logout = await secondAdmin.locator('#wp-admin-bar-logout a').getAttribute('href');
		assert.equal(new URL(logout).pathname, loginURL);
		await secondAdmin.goto(logout);
		await secondAdmin.locator('#loginform').waitFor();
		assert.equal(new URL(secondAdmin.url()).pathname, loginURL);
		assert.equal(new URL(secondAdmin.url()).searchParams.get('loggedout'), 'true');
		console.log('PASS custom login, recovery, logout, WooCommerce customer login, capability checks, timed lockdown, step-up and endpoint exceptions');
	} finally {
		await browser.close();
	}
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
