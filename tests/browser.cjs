const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

async function run() {
	const base = new URL(process.env.AEGIVORN_TEST_URL);
	if (base.protocol !== 'https:' || base.hostname !== 'localhost') {
		throw new Error('Use an isolated HTTPS WordPress site on localhost.');
	}
	const options = {headless: true, executablePath: process.env.AEGIVORN_TEST_CHROME, args: ['--no-sandbox']};
	const browser = await chromium.launch(options);
	try {
		const context = await browser.newContext({ignoreHTTPSErrors: true});
		await context.route('**/*', (route) => new URL(route.request().url()).origin === base.origin ? route.continue() : route.abort());
		const page = await context.newPage();
		const debuggerSession = await context.newCDPSession(page);
		await debuggerSession.send('WebAuthn.enable');
		await debuggerSession.send('WebAuthn.addVirtualAuthenticator', {
			options: {
				protocol: 'ctap2',
				transport: 'internal',
				hasResidentKey: true,
				hasUserVerification: true,
				isUserVerified: true,
				automaticPresenceSimulation: true,
			},
		});

		await page.goto(new URL('/wp-login.php', base).href);
		await page.locator('#user_login').fill(process.env.AEGIVORN_TEST_USER);
		await page.locator('#user_pass').fill(process.env.AEGIVORN_TEST_PASSWORD);
		await page.locator('#wp-submit').click();
		await page.waitForURL(/\/wp-admin\/?$/);
		await page.goto(new URL('/wp-admin/profile.php', base).href);
		await page.locator('[data-passkey-password]').fill(process.env.AEGIVORN_TEST_PASSWORD);
		const enrolled = page.waitForResponse((response) =>
			response.url().includes('admin-ajax.php') && new URLSearchParams(response.request().postData()).get('operation') === 'enroll_finish');
		await page.locator('[data-passkey-action="enroll"]').click();
		assert.equal((await enrolled).status(), 200);
		await page.locator('[data-passkey-action="revoke"]').waitFor();
		console.log('PASS HTTPS passkey enrollment with a virtual authenticator');

		await context.clearCookies();
		await page.goto(new URL('/wp-login.php', base).href);
		await page.locator('[data-passkey-action="login"]').click();
		await page.waitForURL(/\/wp-admin\/?$/);
		console.log('PASS Passkey sign-in establishes a WordPress session');

		await page.goto(new URL('/wp-admin/profile.php', base).href);
		await page.locator('[data-passkey-password]').fill(process.env.AEGIVORN_TEST_PASSWORD);
		const revoked = page.waitForResponse((response) =>
			response.url().includes('admin-ajax.php') && new URLSearchParams(response.request().postData()).get('operation') === 'revoke');
		await page.locator('[data-passkey-action="revoke"]').first().click();
		assert.equal((await revoked).status(), 200);
		await page.locator('[data-passkey-action="revoke"]').waitFor({state: 'detached'});
		await context.clearCookies();
		await page.goto(new URL('/wp-login.php', base).href);
		const denied = page.waitForResponse((response) =>
			response.url().includes('admin-ajax.php') && new URLSearchParams(response.request().postData()).get('operation') === 'login_finish');
		await page.locator('[data-passkey-action="login"]').click();
		assert.equal((await denied).status(), 403);
		console.log('PASS Revoked passkey cannot establish a new session');
		const foreign = await context.request.post(new URL('/wp-admin/admin-ajax.php', base).href, {
			headers: {Origin: 'https://example.test'},
			form: {action: 'aegivorn_passkeys', operation: 'login_begin'},
		});
		assert.equal(foreign.status(), 403);
		console.log('PASS Passkey endpoint requires the exact configured HTTPS origin');


		const registration = new URL('/wp-login.php?action=register', base).href;
		await page.goto(registration);
		const widget = page.locator('altcha-widget');
		await widget.getByRole('checkbox').click();
		await page.waitForFunction(() => Boolean(new FormData(document.querySelector('#registerform')).get('aegivorn_altcha')));
		const proof = await page.evaluate(() => new FormData(document.querySelector('#registerform')).get('aegivorn_altcha'));
		assert.ok(proof);
		const stamp = Date.now();
		await page.locator('#user_login').fill('qa-altcha-' + stamp);
		await page.locator('#user_email').fill('qa-altcha-' + stamp + '@example.test');
		await page.locator('#wp-submit').click();
		await page.waitForURL(/checkemail=registered/);
		console.log('PASS Local ALTCHA widget proof completes WordPress registration');

		const replay = await context.request.post(registration, {
			form: {user_login: 'qa-replay-' + stamp, user_email: 'qa-replay-' + stamp + '@example.test', aegivorn_altcha: proof},
		});
		assert.match(await replay.text(), /Verify the registration challenge or enter the email code/);
		console.log('PASS Registration rejects the previously consumed proof');
	} finally {
		await browser.close();
	}
}

run().catch((error) => {
	console.error(error);
	process.exitCode = 1;
});
