const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

const site = new URL(process.env.AEGIVORN_TEST_URL);
const login = process.env.AEGIVORN_TEST_USER;
const password = process.env.AEGIVORN_TEST_PASSWORD;
const address = (relative) => new URL(relative, site).href;

function operation(page, name) {
	return page.locator('form').filter({ has: page.locator('input[name=operation][value="' + name + '"]') });
}

async function submit(page, form, result = 'completed') {
	await Promise.all([
		page.waitForEvent('framenavigated', (frame) => frame === page.mainFrame()),
		form.locator('button').click(),
	]);
	assert.equal(new URL(page.url()).searchParams.get('result'), result);
}

function section(name, extra = {}) {
	const query = new URLSearchParams({ page: 'aegivorn-security', section: name, ...extra });
	return address('/wp-admin/admin.php?' + query);
}

function xmlMethod(name, args = []) {
	const escape = (value) => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
	return '<?xml version="1.0"?><methodCall><methodName>' + name + '</methodName><params>' +
		args.map((value) => '<param><value><string>' + escape(value) + '</string></value></param>').join('') +
		'</params></methodCall>';
}

async function main() {
	assert.ok(['localhost', '127.0.0.1'].includes(site.hostname));
	assert.ok(login && password, 'Use test account credentials.');
	const browser = await chromium.launch({ executablePath: process.env.AEGIVORN_TEST_CHROME, args: ['--no-sandbox'] });
	try {
		const context = await browser.newContext({ ignoreHTTPSErrors: site.protocol === 'https:', reducedMotion: 'reduce', viewport: { width: 1440, height: 900 } });
		await context.route('**/*', (route) => new URL(route.request().url()).origin === site.origin ? route.continue() : route.abort());
		const page = await context.newPage();
		await page.goto(address('/wp-login.php'));
		await page.locator('#user_login').fill(login);
		await page.locator('#user_pass').fill(password);
		await Promise.all([page.waitForURL(/\/wp-admin\/?$/), page.locator('#wp-submit').click()]);
		await page.goto(section('firewall'));

		const rule = operation(page, 'firewall_add_network');
		await rule.locator('[name=network]').fill('192.0.2.0/24');
		await rule.locator('[name=path]').fill('/aegivorn-test-endpoint/');
		await rule.locator('[name=confirm]').check();
		await submit(page, rule);
		await page.getByText('192.0.2.0/24', { exact: true }).waitFor();
		const revoke = operation(page, 'firewall_remove_network');
		await revoke.locator('[name=confirm]').check();
		await submit(page, revoke);
		assert.equal(await page.getByText('192.0.2.0/24', { exact: true }).count(), 0);

		const rpc = operation(page, 'xmlrpc_policy');
		await rpc.locator('[name=xmlrpc_mode]').selectOption('restricted');
		await rpc.locator('[name=xmlrpc_method_0]').check();
		await rpc.locator('[name=confirm]').check();
		await submit(page, rpc);
		async function xml(data) {
			return page.request.post(address('/xmlrpc.php'), { data, headers: { 'Content-Type': 'text/xml' } });
		}
		const allowed = await xml(xmlMethod('wp.getUsersBlogs', [login, password]));
		assert.equal(allowed.status(), 200);
		assert.match(await allowed.text(), /<name>blogid<\/name>/);
		assert.match(await (await xml(xmlMethod('demo.sayHello'))).text(), /<int>-32601<\/int>/);
		assert.equal((await xml(xmlMethod('demo.sayHello', ['a'.repeat(2_097_152)]))).status(), 413);
		await rpc.locator('[name=xmlrpc_mode]').selectOption('disabled');
		await rpc.locator('[name=confirm]').check();
		await submit(page, rpc);
		assert.equal((await xml(xmlMethod('demo.sayHello'))).status(), 403);
		await rpc.locator('[name=xmlrpc_mode]').selectOption('default');
		await rpc.locator('[name=confirm]').check();
		await submit(page, rpc);
		assert.match(await (await xml(xmlMethod('demo.sayHello'))).text(), /Hello!/);
		console.log('PASS network rule create/remove and XML-RPC allowlist, native login, size rejection and restoration');

		await page.goto(section('traffic'));
		const sampling = operation(page, 'traffic_sampling');
		assert.equal(await sampling.locator('[name=sample_traffic]').isChecked(), false);
		await sampling.locator('[name=sample_traffic]').check();
		await submit(page, sampling);
		const sentinel = 'local-sample-data-not-for-storage';
		for (let request = 0; request < 32; request++) {
			const response = await page.request.get(address('/?s=' + sentinel));
			assert.equal(response.status(), 200);
		}
		await page.goto(section('traffic', { kind: 'frontend', status_class: '2' }));
		await page.locator('#ag-content table tbody').getByText('frontend', { exact: true }).first().waitFor();
		assert.ok(!(await page.locator('#ag-content').innerText()).includes(sentinel));
		const exportForm = operation(page, 'export_traffic');
		const nonce = await exportForm.locator('[name=_wpnonce]').inputValue();
		const result = await page.request.post(address('/wp-admin/admin-post.php'), {
			form: { action: 'aegivorn_action', operation: 'export_traffic', section: 'traffic', _wpnonce: nonce },
		});
		assert.equal(result.status(), 200);
		assert.ok((await result.json()).samples.length > 0);
		assert.ok(!(await result.text()).includes(sentinel));
		await sampling.locator('[name=sample_traffic]').uncheck();
		await submit(page, sampling);
		const clear = operation(page, 'traffic_clear');
		await clear.locator('[name=confirm]').check();
		await submit(page, clear);
		assert.equal(await page.locator('#ag-content table tbody tr').count(), 0);
		console.log('PASS live loopback samples, privacy-preserving export, disabling capture and clearing rows');

		if ( process.env.AEGIVORN_TEST_FINDING_JOB ) {
			await page.goto(section('scans', { job: process.env.AEGIVORN_TEST_FINDING_JOB }));
			const review = operation(page, 'finding_review').first();
			await review.locator('[name=finding_state]').selectOption('false_positive');
			await submit(page, review);
			assert.equal(new URL(page.url()).searchParams.get('job'), process.env.AEGIVORN_TEST_FINDING_JOB);
			assert.equal(await review.locator('[name=finding_state]').inputValue(), 'false_positive');
			await review.locator('[name=finding_state]').selectOption('reopened');
			await submit(page, review);
			assert.equal(await review.locator('[name=finding_state]').inputValue(), 'reopened');
			console.log('PASS saved review and reopened a finding from a real file scan');
		}
	} finally {
		await browser.close();
	}
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
