const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { chromium } = require('playwright-core');

const site = new URL(process.env.AEGIVORN_TEST_URL);
const pack = process.env.AEGIVORN_TEST_AGIP_PATH;

function form(page, operation) {
	return page.locator('form').filter({ has: page.locator('input[name=operation][value="' + operation + '"]') });
}

async function submit(page, action, result) {
	await Promise.all([
		page.waitForEvent('framenavigated', (frame) => frame === page.mainFrame()),
		action.locator('button').first().click(),
	]);
	assert.equal(new URL(page.url()).searchParams.get('result'), result);
}

async function run() {
	assert.ok(['localhost', '127.0.0.1'].includes(site.hostname) && pack, 'Use a disposable loopback installation and a test release');
	const browser = await chromium.launch({ executablePath: process.env.AEGIVORN_TEST_CHROME, args: ['--no-sandbox'] });
	try {
		const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: site.protocol === 'https:' });
		await context.route('**/*', (route) => new URL(route.request().url()).origin === site.origin ? route.continue() : route.abort());
		const page = await context.newPage();
		await page.goto(new URL('/wp-login.php', site).href);
		await page.locator('#user_login').fill(process.env.AEGIVORN_TEST_USER);
		await page.locator('#user_pass').fill(process.env.AEGIVORN_TEST_PASSWORD);
		await Promise.all([page.waitForURL(/\/wp-admin\/?$/), page.locator('#wp-submit').click()]);
		await page.goto(new URL('/wp-admin/admin.php?page=aegivorn-security&section=datasets', site).href);
		assert.equal((await page.locator('#ag-dataset-version').textContent()).trim(), '1');
		const upload = page.locator('#ag-dataset-file');
		await upload.setInputFiles(pack);
		const [download] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('button[name=dataset_action][value=preview]').click(),
		]);
		const preview = JSON.parse(await fs.readFile(await download.path(), 'utf8'));
		assert.equal(preview.advisory_count, 3);
		assert.equal(preview.eligible_for_import, true);
		assert.equal((await page.locator('#ag-dataset-version').textContent()).trim(), '1');
		const activate = form(page, 'import_dataset');
		await activate.locator('[name=confirm]').check();
		await submit(page, activate, 'completed');
		assert.equal((await page.locator('#ag-dataset-version').textContent()).trim(), '2');
		if (process.env.AEGIVORN_TEST_DATASET_SCREENSHOT) {
			await page.screenshot({path: process.env.AEGIVORN_TEST_DATASET_SCREENSHOT, fullPage: true});
		}
		const rollback = form(page, 'dataset_rollback');
		await rollback.locator('[name=confirm]').check();
		await submit(page, rollback, 'completed');
		assert.equal((await page.locator('#ag-dataset-version').textContent()).trim(), '1');
		assert.match(await page.locator('#ag-dataset-highest').textContent(), /[2۲]/);
		await upload.setInputFiles(pack);
		await activate.locator('[name=confirm]').check();
		await submit(page, activate, 'error');
		console.log('PASS AGIP file upload, verified preview, activation, authorized rollback and replay rejection');
		if (process.env.AEGIVORN_TEST_FINDING_JOB) {
			const path = '/wp-admin/admin.php?page=aegivorn-security&section=scans&job=' + encodeURIComponent(process.env.AEGIVORN_TEST_FINDING_JOB);
			await page.goto(new URL(path, site).href);
			const report = form(page, 'export_finding_intel').first();
			await report.locator('xpath=..').locator(':scope > summary').click();
			await report.locator('[name=report_kind]').selectOption('false-positive');
			await report.locator('[name=confirm]').check();
			const [saved] = await Promise.all([page.waitForEvent('download'), report.locator('button').click()]);
			const research = JSON.parse(await fs.readFile(await saved.path(), 'utf8'));
			assert.deepEqual(Object.keys(research).sort(), ['kind', 'schema', 'sha256']);
			assert.equal(research.kind, 'false-positive');
			assert.match(research.sha256, /^[a-f0-9]{64}$/);
			console.log('PASS research export from a real file finding contains only typed hash metadata');
		}
	} finally {
		await browser.close();
	}
}

run().catch((error) => { console.error(error.message); process.exitCode = 1; });
