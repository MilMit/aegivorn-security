(() => {
	'use strict';

	const binary = (value) => {
		const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
		return Uint8Array.from(atob(normalized), (byte) => byte.charCodeAt(0));
	};

	const encoded = (value) => {
		const bytes = new Uint8Array(value);
		let result = '';
		for (const byte of bytes) {
			result += String.fromCharCode(byte);
		}
		return btoa(result).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	};

	const publicKeyOptions = (options) => {
		options.challenge = binary(options.challenge);
		if (options.user) {
			options.user.id = binary(options.user.id);
		}
		for (const collection of [options.excludeCredentials, options.allowCredentials]) {
			for (const key of collection || []) {
				key.id = binary(key.id);
			}
		}
		return options;
	};

	const send = async (container, operation, fields) => {
		const payload = new URLSearchParams({
			action: 'aegivorn_passkeys',
			operation,
			nonce: container.dataset.nonce || '',
			...fields,
		});
		const response = await fetch(container.dataset.endpoint, {method: 'POST', credentials: 'same-origin', body: payload});
		const result = await response.json();
		if (!response.ok || !result.success) {
			throw new Error('Passkey request rejected');
		}
		return result.data;
	};

	if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
		return;
	}
	for (const container of document.querySelectorAll('[data-aegivorn-passkeys]')) {
		const status = container.querySelector('[role="status"]');
		for (const button of container.querySelectorAll('[data-passkey-action]')) {
			button.hidden = false;
			button.addEventListener('click', async () => {
				const operation = button.dataset.passkeyAction;
				const password = container.querySelector('[data-passkey-password]');
				const factor = container.querySelector('[data-passkey-factor]') || document.querySelector('#aegivorn_factor');
				const authentication = {password: password?.value || '', aegivorn_factor: factor?.value || ''};
				const buttons = container.querySelectorAll('[data-passkey-action]');
				for (const candidate of buttons) {
					candidate.disabled = true;
				}
				status.textContent = '';
				try {
					if (operation === 'revoke') {
						await send(container, 'revoke', {...authentication, key: button.dataset.key});
						window.location.reload();
						return;
					}
					const start = await send(container, operation + '_begin', operation === 'enroll' ? authentication : {});
					const options = {publicKey: publicKeyOptions(start.publicKey)};
					const credential = operation === 'enroll' ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
					if (!credential) {
						throw new Error('Passkey cancelled');
					}
					const response = credential.response;
					const fields = {
						ticket: start.ticket,
						credential: encoded(credential.rawId),
						client: encoded(response.clientDataJSON),
					};
					if (operation === 'enroll') {
						fields.attestation = encoded(response.attestationObject);
					} else {
						fields.authenticator = encoded(response.authenticatorData);
						fields.signature = encoded(response.signature);
						fields.user_handle = response.userHandle ? encoded(response.userHandle) : '';
						fields.aegivorn_factor = authentication.aegivorn_factor;
					}
					const finish = await send(container, operation + '_finish', fields);
					if (finish.redirect) {
						window.location.assign(finish.redirect);
					} else if (finish.reload) {
						window.location.reload();
					}
				} catch {
					status.textContent = container.dataset.error;
				} finally {
					if (password) {
						password.value = '';
					}
					for (const candidate of buttons) {
						candidate.disabled = false;
					}
				}
			});
		}
	}
})();
