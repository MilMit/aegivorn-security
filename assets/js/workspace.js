(() => {
	'use strict';

	const workspace = document.querySelector('.ag-workspace');
	if (!workspace) return;
	workspace.classList.add('ag-js');

	const sidebar = workspace.querySelector('[data-ag-sidebar]');
	const isMobile = window.matchMedia('(max-width: 980px)');
	if (sidebar) {
		sidebar.hidden = false;
		const synchronizeSidebar = () => {
			const shown = isMobile.matches
				? workspace.classList.contains('ag-mobile-menu')
				: !workspace.classList.contains('ag-sidebar-collapsed');
			sidebar.setAttribute('aria-expanded', String(shown));
		};
		synchronizeSidebar();
		isMobile.addEventListener('change', synchronizeSidebar);
		sidebar.addEventListener('click', () => {
			if (isMobile.matches) {
				workspace.classList.toggle('ag-mobile-menu');
			} else {
				const collapsed = workspace.classList.toggle('ag-sidebar-collapsed');
				if (collapsed) {
					for (const section of workspace.querySelectorAll('.ag-nav-group')) section.open = true;
				}
			}
			synchronizeSidebar();
			if (isMobile.matches && workspace.classList.contains('ag-mobile-menu')) {
				workspace.querySelector('.ag-nav [aria-current="page"]')?.focus();
			}
		});
	}

	const command = workspace.querySelector('[data-ag-command]');
	const dialog = workspace.querySelector('[data-ag-dialog]');
	if (command && dialog && typeof dialog.showModal === 'function') {
		const filter = dialog.querySelector('[data-ag-filter]');
		const options = Array.from(dialog.querySelectorAll('[data-ag-option]'));
		const empty = dialog.querySelector('[data-ag-no-matches]');
		let returnTo;
		const search = () => {
			const value = filter.value.trim().toLocaleLowerCase();
			let visible = 0;
			for (const option of options) {
				option.hidden = !option.dataset.agText.toLocaleLowerCase().includes(value);
				if (!option.hidden) visible++;
			}
			empty.hidden = visible > 0;
		};
		const open = () => {
			if (dialog.open) return;
			returnTo = document.activeElement;
			filter.value = '';
			search();
			dialog.showModal();
			filter.focus();
		};
		command.hidden = false;
		command.addEventListener('click', open);
		filter.addEventListener('input', search);
		dialog.addEventListener('close', () => returnTo?.focus());
		document.addEventListener('keydown', (event) => {
			if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && !event.altKey) {
				event.preventDefault();
				open();
			}
		});
		dialog.addEventListener('keydown', (event) => {
			if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
			const links = options.filter((option) => !option.hidden).map((option) => option.querySelector('a'));
			if (!links.length) return;
			event.preventDefault();
			const current = links.indexOf(document.activeElement);
			const next = current === -1
				? (event.key === 'ArrowDown' ? 0 : links.length - 1)
				: (current + (event.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length;
			links[next].focus();
		});
		filter.addEventListener('keydown', (event) => {
			if (event.key === 'Enter') {
				const first = options.find((option) => !option.hidden);
				if (first) first.querySelector('a').click();
			}
		});
	}

	for (const group of workspace.querySelectorAll('[data-ag-selection]')) {
		const all = group.querySelector('[data-ag-select-all]');
		const items = Array.from(group.querySelectorAll('input[data-ag-item]'));
		const update = () => {
			const selected = items.filter((item) => item.checked).length;
			all.checked = items.length > 0 && selected === items.length;
			all.indeterminate = selected > 0 && selected < items.length;
		};
		all.addEventListener('change', () => {
			for (const item of items) item.checked = all.checked;
			update();
		});
		for (const item of items) item.addEventListener('change', update);
	}
	for (const print of workspace.querySelectorAll('[data-ag-print]')) {
		print.hidden = false;
		print.addEventListener('click', () => window.print());
	}
	const tabsRoot = workspace.querySelector('[data-ag-tabs]');
	let activeTab = 'firewall';
	const syncTabs = (showAll = false) => {
		if (!tabsRoot) return;
		const buttons = Array.from(tabsRoot.querySelectorAll('[data-ag-tab]'));
		const panels = Array.from(workspace.querySelectorAll('[data-ag-tab-panel]'));
		for (const btn of buttons) {
			btn.setAttribute('aria-selected', String(!showAll && btn.dataset.agTab === activeTab));
		}
		for (const panel of panels) {
			panel.hidden = !showAll && panel.dataset.agTabPanel !== activeTab;
		}
	};
	if (tabsRoot) {
		syncTabs(false);
		tabsRoot.addEventListener('click', (event) => {
			const btn = event.target.closest('[data-ag-tab]');
			if (!btn) return;
			activeTab = btn.dataset.agTab;
			syncTabs(false);
		});
	}

	const settingsSearch = workspace.querySelector('[data-ag-settings-search]');
	if (settingsSearch) {
		const rows = Array.from(workspace.querySelectorAll('[data-ag-setting-row]'));
		settingsSearch.addEventListener('input', () => {
			const term = settingsSearch.value.trim().toLocaleLowerCase();
			if (tabsRoot) {
				syncTabs(term !== '');
			}
			for (const row of rows) {
				row.hidden = term !== '' && !row.textContent.toLocaleLowerCase().includes(term);
			}
		});
	}
	const scanAuto = workspace.querySelector('[data-ag-scan-autotick]');
	if (scanAuto) {
		const statusEl = scanAuto.querySelector('[data-ag-scan-status]');
		const ajaxUrl = scanAuto.dataset.ajaxUrl;
		const nonce = scanAuto.dataset.nonce;
		const tick = async () => {
			try {
				const body = new URLSearchParams({ action: 'aegivorn_scan_tick', nonce });
				const res = await fetch(ajaxUrl, { method: 'POST', body, credentials: 'same-origin' });
				if (!res.ok) return;
				const json = await res.json();
				if (!json || !json.success || !json.data) return;
				if (statusEl) {
					statusEl.textContent = `${json.data.status}: ${json.data.processed} / ${json.data.skipped}`;
				}
				if (json.data.active) {
					window.setTimeout(tick, 1000);
				} else {
					window.location.reload();
				}
			} catch {
				// Leave manual button available if offline.
			}
		};
		window.setTimeout(tick, 800);
	}
})();
