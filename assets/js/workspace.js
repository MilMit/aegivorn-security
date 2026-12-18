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
	const tabSelect = workspace.querySelector('[data-ag-tab-select]');
	const tabButtons = tabsRoot ? Array.from(tabsRoot.querySelectorAll('[data-ag-tab]')) : [];
	const tabPanels = Array.from(workspace.querySelectorAll('[data-ag-tab-panel]'));
	const urlTab = new URLSearchParams(window.location.search).get('tab');
	let activeTab = (urlTab && tabButtons.some((b) => b.dataset.agTab === urlTab))
		? urlTab
		: (tabButtons[0]?.dataset.agTab || 'firewall');
	const syncTabs = (showAll = false) => {
		if (!tabsRoot) return;
		for (const btn of tabButtons) {
			const selected = !showAll && btn.dataset.agTab === activeTab;
			btn.setAttribute('aria-selected', String(selected));
			btn.setAttribute('tabindex', selected ? '0' : '-1');
		}
		for (const panel of tabPanels) {
			panel.hidden = !showAll && panel.dataset.agTabPanel !== activeTab;
		}
		if (tabSelect) {
			tabSelect.value = activeTab;
		}
	};
	const setActiveTab = (nextTab) => {
		activeTab = nextTab;
		syncTabs(false);
		const url = new URL(window.location.href);
		url.searchParams.set('tab', activeTab);
		window.history.replaceState(null, '', url.toString());
	};
	if (tabsRoot) {
		syncTabs(false);
		tabsRoot.addEventListener('click', (event) => {
			const btn = event.target.closest('[data-ag-tab]');
			if (!btn) return;
			setActiveTab(btn.dataset.agTab);
		});
		tabsRoot.addEventListener('keydown', (event) => {
			if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key) || !tabButtons.length) return;
			event.preventDefault();
			const idx = tabButtons.findIndex((b) => b.dataset.agTab === activeTab);
			const isRtl = getComputedStyle(tabsRoot).direction === 'rtl';
			let nextIdx = idx;
			if (event.key === 'Home') nextIdx = 0;
			else if (event.key === 'End') nextIdx = tabButtons.length - 1;
			else if (event.key === 'ArrowRight') nextIdx = (idx + (isRtl ? -1 : 1) + tabButtons.length) % tabButtons.length;
			else if (event.key === 'ArrowLeft') nextIdx = (idx + (isRtl ? 1 : -1) + tabButtons.length) % tabButtons.length;
			tabButtons[nextIdx].focus();
			setActiveTab(tabButtons[nextIdx].dataset.agTab);
		});
		if (tabSelect) {
			tabSelect.addEventListener('change', () => setActiveTab(tabSelect.value));
		}
	}

	const settingsSearch = workspace.querySelector('[data-ag-settings-search]');
	const settingsEmpty = workspace.querySelector('[data-ag-settings-empty]');
	const settingsClear = workspace.querySelector('[data-ag-settings-clear]');
	if (settingsSearch) {
		const rows = Array.from(workspace.querySelectorAll('[data-ag-setting-row]'));
		const applySettingsFilter = () => {
			const term = settingsSearch.value.trim().toLocaleLowerCase();
			if (tabsRoot) {
				syncTabs(term !== '');
			}
			let visible = 0;
			for (const row of rows) {
				const match = term === '' || row.textContent.toLocaleLowerCase().includes(term);
				row.hidden = !match;
				if (match) visible++;
			}
			if (settingsEmpty) {
				settingsEmpty.hidden = term === '' || visible > 0;
			}
		};
		settingsSearch.addEventListener('input', applySettingsFilter);
		if (settingsClear) {
			settingsClear.addEventListener('click', () => {
				settingsSearch.value = '';
				applySettingsFilter();
				settingsSearch.focus();
			});
		}
	}
	const scanAuto = workspace.querySelector('[data-ag-scan-autotick]');
	if (scanAuto) {
		const statusEl = scanAuto.querySelector('[data-ag-scan-status]');
		const badgeEl = scanAuto.querySelector('[data-ag-scan-badge]');
		const procEl = scanAuto.querySelector('[data-ag-stat-processed]');
		const findEl = scanAuto.querySelector('[data-ag-stat-findings]');
		const findBox = scanAuto.querySelector('[data-ag-stat-findings-box]');
		const skipEl = scanAuto.querySelector('[data-ag-stat-skipped]');
		const elapEl = scanAuto.querySelector('[data-ag-stat-elapsed]');
		const feedEl = scanAuto.querySelector('[data-ag-scan-feed]');
		const threatEl = scanAuto.querySelector('[data-ag-scan-threats]');
		const doneEl = scanAuto.querySelector('[data-ag-scan-complete]');
		const actsEl = scanAuto.querySelector('[data-ag-scan-actions]');
		const barEl = scanAuto.querySelector('.ag-scan-progress-bar');
		const stepper = scanAuto.querySelectorAll('[data-ag-scan-stepper] li');
		const ajaxUrl = scanAuto.dataset.ajaxUrl;
		const nonce = scanAuto.dataset.nonce;
		const startedAt = Number(scanAuto.dataset.started || 0);
		const lblSec = scanAuto.dataset.lblSec || 'sec';
		const lblEta = scanAuto.dataset.lblEta || 'remaining';
		let prevProcessed = Number(scanAuto.dataset.initialProcessed || 0);
		let retries = 0;
		let batchNum = 0;
		let active = true;

		const setStep = (stepNum) => {
			stepper.forEach((li) => {
				const n = Number(li.dataset.step || 0);
				li.classList.toggle('is-done', n < stepNum || stepNum === 4);
				li.classList.toggle('is-active', n === stepNum && stepNum < 4);
			});
		};

		const timer = window.setInterval(() => {
			if (!active || !elapEl || !startedAt) return;
			const secs = Math.max(1, Math.floor(Date.now() / 1000) - startedAt);
			const proc = Number((procEl?.textContent || '0').replace(/[^\d]/g, '')) || 0;
			const spd = proc > 0 ? Math.round(proc / secs) : 0;
			elapEl.textContent = `${secs} ${lblSec}${spd > 0 ? ` · ${spd}${scanAuto.dataset.lblSpeed || '/s'}` : ''}`;
		}, 1000);

		const tick = async () => {
			try {
				const body = new URLSearchParams({ action: 'aegivorn_scan_tick', nonce });
				const res = await fetch(ajaxUrl, { method: 'POST', body, credentials: 'same-origin' });
				if (!res.ok) throw new Error('HTTP ' + res.status);
				const json = await res.json();
				if (!json || !json.success || !json.data) throw new Error('Invalid response');
				retries = 0;
				batchNum += 1;
				const d = json.data;
				const curProc = Number(d.processed || 0);
				const delta = Math.max(0, curProc - prevProcessed);
				prevProcessed = curProc;
				if (badgeEl && d.status) badgeEl.textContent = d.status;
				if (procEl) procEl.textContent = curProc.toLocaleString();
				if (skipEl) skipEl.textContent = Number(d.skipped || 0).toLocaleString();
				if (findEl) findEl.textContent = Number(d.findings || 0).toLocaleString();
				if (findBox) {
					findBox.classList.toggle('is-warn', Number(d.findings || 0) > 0);
					findBox.classList.toggle('is-ok', Number(d.findings || 0) === 0);
				}
				if (elapEl && d.elapsed) {
					const spd = curProc > 0 ? Math.round(curProc / d.elapsed) : 0;
					elapEl.textContent = `${d.elapsed} ${lblSec}${spd > 0 ? ` · ${spd}${scanAuto.dataset.lblSpeed || '/s'}` : ''}`;
				}
				if (threatEl && Array.isArray(d.top_findings) && d.top_findings.length > 0) {
					threatEl.textContent = '';
					d.top_findings.forEach((tf) => {
						const li = document.createElement('li');
						li.textContent = `${tf.classification || ''}: ${tf.target || ''}`;
						threatEl.appendChild(li);
					});
				}
				if (feedEl && d.progressed) {
					const li = document.createElement('li');
					li.textContent = `${scanAuto.dataset.lblBatch || 'Batch'} #${batchNum}: +${delta.toLocaleString()} ${scanAuto.dataset.lblChecked || 'checked'} · ${Number(d.findings || 0).toLocaleString()} ${scanAuto.dataset.lblFindings || 'threats'}`;
					feedEl.prepend(li);
				}
				if (d.active) {
					setStep(curProc > 0 ? 3 : 2);
					if (barEl && Number(d.percent || 0) > 0) {
						barEl.style.animation = 'none';
						barEl.style.transform = 'none';
						barEl.style.width = `${Number(d.percent)}%`;
					}
					const radarEl = scanAuto.querySelector('[data-ag-scan-radar]');
					const radarPctEl = scanAuto.querySelector('[data-ag-scan-radar-pct]');
					if (radarEl && Number(d.percent || 0) > 0) {
						const pct = Math.min(100, Math.round(Number(d.percent)));
						radarEl.style.setProperty('--ag-pct', `${pct}%`);
						if (radarPctEl) radarPctEl.textContent = `${pct}%`;
					}
					if (statusEl && d.status) {
						const pctTxt = Number(d.percent || 0) > 0 ? `${Number(d.percent)}%` : '';
						const etaTxt = Number(d.eta_seconds || 0) > 0 ? `~${Number(d.eta_seconds)} ${lblSec} ${lblEta}` : '';
						const baseTxt = Number(d.findings || 0) === 0 ? (scanAuto.dataset.lblClean || d.status) : `${d.status} — ${curProc.toLocaleString()}`;
						statusEl.textContent = [baseTxt, pctTxt, etaTxt].filter(Boolean).join(' · ');
					}
					window.setTimeout(tick, d.progressed ? 600 : 2000);
				} else {
					active = false;
					window.clearInterval(timer);
					setStep(4);
					if (barEl) {
						barEl.style.animation = 'none';
						barEl.style.transform = 'none';
						barEl.style.width = '100%';
					}
					scanAuto.classList.add('is-complete');
					if (statusEl) statusEl.textContent = Number(d.findings || 0) === 0 ? `${scanAuto.dataset.lblDone || 'Scan completed!'} (${scanAuto.dataset.lblClean || '0 threats'})` : (scanAuto.dataset.lblDone || 'Scan completed!');
					if (doneEl) doneEl.hidden = false;
					if (actsEl) actsEl.hidden = true;
				}
			} catch {
				retries += 1;
				if (retries <= 5) {
					window.setTimeout(tick, retries * 2000);
				} else if (statusEl) {
					statusEl.textContent = scanAuto.dataset.lblRetry || 'Temporary timeout — click Run now to continue.';
				}
			}
		};
		window.setTimeout(tick, 350);
	}

	document.querySelectorAll('[data-ag-append-target]').forEach((btn) => {
		btn.addEventListener('click', () => {
			const target = document.querySelector(btn.dataset.agAppendTarget || '');
			const val = (btn.dataset.agAppendValue || '').trim();
			if (!target || !val) return;
			const lines = target.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
			if (!lines.includes(val)) {
				lines.push(val);
				target.value = lines.join('\n');
			}
			target.focus();
		});
	});

	document.querySelectorAll('[data-ag-toggle-secret]').forEach((btn) => {
		btn.addEventListener('click', () => {
			const input = document.querySelector(btn.dataset.agToggleSecret || '');
			if (input) input.type = input.type === 'password' ? 'text' : 'password';
		});
	});

	document.querySelectorAll('[data-ag-plugin-picker]').forEach((sel) => {
		sel.addEventListener('change', () => {
			const opt = sel.options[sel.selectedIndex];
			const slugEl = document.querySelector(sel.dataset.slugTarget || '');
			const verEl = document.querySelector(sel.dataset.verTarget || '');
			if (slugEl) slugEl.value = sel.value || '';
			if (verEl) verEl.value = (opt && opt.dataset.version) ? opt.dataset.version : '';
		});
	});

	document.querySelectorAll('[data-ag-check-all]').forEach((master) => {
		master.addEventListener('change', () => {
			const name = master.dataset.agCheckAll;
			document.querySelectorAll(`input[type="checkbox"][name="${name}"]`).forEach((cb) => {
				cb.checked = master.checked;
			});
		});
	});

	document.querySelectorAll('form[data-ag-sync-checks]').forEach((form) => {
		form.addEventListener('submit', () => {
			const name = form.dataset.agSyncChecks;
			const box = form.querySelector('[data-ag-synced-inputs]');
			if (!box || !name) return;
			box.textContent = '';
			document.querySelectorAll(`input[type="checkbox"][name="${name}"]:checked`).forEach((cb) => {
				const h = document.createElement('input');
				h.type = 'hidden';
				h.name = name;
				h.value = cb.value;
				box.appendChild(h);
			});
		});
	});

	const cleanupBox = document.querySelector('[data-ag-bulk-cleanup]');
	if (cleanupBox && typeof window.ajaxurl === 'string') {
		const startBtn = cleanupBox.querySelector('[data-ag-cleanup-start]');
		const stopBtn = cleanupBox.querySelector('[data-ag-cleanup-stop]');
		const modeSel = cleanupBox.querySelector('[data-ag-cleanup-mode]');
		const confirmBox = cleanupBox.querySelector('[data-ag-cleanup-confirm]');
		const statusEl = cleanupBox.querySelector('[data-ag-cleanup-status]');
		const nonce = cleanupBox.dataset.nonce || '';
		let running = false;
		let cursor = 0;
		let totalActed = 0;

		const step = async () => {
			if (!running) return;
			const body = new URLSearchParams({
				action: 'aegivorn_cleanup_batch',
				nonce,
				mode: modeSel ? modeSel.value : 'quarantine',
				cursor: String(cursor),
			});
			try {
				const res = await fetch(window.ajaxurl, { method: 'POST', credentials: 'same-origin', body });
				const json = await res.json();
				if (!json || !json.success || !json.data) {
					running = false;
					if (startBtn) startBtn.disabled = false;
					if (stopBtn) stopBtn.hidden = true;
					return;
				}
				cursor = Number(json.data.cursor || 0);
				totalActed += Number(json.data.acted || 0);
				if (statusEl) {
					statusEl.textContent = `${totalActed} / ${cleanupBox.dataset.total || '?'}`;
				}
				if (json.data.done) {
					running = false;
					window.location.reload();
				} else if (running) {
					window.setTimeout(step, 250);
				}
			} catch {
				running = false;
				if (startBtn) startBtn.disabled = false;
				if (stopBtn) stopBtn.hidden = true;
			}
		};

		startBtn?.addEventListener('click', () => {
			if (confirmBox && !confirmBox.checked) {
				confirmBox.focus();
				return;
			}
			running = true;
			cursor = 0;
			totalActed = 0;
			startBtn.disabled = true;
			if (stopBtn) stopBtn.hidden = false;
			step();
		});
		stopBtn?.addEventListener('click', () => {
			running = false;
			if (startBtn) startBtn.disabled = false;
			stopBtn.hidden = true;
		});
	}

	// Instant client-side quick search for all Aegivorn tables.
	document.querySelectorAll('.aegivorn-table').forEach((wrap) => {
		if (wrap.getAttribute('data-ag-no-search') === '1') return;
		const tbl = wrap.querySelector('table');
		if (!tbl || !tbl.tBodies[0] || tbl.tBodies[0].rows.length < 2) return;
		const toolbar = document.createElement('div');
		toolbar.className = 'ag-table-toolbar';
		const input = document.createElement('input');
		input.type = 'search';
		input.className = 'ag-table-search';
		input.placeholder = 'جستجو در این جدول (IP، نام کاربری، مسیر، رویداد)...';
		const countEl = document.createElement('span');
		countEl.className = 'description';
		const allRows = Array.from(tbl.tBodies[0].rows);
		countEl.textContent = `${allRows.length.toLocaleString()} مورد`;
		toolbar.appendChild(input);
		toolbar.appendChild(countEl);
		wrap.parentNode?.insertBefore(toolbar, wrap);
		input.addEventListener('input', () => {
			const q = input.value.trim().toLowerCase();
			let vis = 0;
			allRows.forEach((tr) => {
				const show = !q || (tr.textContent || '').toLowerCase().includes(q);
				tr.style.display = show ? '' : 'none';
				if (show) vis += 1;
			});
			countEl.textContent = `${vis.toLocaleString()} از ${allRows.length.toLocaleString()} مورد`;
		});
	});
})();
