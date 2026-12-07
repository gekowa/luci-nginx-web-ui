'use strict';
'require view';
'require dom';
'require ui';
'require nginx-webui.rpc as api';
'require nginx-webui.editor as editor';
'require nginx-webui.table as table';
'require nginx-webui.cert-labels as certLabels';

const secure = _('Enter DNS tokens or PEM private keys only over trusted HTTPS or a loopback SSH tunnel. See the OpenWrt guide in the README.');
const actionNames = { issue: _('Retry issuance'), renew: _('Renew now'), deploy: _('Retry deployment of held material') };
function line(title, value) { return E('p', {}, [E('strong', {}, [title + ': ']), String(value)]); }
// Write-only values live in the widget, not in a form model or the proxy draft.
let seq = 0;
function textField(label, type) {
	const opts = { id: 'nw-cert-' + ++seq, password: type === 'password', rows: 4, monospace: true };
	const widget = type === 'pem' ? new ui.Textarea('', opts) : new ui.Textfield('', opts);
	const frame = widget.render(), input = frame.querySelector('input,textarea');
	if (type === 'email') input.type = 'email';
	input.autocomplete = opts.password ? 'new-password' : 'off';
	input.spellcheck = false;
	input.setAttribute('autocapitalize', 'off');
	return {
		node: E('div', { class: 'cbi-value' }, [E('label', { class: 'cbi-value-title', for: input.id }, [label]),
			E('div', { class: 'cbi-value-field' }, [frame])]),
		read: () => widget.getValue(),
		clear: () => { widget.setValue(''); if (opts.password) input.type = 'password'; },
		valid: () => input.checkValidity(),
	};
}
function identity(row) {
	const title = certLabels.title(row);
	return title === row.id ? row.id : title + ' · ' + row.id;
}
function block(title, children) { return E('fieldset', { 'class': 'cbi-section' }, title ? [E('h3', {}, [title]), ...children] : children); }
function jobView(job) {
	const list = [line(_('Job / action / phase'), [job.jobID, job.action, job.phase].join(' / '))];
	if (job.version) list.push(line(_('Job version'), job.version));
	if (job.diagnostic) list.push(line(_('Worker diagnostic'), job.diagnostic));
	if (job.nextAttempt) list.push(line(_('Next attempt'), job.nextAttempt));
	if (job.pendingTXT && job.pendingTXT.length) list.push(E('p', { 'class': 'alert-message warning' }, [
		_('TXT cleanup unconfirmed. Check these record names manually; do not delete unrelated TXT values:'), ' ', job.pendingTXT.join(', ')]));
	return E('div', {}, list);
}

return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	render: async function() {
		const life = editor.lifetime(), write = await api.writable('manage-certificates');
		const list = E('div'), info = E('div'), message = E('div', { role: 'status' }), readError = E('div', { role: 'status' });
		let target, targetWarning, importGate, staleTarget = false, rows = [];
		const missingTarget = _('This replacement target is no longer available. Choose an existing certificate or explicitly choose a new ID.');
		function showTargetState() {
			importGate.disabled = staleTarget;
			editor.notice(targetWarning, staleTarget ? missingTarget : '', staleTarget);
		}
		const forms = E('div');
		let modalNotice = null, detail = null;
		function notify(text, error) {
			editor.notice(message, text, error);
			if (modalNotice) editor.notice(modalNotice, text, error);
		}
		function openForm(title, form, reset) {
			modalNotice = E('div', { role: 'status' });
			return table.dialog(title, E('div', {}, [form, modalNotice]), null, null, () => {
				modalNotice = null;
				if (reset) reset();
			});
		}
		function formAction(title, open) {
			forms.append(table.opener(title, () => open(title)));
		}
		function certificateRow(r, label) {
			const details = table.opener(_('Details'), () => {
				detail = { id: r.id, title: E('span', {}, [label]), content: E('div', {}, [rowNode(r)]) };
				return openForm(detail.title, detail.content, () => { detail = null; });
			});
			return table.row([label, r.material?.notAfter || '—',
				r.policy ? (r.policy.autoRenew ? _('Enabled') : _('Disabled')) : '—',
				r.unavailable ? _('Published certificate material is unavailable.') : r.job?.phase || '—',
				String(r.sites?.length || 0), details]);
		}
		let epoch = 0, timer, busy = false;
		async function mutate(name, args, after) {
			if (busy) { notify(_('Another operation is in progress.'), true); return; }
			busy = true;
			editor.notice(message, '', false);
   const active=modalNotice;
			try {
    if(!await api.writable('manage-certificates')||!life.alive){if(life.alive)location.reload();return;}
    if(active!==modalNotice)return;
    if(name==='importCert' && args.id){
     const alive=()=>life.alive && active===modalNotice && target.getValue()===args.id;
     const catalog=await api.catalogue(alive);if(!alive()||!catalog)return;
     const row=catalog.rows.find(r=>r.id===args.id && certLabels.eligible(r, 'replace'));
     if(!row||staleTarget){staleTarget=true;showTargetState();notify(missingTarget,true);return;}
     const warning=row.policy?_('Importing PEM removes this ACME policy and its automatic renewal as soon as the material is staged, even if deployment fails. Continue?'):_('Replace material for this certificate?');
     if(!window.confirm(warning+' '+identity(row)))return;
    }
				const r = await api.call(name, args);
				if (!life.alive) return;
				if (after) after();
				notify(r.jobID ? _('Job accepted') + ': ' + r.jobID : _('Operation confirmed') + (r.id ? ': ' + r.id : ''), false);
			} catch (e) {
				if (life.alive) {
					if (name === 'importCert' && args.id && e.code === 'not-found' && active === modalNotice && target?.getValue() === args.id) {
						staleTarget = true;
						showTargetState();
					}
					notify(staleTarget && name === 'importCert' ? missingTarget : e.message, true);
				}
			}
			finally { busy = false; if (life.alive) refresh(); }
		}
		function rowNode(row) {
			const m = row.material, p = row.policy, nodes = [line(_('Certificate ID'), row.id)];
			if (m) nodes.push(line(_('Material (not proof of live deployment)'), [m.source, m.environment, m.version].join(' / ')),
				line(_('Certificate names'), (m.names || []).join(', ')), line(_('Valid from'), m.notBefore), line(_('Valid until'), m.notAfter), line(_('SHA-256 fingerprint'), m.fingerprint));
			else if (row.unavailable) nodes.push(E('p', { 'class': 'alert-message warning' }, [
				_('Published certificate material is unavailable.'), ' ', row.unavailable]));
			else nodes.push(E('p', {}, [_('No verified material yet.')]));
			nodes.push(line(_('Referenced by sites'), (row.sites || []).join(', ') || '—'));
			if (p) nodes.push(line(_('ACME order'), p.environment + ' · ' + p.domains.join(', ')), line(_('Automatic renewal'), p.autoRenew ? _('Enabled') : _('Disabled')));
			if (row.job) nodes.push(jobView(row.job));
			if (row.automaticRetryAt) nodes.push(line(_('Earliest automatic retry'), row.automaticRetryAt));
			if (write) for (const action of row.actions || []) {
				if (actionNames[action]) nodes.push(editor.button(actionNames[action], () => mutate('requestCert', { action: action, id: row.id })));
			}
			if (p && write) nodes.push(editor.button(p.autoRenew ? _('Disable automatic renewal') : _('Enable automatic renewal'), () => mutate('setRenewal', { id: row.id, enabled: !p.autoRenew })));
			if (write) nodes.push(editor.button(_('Remove certificate'), () => {
				if (window.confirm(_('Remove this certificate and its policy?') + ' ' + identity(row))) return mutate('removeCert', { id: row.id });
			}, 'cbi-button-remove'));
   nodes.push(E('a',{href:L.url('admin/services/nginx-webui/logs')+'?certificate='+encodeURIComponent(row.id)},[_('View renewal log')]));
			return block(null, nodes);
		}
		async function refresh() {
			clearTimeout(timer);
			const id = ++epoch, alive = () => life.alive && id === epoch;
			api.call('status').then(s => { if (alive()) editor.status(info, s); }, e => { if (alive()) editor.notice(info, e.message, true); });
			try {
				const catalog = await api.catalogue(alive);
				if (!catalog || !alive()) return;
				const names = certLabels.labels(catalog.rows);
				const nodes = [table.table([_('Certificate names'),_('Valid until'),_('Automatic renewal'),_('Last job'),_('Referenced by sites'),_('Actions')],
					catalog.rows.map(r => certificateRow(r, names.get(r.id))))];
    if (!catalog.rows.length) nodes.push(E('p',{},[_('No certificates or active policies.')]));
				if (detail) {
					const row = catalog.rows.find(x => x.id === detail.id);
					detail.title.textContent = names.get(detail.id) || detail.id;
					detail.content.replaceChildren(row ? rowNode(row) : E('p', {}, [_('Not in current list')]));
				}
				for (const ref of catalog.cleanup) {
					const job = await api.call('getJob', { jobID: ref.jobID });
					if (!alive()) return;
					nodes.push(block(_('Archived cleanup warning') + ' · ' + ref.id, [jobView(job)]));
				}
				list.replaceChildren(...nodes);
				// A managed ID without material may also be a valid import target. Do not
				// change a pending replacement into an anonymous import during refresh.
				rows = catalog.rows;
				if (target) {
					const current = target.getValue();
					target.setChoices(certLabels.options(rows, 'replace', current));
					if (current && !rows.some(r => r.id === current && certLabels.eligible(r, 'replace'))) staleTarget = true;
					showTargetState();
				}
				editor.notice(readError, '', false);
				const active = catalog.rows.filter(r => r.job && ['queued', 'issuing', 'pending-deployment'].includes(r.job.phase));
				// A held download is retried on the same job. Automatic renewal of
				// an existing certificate can instead create a NEW job. Read the
				// catalogue at the retry time rather than watching a terminal ID.
				let retryAt = Infinity;
				for (const r of catalog.rows) {
					if (r.automaticRetryAt) retryAt = Math.min(retryAt, Date.parse(r.automaticRetryAt));
				}
				if (active.length || Number.isFinite(retryAt)) {
					function schedule() {
						const wait = retryAt - Date.now();
						timer = setTimeout(poll, Math.min(2147483647, active.length ? 5000 : Infinity, wait > 0 ? wait : 15000));
					}
					async function poll() {
						try {
							if (Date.now() >= retryAt) { if (alive()) await refresh(); return; }
							for (const r of active) {
								if (!alive()) return;
								const job = await api.call('getJob', { jobID: r.job.jobID });
								if (!alive()) return;
								if (JSON.stringify(job) !== JSON.stringify(r.job)) { await refresh(); return; }
							}
							if (alive()) schedule();
						} catch (e) { if (alive()) editor.notice(readError, e.message, true); }
					}
					schedule();
				}
			} catch (e) { if (alive()) editor.notice(readError, e.message, true); }
		}
		life.resume.push(refresh);
		// Closing a LuCI modal unregisters its widgets. Build a fresh form on
		// each open instead of reattaching controls with discarded bindings.
		if (write) formAction(_('Write-only DNS credentials'), title => {
			const providerFields = table.form({ provider: 'tencent' }, true), consent = table.form({}, true);
			const email = textField(_('Contact email'), 'email'), pair = E('div');
			let a, b;
			const provider = providerFields.field('provider', _('Provider'), {
				choices: [['tencent', _('Tencent Cloud API 3.0')], ['dnspod', _('Legacy DNSPod token')]], change: providerChanged,
			});
			const terms = consent.field('terms', _('I accept the Let’s Encrypt subscriber agreement'), { type: 'checkbox' });
			function providerChanged() {
				if (a) { a.clear(); b.clear(); }
				const legacy = provider.getValue() === 'dnspod';
				a = textField(legacy ? _('Token ID') : _('SecretId'), 'password');
				b = textField(legacy ? _('Token Key') : _('SecretKey'), 'password');
				dom.content(pair, [a.node, b.node]);
			}
			providerChanged();
			const credentials = block(null, [providerFields.node, email.node, consent.node, E('p', {}, [secure]), pair]);
			credentials.append(editor.button(_('Save credentials'), async () => {
				if (!terms.getValue() || !email.read() || !email.valid() || !a.read() || !b.read()) { notify(_('Enter both credential fields, a valid email, and accept the terms.'), true); return; }
				const args = { provider: provider.getValue(), email: email.read(), terms: true };
				if (args.provider === 'dnspod') { args.tokenId = a.read(); args.tokenKey = b.read(); }
				else { args.secretId = a.read(); args.secretKey = b.read(); }
				credentials.disabled = true;
				try { await mutate('setCredentials', args, () => { a.clear(); b.clear(); }); } finally { credentials.disabled = false; }
			}), editor.button(_('Remove stored credentials'), () => {
				if (window.confirm(_('Remove the stored DNS credentials?'))) return mutate('setCredentials', { remove: true });
			}, 'cbi-button-remove'));
			return openForm(title, credentials, () => { email.clear(); a.clear(); b.clear(); });
		});
		if (write) formAction(_('Request certificate'), title => {
			const fields = table.form({ environment: 'staging' }, true);
			const domains = fields.field('domains', _('Domains, including wildcards (space separated)'));
			const environment = fields.field('environment', _('CA environment'), { choices: [['staging', _('Staging CA')], ['production', _('Production CA')]] });
			const auto = fields.field('autoRenew', _('Automatic renewal'), { type: 'checkbox' });
			return openForm(title, block(null, [E('p', {}, [_('DNS-01 · RSA 2048. Renewal retains RSA. Staging certificates are not publicly trusted.')]), fields.node,
				editor.button(_('Start issuance'), () => mutate('requestCert', { action: 'issue', domains: domains.getValue().trim().split(/\s+/), environment: environment.getValue(), autoRenew: auto.getValue() }))]));
		});
		if (write) formAction(_('Import or replace certificate'), title => {
			targetWarning = E('div', { role: 'status' });
			importGate = E('fieldset');
			const fields = table.form({}, true);
			target = fields.field('id', _('Production certificate to replace'), {
				optional: true, choices: certLabels.options(rows, 'replace'), change: () => {
					const id = target.getValue();
					staleTarget = !!id && !rows.some(r => r.id === id && certLabels.eligible(r, 'replace'));
					showTargetState();
				},
			});
			const chain = textField(_('Full certificate chain (PEM)'), 'pem'), key = textField(_('Private key (PEM)'), 'pem');
			const box = block(null, [fields.node, targetWarning, chain.node, E('p', {}, [secure]), key.node]);
			const importButton = editor.button(_('Import PEM'), async () => {
				if (staleTarget) { showTargetState(); return; }
				if (!key.read() || !chain.read()) { notify(_('Both the full chain and private key are required.'), true); return; }
				box.disabled = true;
				try { await mutate('importCert', { id: target.getValue() || undefined, chainPEM: chain.read(), keyPEM: key.read() }, () => { chain.clear(); key.clear(); }); }
				finally { box.disabled = false; }
			});
			importGate.appendChild(importButton);
			box.appendChild(importGate);
			return openForm(title, box, () => {
				chain.clear(); key.clear(); target = targetWarning = importGate = null; staleTarget = false;
			});
		});
		refresh();
		const page = E('div', {}, [E('h2', {}, [_('Certificates')]), E('p', {}, [_('Certificate actions never save or apply the proxy draft. You can leave this page while a job runs.')]),
			info, message, editor.button(_('Refresh certificate list'), refresh), readError, list, forms]);
		return editor.authorizedPage(page, 'manage-certificates', write, life);
	}
});
