'use strict';
'require view';
'require nginx-webui.rpc as api';
'require nginx-webui.editor as editor';
'require nginx-webui.table as table';

const secure = _('Enter DNS tokens or PEM private keys only over trusted HTTPS or a loopback SSH tunnel. See the OpenWrt guide in the README.');
const actionNames = { issue: _('Retry issuance'), renew: _('Renew now'), deploy: _('Retry deployment of held material') };
function line(title, value) { return E('p', {}, [E('strong', {}, [title + ': ']), String(value)]); }
function input(type) { return E('input', { type: type, 'class': 'cbi-input-text', autocomplete: 'off', spellcheck: 'false' }); }
function field(label, widget) { return E('div', { 'class': 'cbi-value' }, [E('label', { 'class': 'cbi-value-title', for: widget.id || (widget.id = 'nw-' + (++field.id)) }, [label]), E('div', { 'class': 'cbi-value-field' }, [widget])]); }
field.id = 0;
function select(entries) { return E('select', { 'class': 'cbi-input-select' }, entries.map(p => E('option', { value: p[0] }, [p[1]]))); }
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
		const target = select([['', _('New certificate ID')]]);
		const targetWarning = E('div', { role: 'status' });
		const missingTarget = _('This replacement target is no longer available. Choose an existing certificate or explicitly choose a new ID.');
		const importGate = E('fieldset');
		let staleTarget = false;
		function showTargetState() {
			importGate.disabled = staleTarget;
			editor.notice(targetWarning, staleTarget ? missingTarget : '', staleTarget);
		}
		target.addEventListener('change', () => { staleTarget = false; showTargetState(); });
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
				reset();
			});
		}
		function formAction(title, form, reset) {
			forms.append(table.opener(title, () => openForm(title, form, reset)));
		}
		function certificateRow(r) {
			const names = r.material?.names || r.policy?.domains || [];
			const preview = names.slice(0, 2).join(', ') + (names.length > 2 ? ' (+' + (names.length - 2) + ')' : '');
			const details = table.opener(_('Details'), () => {
				detail = { id: r.id, content: E('div', {}, [rowNode(r)]) };
				return openForm(r.id, detail.content, () => { detail = null; });
			});
			return table.row([r.id, preview, r.material?.notAfter || '—',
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
     const alive=()=>life.alive && active===modalNotice && target.value===args.id;
     const catalog=await api.catalogue(alive);if(!alive()||!catalog)return;
     const row=catalog.rows.find(r=>r.id===args.id && production(r));
     if(!row||staleTarget){staleTarget=true;showTargetState();notify(missingTarget,true);return;}
     const warning=row.policy?_('Importing PEM removes this ACME policy and its automatic renewal as soon as the material is staged, even if deployment fails. Continue?'):_('Replace material for this certificate?');
     if(!window.confirm(warning+' '+row.id))return;
    }
				const r = await api.call(name, args);
				if (!life.alive) return;
				if (after) after();
				notify(r.jobID ? _('Job accepted') + ': ' + r.jobID : _('Operation confirmed') + (r.id ? ': ' + r.id : ''), false);
			} catch (e) {
				if (life.alive) {
					if (name === 'importCert' && args.id && e.code === 'not-found') {
						staleTarget = true;
						showTargetState();
					}
					notify(staleTarget && name === 'importCert' ? missingTarget : e.message, true);
				}
			}
			finally { busy = false; if (life.alive) refresh(); }
		}
		function rowNode(row) {
			const m = row.material, p = row.policy, nodes = [];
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
				if (window.confirm(_('Remove this certificate and its policy?') + ' ' + row.id)) return mutate('removeCert', { id: row.id });
			}, 'cbi-button-remove'));
   nodes.push(E('a',{href:L.url('admin/services/nginx-webui/logs')+'?certificate='+encodeURIComponent(row.id)},[_('View renewal log')]));
			return block(null, nodes);
		}
  function production(r){return (r.unavailable||r.policy?.environment||r.material?.environment)==='production';}
		async function refresh() {
			clearTimeout(timer);
			const id = ++epoch, alive = () => life.alive && id === epoch;
			api.call('status').then(s => { if (alive()) editor.status(info, s); }, e => { if (alive()) editor.notice(info, e.message, true); });
			try {
				const catalog = await api.catalogue(alive);
				if (!catalog || !alive()) return;
    const nodes = [table.table([_('Certificate ID'),_('Certificate names'),_('Valid until'),_('Automatic renewal'),_('Last job'),_('Referenced by sites'),_('Actions')],catalog.rows.map(certificateRow))];
    if (!catalog.rows.length) nodes.push(E('p',{},[_('No certificates or active policies.')]));
    if(detail){const row=catalog.rows.find(x=>x.id===detail.id);detail.content.replaceChildren(row?rowNode(row):E('p',{},[_('Not in current list')]))}
				for (const ref of catalog.cleanup) {
					const job = await api.call('getJob', { jobID: ref.jobID });
					if (!alive()) return;
					nodes.push(block(_('Archived cleanup warning') + ' · ' + ref.id, [jobView(job)]));
				}
				list.replaceChildren(...nodes);
				// A managed ID without material may also be a valid import target. Do not
				// change a pending replacement into an anonymous import during refresh.
				const current = target.value;
				const targets = catalog.rows.filter(production);
				target.replaceChildren(E('option', { value: '' }, [_('New certificate ID')]), ...targets.map(r =>
					E('option', { value: r.id }, [r.id])));
				if (current && !targets.some(r => r.id === current)) {
					staleTarget = true;
					target.appendChild(E('option', { value: current, disabled: '' }, [current + ' · ' + _('Not in current list')]));
				}
				target.value = current;
				showTargetState();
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
		if (write) {
			const provider = select([['tencent', _('Tencent Cloud API 3.0')], ['dnspod', _('Legacy DNSPod token')]]), email = input('email'), terms = input('checkbox');
			const a = input('password'), b = input('password'), pair = E('div');
			function providerChanged() {
				a.value = b.value = '';
				pair.replaceChildren(field(provider.value === 'dnspod' ? _('Token ID') : _('SecretId'), a), field(provider.value === 'dnspod' ? _('Token Key') : _('SecretKey'), b));
			}
			providerChanged(); provider.addEventListener('change', providerChanged);
			const credentials = block(null, [field(_('Provider'), provider), field(_('Contact email'), email),
				field(_('I accept the Let’s Encrypt subscriber agreement'), terms), E('p', {}, [secure]), pair]);
			credentials.append(editor.button(_('Save credentials'), async () => {
				if (!terms.checked || !email.value || !email.checkValidity() || !a.value || !b.value) { notify(_('Enter both credential fields, a valid email, and accept the terms.'), true); return; }
				const args = { provider: provider.value, email: email.value, terms: true };
				if (provider.value === 'dnspod') { args.tokenId = a.value; args.tokenKey = b.value; }
				else { args.secretId = a.value; args.secretKey = b.value; }
				credentials.disabled = true;
				try { await mutate('setCredentials', args, () => { a.value = b.value = ''; }); } finally { credentials.disabled = false; }
			}), editor.button(_('Remove stored credentials'), () => {
				if (window.confirm(_('Remove the stored DNS credentials?'))) return mutate('setCredentials', { remove: true });
			}, 'cbi-button-remove'));
   formAction(_('Write-only DNS credentials'),credentials,()=>{a.value=b.value=email.value='';terms.checked=false;});
		}
		if (write) {
			const domains = input('text'), environment = select([['staging', _('Staging CA')], ['production', _('Production CA')]]), auto = input('checkbox');
   formAction(_('Request certificate'),block(null, [E('p', {}, [_('DNS-01 · RSA 2048. Renewal retains RSA. Staging certificates are not publicly trusted.')]),
				field(_('Domains, including wildcards (space separated)'), domains), field(_('CA environment'), environment), field(_('Automatic renewal'), auto),
    editor.button(_('Start issuance'), () => mutate('requestCert', { action: 'issue', domains: domains.value.trim().split(/\s+/), environment: environment.value, autoRenew: auto.checked }))]),()=>{domains.value='';auto.checked=false;environment.value='staging';});
		}
		if (write) {
			const pem = () => E('textarea', { rows: 4, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'class': 'cbi-input-textarea' });
			const chain = pem(), key = pem();
			const box = block(null, [field(_('Production certificate to replace'), target), targetWarning, field(_('Full certificate chain (PEM)'), chain), E('p', {}, [secure]), field(_('Private key (PEM)'), key)]);
			const importButton = editor.button(_('Import PEM'), async () => {
				if (staleTarget) { showTargetState(); return; }
				if (!key.value || !chain.value) { notify(_('Both the full chain and private key are required.'), true); return; }
				box.disabled = true;
				try { await mutate('importCert', { id: target.value || undefined, chainPEM: chain.value, keyPEM: key.value }, () => { chain.value = key.value = ''; }); }
				finally { box.disabled = false; }
			});
			importGate.appendChild(importButton);
			box.appendChild(importGate);
   formAction(_('Import or replace certificate'),box,()=>{chain.value=key.value='';target.value='';staleTarget=false;showTargetState();});
		}
		refresh();
		const page = E('div', {}, [E('h2', {}, [_('Certificates')]), E('p', {}, [_('Certificate actions never save or apply the proxy draft. You can leave this page while a job runs.')]),
			info, message, editor.button(_('Refresh certificate list'), refresh), readError, list, forms]);
		return editor.authorizedPage(page, 'manage-certificates', write, life);
	}
});
