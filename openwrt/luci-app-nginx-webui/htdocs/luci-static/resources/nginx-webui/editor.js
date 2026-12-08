'use strict';
'require baseclass';
'require form';
'require nginx-webui.rpc as api';

let seq = 0;
function button(label, action, style) {
	return E('button', { type: 'button', 'class': 'cbi-button ' + (style || 'cbi-button-neutral'), click: async function(ev) {
		const b = ev.currentTarget;
		if (b.disabled) return;
		b.disabled = true;
		try { await action(); } finally { b.disabled = false; }
	} }, [label]);
}
function notice(node, text, error) {
	node.className = text ? 'alert-message ' + (error ? 'warning' : 'notice') : '';
	node.textContent = text;
}
function lifetime() {
	const state = { alive: true, resume: [] };
	window.addEventListener('pagehide', () => { state.alive = false; });
	window.addEventListener('pageshow', ev => {
		if (ev.persisted) { state.alive = true; state.resume.forEach(fn => fn()); }
	});
	return state;
}
// A back/forward-cached page retains its DOM and its old permissions.
// Detach it before the snapshot, and only expose it again after a fresh
// permission check. Keep unsaved fields when the grant is unchanged.
function authorizedPage(node, role, write, life) {
	const holder = E('div', {}, [node]);
	let generation = 0;
	window.addEventListener('pagehide', () => { generation++; holder.replaceChildren(); });
	async function restore() {
		const id = generation;
		try {
			const current = await api.writable(role);
			if (!life.alive || id !== generation) return;
			if (current !== write) { location.reload(); return; }
			holder.replaceChildren(node);
		} catch (e) {
			if (life.alive && id === generation) holder.replaceChildren(
				E('p', { 'class': 'alert-message warning' }, [e.message]), button(_('Retry permission check'), restore));
		}
	}
	life.resume.push(restore);
	return holder;
}
function record(initial, writable, title) {
	const m = new form.JSONMap({ entry: Object.assign({}, initial) });
	m.config = 'nginx-webui-' + (++seq);
	m.readonly = !writable;
	const s = m.section(form.NamedSection, 'entry', 'entry', title);
	s.addremove = false;
	return {
		map: m, section: s,
		field: function(name, label, opts) {
			opts = opts || {};
			const cls = opts.flag ? form.Flag : opts.choices ? form.ListValue : form.Value;
			const o = opts.tab ? s.taboption(opts.tab, cls, name, label, opts.help) : s.option(cls, name, label, opts.help);
			o.rmempty = !!opts.optional;
			o.forcewrite = true;
			if (opts.flag) { o.enabled = 'true'; o.disabled = 'false'; o.default = 'false'; }
			if (opts.choices) for (const value of opts.choices) o.value(value);
			if (opts.depends) o.depends(opts.depends);
			if (opts.type) o.datatype = opts.type;
			if (opts.validate) o.validate = opts.validate;
			return o;
		},
		read: async function() {
			m.checkDepends();
			await m.parse();
			return m.data.get(m.config, 'entry');
		}
	};
}


function status(node, data, full) {
	const c = data.components;
	const parts = [
		[_('Service / instance'), 'nginx-webui-proxy / ' + data.instance],
		[_('Proxy'), (data.running ? _('Running') : _('Stopped')) + ' · ' + (data.enabled ? _('Enabled') : _('Disabled'))],
		[_('Master PID (procd)'), data.masterPID || '—'],
		[_('Active generation'), data.activeGeneration || '—'],
		[_('Server draft revision'), data.draftRevision + (data.pending ? ' · ' + _('Pending application') : '')]
	];
	const section = (title, rows) => E('section', { 'class': 'cbi-section' }, [
		E('h3', {}, [title]), E('table', { 'class': 'table' }, rows.map(([k,v]) =>
			E('tr', { 'class': 'tr' }, [E('th', { 'class': 'th' }, [k]), E('td', { 'class': 'td' }, [String(v)])])))
	]);
	if (!full) {
		node.replaceChildren(E('p', {}, [parts[1][1] + (data.pending ? ' · ' + _('Pending application') : '')]));
		if (data.lastError) node.append(E('p', { 'class': 'alert-message warning' }, [api.lastError(data)]));
		return;
	}
	const warnings = [];
	if (!c.nginx) warnings.push(_('Compatible Nginx is missing. Check packages for this firmware.'));
	if (!c.tls) warnings.push(_('HTTPS support is missing. Check the compatible nginx-ssl variant; do not replace a running system Nginx.'));
	if (!c.stream) warnings.push(_('Stream support is missing. Check the matching nginx-mod-stream package.'));
	if (!c.acme) warnings.push(_('ACME client is missing. Install acme-acmesh from the matching firmware feed to issue or renew certificates.'));
	if (!c.dnsHook) warnings.push(_('Private DNS helper is missing. Check the nginx-webui backend package.'));
	if (!data.schedulerRunning) warnings.push(_('Certificate scheduler unavailable. Check private storage and restart the manager before issuing or renewing.'));
	const components = [['Nginx',c.nginx], ['TLS',c.tls], ['Stream',c.stream], ['ACME',c.acme],
		[_('DNS helper'),c.dnsHook], [_('Certificate scheduler'),data.schedulerRunning]];
	node.replaceChildren(section(_('Proxy instance'),parts.slice(0,3)), section(_('Configuration revisions'),parts.slice(3)),
		section(_('Components'), components.map(([k,v]) => [k,v ? _('Available') : _('Unavailable')])));
	if (data.lastError) node.append(section(_('Last error'), [[_('Diagnostic'), api.lastError(data)]]));
	for (const warning of warnings) node.append(E('p', { 'class': 'alert-message warning' }, [warning]));
}

async function draftPage(title, build, controls) {
	const life = lifetime(), feedback = E('div', { role: 'status' }), info = E('div');
	const bar = E('fieldset', { 'class': 'cbi-page-actions' });
	const root = E('div', {}, [E('h2', {}, [title]), info]);
	const write = await api.writable('manage-proxy');
	let refreshID = 0;
	async function refresh() {
		const id = ++refreshID;
		try { const s = await api.call('status'); if (life.alive && id === refreshID) status(info, s, controls); }
		catch (e) { if (life.alive && id === refreshID) notice(info, e.message, true); }
	}
	life.resume.push(refresh);
	await refresh();
	root.appendChild(button(_('Refresh status'), refresh));
	root.appendChild(E('p', {}, [_('Listeners are local endpoints. Check firewall and DNAT rules manually; redirected traffic may not reach this device. No firewall rules are changed.') ]));
	let draft, editor;
	let savedVersion = 0;
	const revision = E('p');
	function showRevision() { revision.textContent = _('Editing draft revision') + ': ' + draft.revision; }
	try {
		draft = await api.call('getDraft');
		showRevision();
		root.appendChild(revision);
		editor = await build(draft.config, write, life);
		root.appendChild(editor.node);
		// A cross-page link describes only the saved revision that was checked.
		const q = new URLSearchParams(location.search), at = q.get('directive');
		if (editor.locate && at && q.get('revision') === String(draft.revision) && /^\d+,(-1|\d+)(,\d+){1,9}$/.test(at)) {
			const [siteIndex, pathIndex, ...rowPath] = at.split(',').map(Number);
			editor.locate({ siteIndex, pathIndex, rowPath }, _('Review this directive in the saved revision.'));
		}
	} catch (e) { notice(feedback, e.message, true); }
	function action(method, label, args, success, style) {
		if (!write) return;
		bar.appendChild(button(label, async () => {
			bar.disabled = true;
			// Do not start a second site transaction before a pending Save/Apply
			// resolves: its diagnostic may need to open the original rejected row.
			if (editor?.locate) editor.node.inert = true;
			notice(feedback, '', false);
			const sentVersion = editor?.version?.() || 0;
			try {
				const result = await api.call(method, await args());
				if (life.alive) {
					if (method === 'saveDraft') { draft.revision = result.revision; savedVersion = sentVersion; showRevision(); }
					notice(feedback, success, false);
				}
			} catch (e) {
				if (life.alive) {
					notice(feedback, e.message, true);
					const d = e.diagnostic;
					if (d && (method === 'saveDraft' || method === 'apply')) {
						const current = editor.version?.() || 0;
						if (editor.locate && current === (method === 'saveDraft' ? sentVersion : savedVersion))
							editor.locate(d, e.message);
						else if (!editor.locate || method === 'apply') {
							const q = new URLSearchParams({ revision: draft.revision, directive: [d.siteIndex, d.pathIndex, ...d.rowPath].join(',') });
							feedback.append(' ', E('a', { href: L.url('admin/services/nginx-webui/sites') + '?' + q,
								target: '_blank', rel: 'noopener' }, [_('Review this directive in the saved revision.')]));
						}
					}
					if (e.code === 'conflict') feedback.appendChild(E('p', {}, [
						_('Your input is unchanged. Compare the latest draft in a new tab and re-enter the changes you want there.'), ' ',
						E('a', { href: location.pathname, target: '_blank', rel: 'noopener' }, [_('Open latest draft')]) ]));
				}
			} finally {
				if (editor?.locate) editor.node.inert = false;
				bar.disabled = false;
				if (life.alive) refresh();
			}
		}, style));
	}
	if (editor) {
		action('saveDraft', _('Save draft'), async () => ({ revision: draft.revision, config: Object.assign({}, draft.config, await editor.read()) }), _('Draft saved. The active generation was not changed.'), 'cbi-button-save');
		action('apply', _('Apply saved revision'), () => ({ revision: draft.revision }), _('Saved revision applied.'), 'cbi-button-apply');
	}
	if (controls) {
		action('enableLast', _('Enable last confirmed configuration'), () => ({}), _('Last confirmed configuration enabled.'));
		action('stop', _('Stop proxy'), () => ({}), _('Proxy stopped.'), 'cbi-button-negative');
	}
	root.append(feedback, bar);
	return authorizedPage(root, 'manage-proxy', write, life);
}

return baseclass.extend({ button: button, notice: notice, lifetime: lifetime, record: record,
	authorizedPage: authorizedPage,
	 draftPage: draftPage, status: status });
