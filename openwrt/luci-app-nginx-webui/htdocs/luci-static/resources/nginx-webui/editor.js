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

async function collection(items, create, label, writable) {
	const root = E('div'), list = E('div'), editors = [];
	root.appendChild(list);
	async function add(item) {
		const child = await create(item), box = E('div', { 'class': 'cbi-section' }, [child.node]);
		editors.push(child);
		if (writable) box.appendChild(button(_('Remove from draft'), () => {
			editors.splice(editors.indexOf(child), 1);
			box.remove();
		}, 'cbi-button-remove'));
		list.appendChild(box);
	}
	for (const item of items || []) await add(item);
	if (writable) root.appendChild(button(label, () => add(null), 'cbi-button-add'));
	return { node: root, read: () => Promise.all(editors.map(x => x.read())) };
}

function status(node, data) {
	const c = data.components;
	const parts = [
		[_('Service / instance'), 'nginx-webui-proxy / ' + data.instance],
		[_('Proxy'), (data.running ? _('Running') : _('Stopped')) + ' · ' + (data.enabled ? _('Enabled') : _('Disabled'))],
		[_('Master PID (procd)'), data.masterPID || '—'],
		[_('Active generation'), data.activeGeneration || '—'],
		[_('Server draft revision'), data.draftRevision + (data.pending ? ' · ' + _('Pending application') : '')]
	];
	if (data.lastError) parts.push([_('Last error'), data.lastError]);
	const warnings = [];
	if (!c.nginx) warnings.push(_('Compatible Nginx is missing. Check packages for this firmware.'));
	if (!c.tls) warnings.push(_('HTTPS support is missing. Check the compatible nginx-ssl variant; do not replace a running system Nginx.'));
	if (!c.stream) warnings.push(_('Stream support is missing. Check the matching nginx-mod-stream package.'));
	if (!c.acme) warnings.push(_('ACME client is missing. Install acme-acmesh from the matching firmware feed to issue or renew certificates.'));
	if (!c.dnsHook) warnings.push(_('Private DNS helper is missing. Check the nginx-webui backend package.'));
	if (!data.schedulerRunning) warnings.push(_('Certificate scheduler unavailable. Check private storage and restart the manager before issuing or renewing.'));
	node.replaceChildren(E('dl', {}, parts.flatMap(p => [E('dt', {}, [p[0]]), E('dd', {}, [p[1]])])), ...warnings.map(w => E('p', { 'class': 'alert-message warning' }, [w])));
}

async function draftPage(title, build, controls) {
	const life = lifetime(), feedback = E('div', { role: 'status' }), info = E('div');
	const bar = E('fieldset', { 'class': 'cbi-page-actions' });
	const root = E('div', {}, [E('h2', {}, [title]), info]);
	const write = await api.writable('manage-proxy');
	let refreshID = 0;
	async function refresh() {
		const id = ++refreshID;
		try { const s = await api.call('status'); if (life.alive && id === refreshID) status(info, s); }
		catch (e) { if (life.alive && id === refreshID) notice(info, e.message, true); }
	}
	life.resume.push(refresh);
	await refresh();
	root.appendChild(button(_('Refresh status'), refresh));
	root.appendChild(E('p', {}, [_('Listeners are local endpoints. Check firewall and DNAT rules manually; redirected traffic may not reach this device. No firewall rules are changed.') ]));
	let draft, editor;
	const revision = E('p');
	function showRevision() { revision.textContent = _('Editing draft revision') + ': ' + draft.revision; }
	try {
		draft = await api.call('getDraft');
		showRevision();
		root.appendChild(revision);
		editor = await build(draft.config, write, life);
		root.appendChild(editor.node);
	} catch (e) { notice(feedback, e.message, true); }
	function action(method, label, args, success, style) {
		if (!write) return;
		bar.appendChild(button(label, async () => {
			bar.disabled = true;
			notice(feedback, '', false);
			try {
				const result = await api.call(method, await args());
				if (life.alive) {
					if (method === 'saveDraft') { draft.revision = result.revision; showRevision(); }
					notice(feedback, success, false);
				}
			} catch (e) {
				if (life.alive) {
					notice(feedback, e.message, true);
					if (e.code === 'conflict') feedback.appendChild(E('p', {}, [
						_('Your input is unchanged. Compare the latest draft in a new tab and re-enter the changes you want there.'), ' ',
						E('a', { href: location.pathname, target: '_blank', rel: 'noopener' }, [_('Open latest draft')]) ]));
				}
			} finally {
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

function choices(select, rows, selected) {
	const ids = rows.filter(r => r.material).map(r => r.id);
	const nodes = [E('option', { value: '' }, [_('-- Please choose --')])];
	for (const id of ids) nodes.push(E('option', { value: id }, [id]));
	if (selected && !ids.includes(selected)) nodes.push(E('option', { value: selected }, [selected + ' · ' + _('Not in current list')]));
	select.replaceChildren(...nodes);
	select.value = selected || '';
}

return baseclass.extend({ button: button, notice: notice, lifetime: lifetime, record: record,
	authorizedPage: authorizedPage,
	collection: collection, draftPage: draftPage, choices: choices, status: status });
