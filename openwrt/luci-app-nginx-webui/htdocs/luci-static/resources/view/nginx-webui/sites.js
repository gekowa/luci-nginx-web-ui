'use strict';
'require view';
'require nginx-webui.editor as editor';
'require nginx-webui.rpc as api';
'require nginx-webui.table as table';
'require nginx-webui.addresses as addresses';
'require nginx-webui.http-options as options';

function blank(prefix) {
	return { prefix, scheme: 'http', backend: { host: '', port: '' } };
}
function more(label, children) {
	return E('details', {}, [E('summary', {}, [label]), ...children]);
}
function pathFields(p, write, data, withPrefix) {
	const f = table.form(p, write),
		b = table.form(p.backend, write),
		advanced = table.form(p, write);
	if (withPrefix) f.field('prefix', _('Path prefix'), { pattern: '/[A-Za-z0-9_.~\\/\\-]*' });
	f.field('scheme', _('Upstream protocol'), { choices: ['http', 'https'], change: () => advanced.sync() });
	b.field('host', _('Upstream host'), { hints: data.upstreams });
	b.field('port', _('Upstream port'), { type: 'number', min: 1, max: 65535 });
	const verify = advanced.field('verifyName', _('TLS verification name'), {
		when: () => p.scheme === 'https',
		optional: true,
		help: _('Required for an HTTPS backend reached by IP. Use the DNS name on its trusted certificate.'),
	});
	if (p.hostMode === '$host') delete p.hostMode;
	advanced.field('hostMode', _('Host parameter'), {
		optional: true,
		choices: [['', '$host'], '$http_host', '$host:$proxy_port', '$host:$server_port'],
	});
	advanced.field('webSocket', _('WebSocket'), { type: 'checkbox' });
	const params = options.editParams(p.extraParams || (p.extraParams = []), write);
	return {
		node: E('div', {}, [f.node, b.node, more(_('Host, WebSocket and path parameters'), [advanced.node, params.node])]),
		validate: () => {
			f.valid();
			b.valid();
			const ip = p.backend.host.includes(':') || /^\d+(?:\.\d+){3}$/.test(p.backend.host);
			verify.setCustomValidity(
				p.scheme === 'https' && ip && !verify.value
					? _('Required for an HTTPS backend reached by IP. Use the DNS name on its trusted certificate.')
					: ''
			);
			advanced.valid();
			params.read();
		},
	};
}
function finalize(p) {
	p.backend.port = +p.backend.port;
	if (p.scheme !== 'https') delete p.verifyName;
	if (!p.hostMode || p.hostMode === '$host') delete p.hostMode;
	if (!p.extraParams?.length) delete p.extraParams;
	return p;
}
function openSite(s, { creating, writable: write }, data, catalog, others) {
	s.paths ||= [];
	const f = table.form(s, write),
		l = table.form(s.listen, write),
		redirect = s.redirect || { host: '', port: '' },
		aux = { domains: s.domains.join(' '), redirect: !!s.redirect };
	const d = table.form(aux, write),
		tls = table.form(s, write),
		red = table.form(redirect, write);
	f.field('id', _('Site name'), {
		pattern: '[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,63}',
		help: _('1–64 letters, digits, underscores or hyphens; start with a letter or digit. Example: nas-home.'),
	});
	f.field('enabled', _('Enabled'), { type: 'checkbox' });
	d.field('domains', _('Exact domains (space separated)'));
	l.field('host', _('Listen IP address'), { choices: addresses.listeners(data, s.listen.host) });
	l.field('port', _('Listen port'), { type: 'number', min: 1, max: 65535 });
	tls.field('tls', _('HTTPS listener'), {
		type: 'checkbox',
		change: () => {
			d.sync();
			red.sync();
		},
	});
	const cert = tls.field('certificateId', _('Certificate'), { choices: [''], when: () => s.tls });
	const refresh = () => editor.choices(cert, catalog.rows, s.certificateId);
	refresh();
	catalog.refreshers.add(refresh);
	const jump = table.form(aux, write);
	jump.field('redirect', _('Redirect HTTP to HTTPS'), {
		type: 'checkbox',
		when: () => s.tls,
		change: () => red.sync(),
	});
	tls.node.addEventListener('change', () => jump.sync());
	red.field('host', _('Redirect listen IP'), {
		choices: addresses.listeners(data, redirect.host),
		when: () => s.tls && aux.redirect,
	});
	red.field('port', _('Redirect listen port'), {
		type: 'number',
		min: 1,
		max: 65535,
		when: () => s.tls && aux.redirect,
	});
	const params = options.editParams(s.extraParams || (s.extraParams = []), write);
	let parked = null,
		rootFields = null;
	const root = () => s.paths.find((p) => p.prefix === '/'),
		rootBox = E('div'),
		on = E('input', { type: 'checkbox' });
	on.disabled = !write;
	const pathTable = table.collection(s.paths, {
		writable: write,
		add: _('Add path route'),
		create: () => blank(''),
		columns: [_('Path prefix'), _('Upstream host')],
		cells: (p) => [p.prefix, p.scheme + '://' + table.endpoint(p.backend)],
		changed: (removed) => {
			if (removed?.prefix === '/') parked = removed;
			syncRoot();
		},
		edit: (p, { creating }) => {
			const prev = creating ? null : p.prefix,
				fields = pathFields(p, write, data, true);
			return table.dialog(
				_('Path route'),
				fields.node,
				write
					? () => {
							fields.validate();
							if (p.prefix !== prev && s.paths.some((x) => x.prefix === p.prefix))
								throw Error(_('Duplicate path prefix.'));
							return finalize(p);
					  }
					: null
			);
		},
	});
	function syncRoot() {
		const p = root();
		on.checked = !!p;
		rootFields = p ? pathFields(p, write, data, false) : null;
		rootBox.replaceChildren(rootFields ? rootFields.node : E('p', {}, [_('Unmatched requests return 404.')]));
		if (p) parked = null;
	}
	on.onchange = () => {
		if (on.checked) s.paths.unshift(parked || blank('/'));
		else {
			parked = root();
			s.paths.splice(s.paths.indexOf(parked), 1);
		}
		syncRoot();
		pathTable.refresh();
	};
	syncRoot();
	const quick = E('div', {}, [
		f.node,
		d.node,
		l.node,
		more(_('HTTPS and site parameters'), [tls.node, jump.node, red.node, params.node]),
		E('h4', {}, [_('Root path') + ' /']),
		E('label', {}, [on, ' ', _('Enable quick root path configuration')]),
		rootBox,
	]);
	const ptab = pathTable.node;
	const nav = E('ul', { class: 'cbi-tabmenu', role: 'tablist' });
	function switchTab(n) {
		quick.hidden = n !== 0;
		ptab.hidden = n !== 1;
		[...nav.children].forEach((li, i) => {
			li.className = i === n ? 'cbi-tab' : 'cbi-tab-disabled';
			li.firstChild.setAttribute('aria-selected', String(i === n));
		});
		if (n === 1) pathTable.refresh();
	}
	[_('Quick configuration'), _('Path configuration')].forEach((label, i) =>
		nav.append(
			E('li', {}, [
				E('button', { type: 'button', role: 'tab', class: 'cbi-button', click: () => switchTab(i) }, [label]),
			])
		)
	);
	switchTab(0);
	return table.dialog(
		creating ? _('Add site') : _('Site name') + ': ' + s.id,
		E('div', {}, [nav, quick, ptab]),
		write
			? () => {
					switchTab(0);
					f.valid();
					d.valid();
					l.valid();
					tls.valid();
					jump.valid();
					red.valid();
					params.read();
					if (rootFields) rootFields.validate();
					if (others(s.id)) throw Error(_('Site name is already in use.'));
					s.domains = aux.domains.trim().split(/\s+/);
					s.listen.port = +s.listen.port;
					s.paths.forEach(finalize);
					if (!s.tls) delete s.certificateId;
					s.redirect = s.tls && aux.redirect ? { host: redirect.host, port: +redirect.port } : null;
					if (!s.extraParams.length) delete s.extraParams;
					return s;
			  }
			: null,
		null,
		() => catalog.refreshers.delete(refresh)
	);
}
return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	render: function () {
		return editor.draftPage(_('Reverse proxy sites'), async (config, write, life) => {
			const data = await addresses.load(write),
				catalog = { rows: [], refreshers: new Set() },
				warning = E('div', { role: 'status' });
			let serial = 0;
			async function refresh() {
				const n = ++serial,
					alive = () => life.alive && n === serial;
				try {
					const c = await api.catalogue(alive);
					if (c && alive()) {
						catalog.rows = c.rows;
						catalog.refreshers.forEach((fn) => fn());
						editor.notice(warning, '', false);
					}
				} catch (e) {
					if (alive()) editor.notice(warning, e.message, true);
				}
			}
			const sites = config.sites || [],
				streams = config.streams || [];
			const list = table.collection(sites, {
				writable: write,
				add: _('Add site'),
				columns: [
					_('Site name'),
					_('Exact domains (space separated)'),
					_('Local endpoint'),
					_('State'),
					_('Path routes'),
				],
				cells: (s) => [
					s.id,
					s.domains.join(', '),
					table.endpoint(s.listen),
					s.enabled ? _('Enabled') : _('Disabled'),
					String(s.paths?.length || 0),
				],
				create: () => ({ id: '', enabled: false, domains: [], listen: {}, paths: [blank('/')] }),
				edit: (s, ctx) => {
					const original = ctx.creating ? null : s.id;
					return openSite(
						s,
						ctx,
						data,
						catalog,
						(id) => streams.some((x) => x.id === id) || (id !== original && sites.some((x) => x.id === id))
					);
				},
			});
			refresh();
			life.resume.push(refresh);
			return {
				node: E('div', {}, [
					addresses.warning(data, write),
					editor.button(_('Refresh certificate list'), refresh),
					warning,
					list.node,
				]),
				read: () => ({ sites: list.read() }),
			};
		});
	},
});
