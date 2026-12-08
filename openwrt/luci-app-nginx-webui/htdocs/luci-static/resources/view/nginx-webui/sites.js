'use strict';
'require view';
'require dom';
'require nginx-webui.editor as editor';
'require nginx-webui.rpc as api';
'require nginx-webui.table as table';
'require nginx-webui.addresses as addresses';
'require nginx-webui.http-options as options';
'require nginx-webui.tabs as tabs';
'require nginx-webui.cert-labels as certLabels';

function blank(prefix) {
	return { prefix, scheme: 'http', backend: { host: '', port: '' } };
}
function more(label, children) {
	return E('details', {}, [E('summary', {}, [label]), ...children]);
}
function pathFields(p, write, data, validatePrefix) {
	const f = table.form(p, write),
		b = table.form(p.backend, write),
		advanced = table.form(p, write);
	if (validatePrefix) f.field('prefix', _('Path prefix'), { pattern: '/[A-Za-z0-9_.~\\/\\-]*', validate: validatePrefix });
	f.field('scheme', _('Upstream protocol'), { choices: ['http', 'https'], change: () => advanced.sync() });
	b.field('host', _('Upstream host'), addresses.upstreamField(data));
	b.field('port', _('Upstream port'), { type: 'number', min: 1, max: 65535 });
	advanced.field('verifyName', _('TLS verification name'), {
		when: () => p.scheme === 'https',
		optional: true,
		validate: v => v || !(p.backend.host.includes(':') || /^\d+(?:\.\d+){3}$/.test(p.backend.host))
			? true : _('Required for an HTTPS backend reached by IP. Use the DNS name on its trusted certificate.'),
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
		locate: params.locate,
		validate: () => {
			f.valid();
			b.valid();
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
function openSite(s, { creating, writable: write, diagnostic }, data, catalog, others) {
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
		validate: id => !others(id) || _('Site name is already in use.'),
		help: _('1–64 letters, digits, underscores or hyphens; start with a letter or digit. Example: nas-home.'),
	});
	f.field('enabled', _('Enabled'), { type: 'checkbox' });
	d.field('domains', _('Exact domains (space separated)'));
	l.field('host', _('Listen IP address'), { choices: addresses.listeners(data, s.listen.host) });
	l.field('port', _('Listen port'), { type: 'number', min: 1, max: 65535 });
	tls.field('tls', _('HTTPS listener'), {
		type: 'checkbox',
		change: () => {
			jump.sync();
			red.sync();
		},
	});
	const savedID = s.certificateId;
	const cert = tls.field('certificateId', _('Certificate'), {
		choices: [''], when: () => s.tls,
		validate: id => (catalog.rows ? catalog.rows.some(r => r.id === id && certLabels.eligible(r, 'site')) : id === savedID) ||
			_('Choose a certificate with available material.'),
	});
	const lookup = E('div', { role: 'status' }), retry = editor.button(_('Refresh certificate list'), catalog.refresh);
	const lookupBox = E('div', { class: 'cbi-value-field' }, [lookup, retry]);
	cert.node.append(lookupBox);
	function refresh() {
		cert.setChoices(certLabels.options(catalog.rows, 'site', s.certificateId));
		lookupBox.hidden = catalog.state === 'ready';
		retry.hidden = catalog.state !== 'failed';
		editor.notice(lookup, catalog.state === 'failed' ? _('Certificate list unavailable. Refresh to check the selected ID.') :
			catalog.state === 'loading' ? _('Loading certificate list…') : '', catalog.state === 'failed');
	}
	refresh();
	catalog.refreshers.add(refresh);
	const jump = table.form(aux, write);
	jump.field('redirect', _('Redirect HTTP to HTTPS'), {
		type: 'checkbox',
		when: () => s.tls,
		change: () => red.sync(),
	});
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
		toggle = table.form(aux, write),
		on = toggle.field('root', _('Enable quick root path configuration'), { type: 'checkbox', change: toggleRoot });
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
		edit: (p, { creating, diagnostic }) => {
			const prev = creating ? null : p.prefix,
				fields = pathFields(p, write, data, prefix =>
					prefix === prev || !s.paths.some(x => x.prefix === prefix) || _('Duplicate path prefix.'));
			const result = table.dialog(
				_('Path route'),
				fields.node,
				write
					? () => {
							fields.validate();
							return finalize(p);
					  }
					: null
			);
			if (diagnostic) fields.locate(diagnostic.rowPath, diagnostic.message);
			return result;
		},
	});
	function syncRoot() {
		const p = root();
		on.setValue(!!p);
		rootFields = p ? pathFields(p, write, data) : null;
		dom.content(rootBox, rootFields ? rootFields.node : E('p', {}, [_('Unmatched requests return 404.')]));
		if (p) parked = null;
	}
	function toggleRoot() {
		if (on.getValue()) s.paths.unshift(parked || blank('/'));
		else {
			parked = root();
			s.paths.splice(s.paths.indexOf(parked), 1);
		}
		syncRoot();
		pathTable.refresh();
	}
	syncRoot();
	const quick = E('div', {}, [
		f.node,
		d.node,
		l.node,
		more(_('HTTPS and site parameters'), [tls.node, jump.node, red.node, params.node]),
		E('h4', {}, [_('Root path') + ' /']),
		toggle.node,
		rootBox,
	]);
	const pages = tabs.group([
		{ name: 'quick', title: _('Quick configuration'), body: quick },
		{ name: 'paths', title: _('Path configuration'), body: pathTable.node, onActive: pathTable.refresh },
	], 'quick');
	const result = table.dialog(
		creating ? _('Add site') : _('Site name') + ': ' + s.id,
		pages.node,
		write
			? () => {
					// Path edits have already validated in their child dialog. Reveal
					// the site's fields before validating so even collapsed errors can focus.
					pages.activate('quick');
					f.valid();
					d.valid();
					l.valid();
					tls.valid();
					jump.valid();
					red.valid();
					params.read();
					if (rootFields) rootFields.validate();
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
	if (diagnostic) {
		if (diagnostic.pathIndex < 0) params.locate(diagnostic.rowPath, diagnostic.message);
		else {
			pages.activate('paths');
			pathTable.open(diagnostic.pathIndex, diagnostic);
		}
	}
	return result;
}
return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	render: function () {
		return editor.draftPage(_('Reverse proxy sites'), async (config, write, life) => {
			const data = await addresses.load(write),
				catalog = { rows: null, state: 'loading', refreshers: new Set(), refresh },
				warning = E('div', { role: 'status' });
			let serial = 0;
			function publish(state) {
				catalog.state = state;
				for (const update of catalog.refreshers) update();
			}
			async function refresh() {
				const n = ++serial,
					alive = () => life.alive && n === serial;
				publish('loading');
				try {
					const c = await api.catalogue(alive);
					if (c && alive()) {
						catalog.rows = c.rows;
						publish('ready');
						editor.notice(warning, '', false);
					}
				} catch (e) {
					if (alive()) {
						publish('failed');
						editor.notice(warning, e.message, true);
					}
				}
			}
			const sites = config.sites || [],
				streams = config.streams || [];
			let version = 0;
			const list = table.collection(sites, {
				writable: write,
				add: _('Add site'),
				changed: () => version++,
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
				version: () => version,
				locate(d, message) {
					const s = sites[d.siteIndex];
					let rows = (d.pathIndex < 0 ? s : s?.paths?.[d.pathIndex])?.extraParams;
					for (const i of d.rowPath) {
						if (!rows?.[i]) return;
						rows = rows[i].children;
					}
					list.open(d.siteIndex, { ...d, message });
				},
			};
		});
	},
});
