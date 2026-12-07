'use strict';
'require view';
'require nginx-webui.editor as editor';
'require nginx-webui.rpc as api';

async function pathRule(p, write) {
	p = p || { prefix: '/', scheme: 'http', backend: {} };
	const r = editor.record({ prefix: p.prefix, scheme: p.scheme, backendHost: p.backend.host, backendPort: p.backend.port,
		verifyName: p.verifyName, webSocket: !!p.webSocket }, write, _('Path route'));
	r.field('prefix', _('Path prefix'), { help: _('Longest prefix wins. Use / for an explicit fallback.') });
	r.field('scheme', _('Backend protocol'), { choices: ['http', 'https'] });
	r.field('backendHost', _('Backend host'), { type: 'host' });
	r.field('backendPort', _('Backend port'), { type: 'port' });
	r.field('verifyName', _('TLS verification name'), { optional: true, depends: { scheme: 'https' }, help: _('Required for an HTTPS backend reached by IP. Use the DNS name on its trusted certificate.') });
	r.field('webSocket', _('WebSocket'), { flag: true });
	return { node: await r.map.render(), read: async () => {
		const v = await r.read();
		return { prefix: v.prefix, scheme: v.scheme, backend: { host: v.backendHost, port: +v.backendPort },
			verifyName: v.scheme === 'https' ? v.verifyName || '' : '', webSocket: v.webSocket === 'true' };
	} };
}

async function site(item, write, catalog) {
	item = item || { listen: {}, domains: [], paths: [] };
	const redir = item.redirect || {};
	const r = editor.record({ id: item.id, enabled: !!item.enabled, domains: item.domains.join(' '),
		listenHost: item.listen.host, listenPort: item.listen.port, tls: !!item.tls, certificateId: item.certificateId || '',
		redirect: !!item.redirect, redirectHost: redir.host, redirectPort: redir.port }, write, _('Site'));
	r.field('id', _('Site ID'));
	r.field('enabled', _('Enabled'), { flag: true });
	r.field('domains', _('Exact domains (space separated)'));
	r.field('listenHost', _('Listen IP address'), { type: 'ipaddr("nomask")' });
	r.field('listenPort', _('Listen port'), { type: 'port' });
	r.field('tls', _('HTTPS listener'), { flag: true });
	r.field('certificateId', _('Certificate'), { choices: item.certificateId ? ['', item.certificateId] : [''], depends: { tls: 'true' } });
	r.field('redirect', _('Redirect HTTP to HTTPS'), { flag: true, depends: { tls: 'true' } });
	r.field('redirectHost', _('Redirect listen IP'), { type: 'ipaddr("nomask")', depends: { tls: 'true', redirect: 'true' } });
	r.field('redirectPort', _('Redirect listen port'), { type: 'port', depends: { tls: 'true', redirect: 'true' } });
	const map = await r.map.render(), select = map.querySelector('select[id$=".certificateId"]');
	select.dataset.certPicker = '1';
	const paths = await editor.collection(item.paths, p => pathRule(p, write), _('Add path route'), write);
	editor.choices(select, catalog.rows, item.certificateId);
	return { node: E('div', {}, [map, paths.node]), read: async () => {
		const v = await r.read(), tls = v.tls === 'true';
		return { id: v.id, enabled: v.enabled === 'true', domains: v.domains.trim().split(/\s+/), listen: { host: v.listenHost, port: +v.listenPort },
			tls: tls, certificateId: tls ? v.certificateId : '', redirect: tls && v.redirect === 'true' ? { host: v.redirectHost, port: +v.redirectPort } : null,
			paths: await paths.read() };
	} };
}
return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	render: function() {
		return editor.draftPage(_('Reverse proxy sites'), async (config, write, life) => {
			const catalog = { rows: [] }, warning = E('div', { role: 'status' });
			const list = await editor.collection(config.sites, item => site(item, write, catalog), _('Add site'), write);
			let serial = 0;
			async function refresh() {
				const id = ++serial, alive = () => life.alive && id === serial;
				try {
					const result = await api.catalogue(alive);
					if (!result || !alive()) return;
					catalog.rows = result.rows;
					for (const select of list.node.querySelectorAll('[data-cert-picker]')) editor.choices(select, catalog.rows, select.value);
					editor.notice(warning, '', false);
				} catch (e) { if (alive()) editor.notice(warning, e.message, true); }
			}
			refresh();
			life.resume.push(refresh);
			return { node: E('div', {}, [editor.button(_('Refresh certificate list'), refresh), warning, list.node]), read: async () => ({ sites: await list.read() }) };
		});
	}
});
