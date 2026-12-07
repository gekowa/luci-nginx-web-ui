'use strict';
'require view';
'require nginx-webui.editor as editor';

function listeners(config) {
	const rows = [];
	function add(rule, endpoint, purpose) {
		const host = endpoint.host.includes(':') ? '[' + endpoint.host + ']' : endpoint.host;
		rows.push(E('tr', {}, [rule.id, host + ':' + endpoint.port, purpose, rule.enabled ? _('Enabled') : _('Disabled')].map(v => E('td', {}, [v]))));
	}
	for (const site of config.sites || []) {
		add(site, site.listen, site.tls ? 'HTTPS' : 'HTTP');
		if (site.redirect) add(site, site.redirect, _('HTTP redirect'));
	}
	for (const stream of config.streams || []) add(stream, stream.listen, stream.protocol.toUpperCase() + ' Stream');
	return E('section', {}, [E('h3', {}, [_('Listeners in this draft')]), rows.length
		? E('table', { 'class': 'table' }, [E('thead', {}, [E('tr', {}, [_('Site name / Stream rule ID'), _('Local endpoint'), _('Purpose'), _('State')].map(v => E('th', {}, [v])))]), E('tbody', {}, rows)])
		: E('p', {}, [_('No draft listeners.')])]);
}

return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	render: function() {
		return editor.draftPage(_('Proxy settings'), async (config, write) => {
			const rec = editor.record(Object.assign({}, config.basic, config.http), write);
			rec.section.tab('basic', _('Basic'));
			rec.section.tab('http', _('HTTP defaults'));
			rec.field('workerProcesses', _('Worker processes'), { tab: 'basic', validate: (sid, v) => v === 'auto' || (/^[1-9]\d*$/.test(v) && +v <= 1024) || _('Use auto or 1–1024.') });
			rec.field('workerConnections', _('Connections per worker'), { tab: 'basic', type: 'and(uinteger,range(1,1048576))' });
			rec.field('errorLogLevel', _('Error log level'), { tab: 'basic', choices: ['debug', 'info', 'notice', 'warn', 'error', 'crit', 'alert', 'emerg'] });
			const limits = [
				['uploadLimitMiB', _('Upload limit (MiB)'), 'range(1,65536)'],
				['keepaliveTimeoutSeconds', _('Client keepalive timeout (s)'), 'range(0,86400)'],
				['proxyConnectTimeoutSeconds', _('Upstream connect timeout (s)'), 'range(1,86400)'],
				['proxyReadTimeoutSeconds', _('Upstream read timeout (s)'), 'range(1,86400)'],
				['proxySendTimeoutSeconds', _('Upstream send timeout (s)'), 'range(1,86400)']
			];
			for (const [key, label, type] of limits) rec.field(key, label, { tab: 'http', type: 'and(uinteger,' + type + ')' });
			rec.field('gzip', _('Gzip compression'), { tab: 'http', flag: true });
			rec.field('accessLog', _('Access log (bounded, volatile)'), { tab: 'http', flag: true });
			return { node: E('div', {}, [listeners(config), await rec.map.render()]), read: async () => {
				const v = await rec.read(), http = { gzip: v.gzip === 'true', accessLog: v.accessLog === 'true' };
				for (const [key] of limits) http[key] = +v[key];
				return { basic: { workerProcesses: v.workerProcesses, workerConnections: +v.workerConnections, errorLogLevel: v.errorLogLevel }, http: http };
			} };
		}, true);
	}
});
