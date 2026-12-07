'use strict';
'require view';
'require nginx-webui.editor as editor';

async function rule(item, write) {
	item = item || { protocol: 'tcp', timeoutSeconds: 60, listen: {}, backend: {} };
	const rec = editor.record({ id: item.id, enabled: !!item.enabled, note: item.note, protocol: item.protocol,
		listenHost: item.listen.host, listenPort: item.listen.port, backendHost: item.backend.host, backendPort: item.backend.port,
		timeoutSeconds: item.timeoutSeconds }, write, _('Stream rule'));
	rec.field('id', _('Rule ID'));
	rec.field('enabled', _('Enabled'), { flag: true });
	rec.field('note', _('Note'), { optional: true });
	rec.field('protocol', _('Protocol'), { choices: ['tcp', 'udp'] });
	rec.field('listenHost', _('Listen IP address'), { type: 'ipaddr("nomask")' });
	rec.field('listenPort', _('Listen port'), { type: 'port' });
	rec.field('backendHost', _('Backend host'), { type: 'host' });
	rec.field('backendPort', _('Backend port'), { type: 'port' });
	rec.field('timeoutSeconds', _('Session timeout (s)'), { type: 'and(uinteger,range(1,86400))' });
	return { node: await rec.map.render(), read: async () => {
		const v = await rec.read();
		return { id: v.id, enabled: v.enabled === 'true', note: v.note || '', protocol: v.protocol,
			listen: { host: v.listenHost, port: +v.listenPort }, backend: { host: v.backendHost, port: +v.backendPort }, timeoutSeconds: +v.timeoutSeconds };
	} };
}
return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	render: function() {
		return editor.draftPage(_('TCP / UDP forwarding'), async (config, write) => {
			const list = await editor.collection(config.streams, item => rule(item, write), _('Add Stream rule'), write);
			return { node: E('div', {}, [E('p', {}, [_('Use a dedicated UDP endpoint. TCP forwards bytes, including TLS, without routing by domain or path.')]), list.node]),
				read: async () => ({ streams: await list.read() }) };
		});
	}
});
