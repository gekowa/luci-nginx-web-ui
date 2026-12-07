'use strict';
'require view';
'require nginx-webui.editor as editor';
'require nginx-webui.table as table';
'require nginx-webui.addresses as addresses';
function edit(s, write, data) {
	const f = table.form(s, write),
		l = table.form(s.listen, write),
		b = table.form(s.backend, write);
	f.field('id', _('Rule ID'));
	f.field('enabled', _('Enabled'), { type: 'checkbox' });
	f.field('note', _('Note'), { optional: true });
	f.field('protocol', _('Protocol'), { choices: ['tcp', 'udp'] });
	l.field('host', _('Listen IP address'), { choices: addresses.listeners(data, s.listen.host) });
	l.field('port', _('Listen port'), { type: 'number', min: 1, max: 65535 });
	b.field('host', _('Upstream host'), { suggestions: addresses.upstreams(data), datatype: 'host', help: _('Choose an address or enter a host name and press Enter.') });
	b.field('port', _('Upstream port'), { type: 'number', min: 1, max: 65535 });
	f.field('timeoutSeconds', _('Session timeout (s)'), { type: 'number', min: 1, max: 86400 });
	return table.dialog(
		_('Stream rule'),
		E('div', {}, [f.node, l.node, b.node]),
		write
			? () => {
					f.valid();
					l.valid();
					b.valid();
					s.listen.port = +s.listen.port;
					s.backend.port = +s.backend.port;
					s.timeoutSeconds = +s.timeoutSeconds;
					return s;
			  }
			: null
	);
}
return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	render: function () {
		return editor.draftPage(_('TCP / UDP forwarding'), async (config, write) => {
			const data = await addresses.load(write),
				list = table.collection(config.streams || [], {
					writable: write,
					add: _('Add Stream rule'),
					create: () => ({ id: '', protocol: 'tcp', timeoutSeconds: 60, listen: {}, backend: {} }),
					edit: (s) => edit(s, write, data),
					columns: [_('Rule ID'), _('Protocol'), _('Local endpoint'), _('Upstream host'), _('State')],
					cells: (s) => [
						s.id,
						s.protocol.toUpperCase(),
						table.endpoint(s.listen),
						table.endpoint(s.backend),
						s.enabled ? _('Enabled') : _('Disabled'),
					],
				});
			return {
				node: E('div', {}, [
					E('p', {}, [
						_('Use a dedicated UDP endpoint. TCP forwards bytes, including TLS, without routing by domain or path.'),
					]),
					addresses.warning(data, write),
					list.node,
				]),
				read: () => ({ streams: list.read() }),
			};
		});
	},
});
