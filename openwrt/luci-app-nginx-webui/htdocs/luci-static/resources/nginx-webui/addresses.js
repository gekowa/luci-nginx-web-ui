'use strict';
'require baseclass';
'require nginx-webui.rpc as api';
async function load(write) {
	if (write)
		try {
			return await api.call('addressChoices');
		} catch (e) {}
	return { listeners: [], upstreams: [], listenersKnown: false, upstreamsKnown: false };
}
function listeners(data, current) {
	const options = [
		['', _('Select a listen address')],
		['0.0.0.0', _('All IPv4 addresses') + ' · 0.0.0.0'],
		['::', _('All IPv6 addresses') + ' · ::'],
	];
	for (const a of data.listeners) options.push([a.ip, a.interface + ' · ' + a.ip]);
	if (current && !options.some((x) => x[0] === current))
		options.push([current, current + ' · ' + (data.listenersKnown ? _('Currently unassigned') : _('Saved address'))]);
	return options;
}
function upstreams(data) {
	return data.upstreams.map(a => [a.ip, a.name ? a.name + ' · ' + a.ip : a.ip]);
}
function warning(data, write) {
	return write && (!data.listenersKnown || !data.upstreamsKnown)
		? E('p', { class: 'alert-message warning' }, [
				_('Address suggestions are incomplete. Existing addresses are preserved; an upstream may be entered manually.'),
		  ])
		: E('span');
}
return baseclass.extend({ load, listeners, upstreams, warning });
