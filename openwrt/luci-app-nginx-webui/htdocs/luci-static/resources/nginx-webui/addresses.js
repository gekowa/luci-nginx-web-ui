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
function upstreamHost(value) {
	const dns = value.replace(/\.$/, '');
	if (dns.length <= 253 && !/^\d+$/.test(dns.slice(dns.lastIndexOf('.') + 1)) &&
		dns.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return true;
	// URL parses IPv6 compression and embedded IPv4; restrict the input to a
	// literal first and exclude mapped IPv4, as the backend does.
	if (/^[0-9a-f:.]+$/i.test(value)) {
		try {
			if (value.includes(':')) {
				const canonical = new URL('http://[' + value + ']/').hostname;
				if (!/^\[::ffff:[0-9a-f]+:[0-9a-f]+\]$/.test(canonical)) return true;
			} else if (new URL('http://' + value + '/').hostname === value && /^\d+\.\d+\.\d+\.\d+$/.test(value)) return true;
		} catch { /* Not an IP literal. */ }
	}
	return _('Enter a valid IP address or DNS name.');
}
function upstreamField(data) {
	return {
		suggestions: data.upstreams.map(a => [a.ip, a.name ? a.name + ' · ' + a.ip : a.ip]),
		validate: upstreamHost,
		help: _('Choose an address or enter a host name and press Enter.'),
	};
}
function warning(data, write) {
	return write && (!data.listenersKnown || !data.upstreamsKnown)
		? E('p', { class: 'alert-message warning' }, [
				_('Address suggestions are incomplete. Existing addresses are preserved; an upstream may be entered manually.'),
		  ])
		: E('span');
}
return baseclass.extend({ load, listeners, upstreamField, warning });
