'use strict';
'require baseclass';
'require nginx-webui.editor as editor';
const names = [
	'proxy_read_timeout',
	'proxy_connect_timeout',
	'proxy_send_timeout',
	'client_max_body_size',
	'proxy_buffering',
];
let seq = 0;
function valid(name, value) {
	if (!names.includes(name)) return false;
	if (name === 'proxy_buffering') return /^(on|off)$/.test(value);
	const size = name === 'client_max_body_size';
	const m = (size ? /^([0-9]+)[mM]$/ : /^([0-9]+)([smh])$/).exec(value);
	if (!m) return false;
	const n = +m[1] * (size ? 1 : { s: 1, m: 60, h: 3600 }[m[2]]);
	return n >= 1 && n <= (size ? 65536 : 86400);
}
function editParams(rows, writable) {
	const node = E('div'),
		list = E('div'),
		id = 'nw-param-' + ++seq;
	node.append(
		E(
			'datalist',
			{ id },
			names.map((n) => E('option', { value: n }))
		),
		list
	);
	const invalid = (p, i) => !valid(p.name, p.value) || rows.some((q, j) => i !== j && q.name === p.name);
	function checkRows() {
		for (let i = 0; i < rows.length; i++)
			list.children[i].querySelector('[role="alert"]').textContent = invalid(rows[i], i)
				? _('Unsupported, duplicate or invalid parameter.')
				: '';
	}
	function render() {
		list.replaceChildren(
			...rows.map((p, i) => {
				const k = E('input', { list: id, 'aria-label': _('Parameter name'), placeholder: _('Parameter name') }),
					v = E('input', { 'aria-label': _('Value'), placeholder: _('Value') });
				k.value = p.name;
				v.value = p.value;
				k.disabled = v.disabled = !writable;
				const error = E('small', { role: 'alert' });
				function input() {
					p.name = k.value;
					p.value = v.value;
					v.placeholder =
						p.name === 'client_max_body_size' ? '100m' : p.name === 'proxy_buffering' ? 'on / off' : '120s';
					if (k.isConnected) checkRows();
				}
				k.oninput = v.oninput = input;
				input();
				return E('div', { class: 'cbi-value-field' }, [
					k,
					' ',
					v,
					' ',
					...(writable
						? [
								editor.button(_('Remove'), () => {
									rows.splice(i, 1);
									render();
								}),
						  ]
						: []),
					error,
				]);
			})
		);
		checkRows();
	}
	render();
	if (writable)
		node.append(
			editor.button(_('Add parameter'), () => {
				rows.push({ name: '', value: '' });
				render();
			})
		);
	return {
		node,
		read: () => {
			const i = rows.findIndex(invalid);
			if (i >= 0) {
				const details = node.closest('details');
				if (details) details.open = true;
				list.children[i].querySelector('input').focus();
				throw Error(_('Unsupported, duplicate or invalid parameter.'));
			}
			return rows;
		},
	};
}
return baseclass.extend({ editParams });
