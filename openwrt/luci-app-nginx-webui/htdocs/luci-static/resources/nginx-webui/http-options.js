'use strict';
'require baseclass';
'require dom';
'require nginx-webui.editor as editor';
'require nginx-webui.table as table';
const names = [
	'proxy_read_timeout',
	'proxy_connect_timeout',
	'proxy_send_timeout',
	'client_max_body_size',
	'proxy_buffering',
];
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
		list = E('div');
	node.append(list);
	const invalid = (p, i) => !valid(p.name, p.value) || rows.some((q, j) => i !== j && q.name === p.name);
	function checkRows() {
		for (let i = 0; i < rows.length; i++)
			list.children[i].querySelector('[role="alert"]').textContent = invalid(rows[i], i)
				? _('Unsupported, duplicate or invalid parameter.')
				: '';
	}
	function render() {
		dom.content(list,
			rows.map((p, i) => {
				const f = table.form(p, writable);
				f.field('name', _('Parameter name'), { choices: ['', ...names], change: checkRows });
				f.field('value', _('Value'), { change: checkRows });
				const error = E('small', { role: 'alert' });
				return E('div', { class: 'cbi-value-field' }, [
					f.node,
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
				list.children[i].querySelector('select').focus();
				throw Error(_('Unsupported, duplicate or invalid parameter.'));
			}
			return rows;
		},
	};
}
return baseclass.extend({ editParams });
