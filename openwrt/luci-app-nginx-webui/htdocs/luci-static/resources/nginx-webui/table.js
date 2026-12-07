'use strict';
'require baseclass';
'require ui';
'require nginx-webui.editor as editor';

// A child modal temporarily replaces its parent in LuCI's single modal container.
const stack = [];
function show(frame) {
	frame.dialog = ui.showModal(frame.title, [frame.body, frame.error, frame.actions]);
}
function close(value) {
	const f = stack.pop();
	if (!f) return;
	const parent = stack[stack.length - 1];
	if (parent) show(parent);
	else {
		ui.hideModal();
		f.dialog.replaceChildren();
	}
	f.resolve(value);
	if (f.focus && f.focus.isConnected) f.focus.focus();
}
window.addEventListener('pagehide', () => {
	while (stack.length) close(null);
});
function dialog(title, body, accept, label, onClose) {
	return new Promise((resolve) => {
		const f = {
			title,
			body,
			focus: document.activeElement,
			resolve: (v) => {
				if (onClose) onClose();
				resolve(v);
			},
			error: E('div', { role: 'alert' }),
			actions: E('div', { class: 'right' }),
		};
		const cancel = editor.button(accept ? _('Cancel') : _('Close'), () => close(null));
		f.actions.append(cancel);
		if (accept)
			f.actions.append(
				' ',
				editor.button(
					label || _('Confirm'),
					async () => {
						cancel.disabled = true;
						try {
							const result = await accept();
							if (stack[stack.length - 1] === f) close(result);
						} catch (e) {
							editor.notice(f.error, e.message, true);
						} finally {
							cancel.disabled = false;
						}
					},
					'cbi-button-save'
				)
			);
		stack.push(f);
		show(f);
	});
}
function table(columns, rows) {
	return E('table', { class: 'table' }, [
		E('thead', {}, [
			E(
				'tr',
				{},
				columns.map((c) => E('th', { class: 'th' }, [c]))
			),
		]),
		E(
			'tbody',
			{},
			rows.length ? rows : [E('tr', {}, [E('td', { colspan: columns.length, class: 'td' }, [_('No entries')])])]
		),
	]);
}
function row(cells) {
	return E(
		'tr',
		{ class: 'tr' },
		cells.map((c) => E('td', { class: 'td' }, Array.isArray(c) ? c : [c]))
	);
}
function copy(item) {
	return JSON.parse(JSON.stringify(item));
}
// Opening a modal must leave its trigger focusable, including while a child replaces the parent.
function opener(label, action, style) {
	return E('button', { type: 'button', class: 'cbi-button ' + (style || 'cbi-button-neutral'), click: action }, [
		label,
	]);
}
function collection(items, opts) {
	const host = E('div'),
		list = E('div');
	host.append(list);
	async function edit(i, trigger) {
		const creating = i < 0,
			original = items[i];
		const item = await opts.edit(creating ? opts.create() : copy(original), { creating, writable: opts.writable });
		if (item == null) return;
		if (creating) items.push(item);
		else items[i] = item;
		refresh();
		if (opts.changed) opts.changed();
		if (trigger && !creating) list.querySelectorAll('tbody tr')[i]?.querySelector('button')?.focus();
	}
	function refresh() {
		list.replaceChildren(
			table(
				[...opts.columns, _('Actions')],
				items.map((item, i) => {
					const actions = [opener(opts.writable ? _('Edit') : _('Details'), () => edit(i, true))];
					if (opts.writable)
						actions.push(
							' ',
							editor.button(
								_('Remove from draft'),
								() => {
									if (window.confirm(_('Remove from draft') + '?')) {
										items.splice(i, 1);
										refresh();
										if (opts.changed) opts.changed(item);
									}
								},
								'cbi-button-remove'
							)
						);
					return row([...opts.cells(item), actions]);
				})
			)
		);
	}
	refresh();
	if (opts.writable) host.append(opener(opts.add, () => edit(-1), 'cbi-button-add'));
	return { node: host, read: () => items, refresh };
}
let seq = 0;
function form(obj, writable) {
	const node = E('div'),
		inputs = [];
	function field(key, label, options = {}) {
		const id = 'nw-' + ++seq + '.' + key,
			choice = options.choices,
			flag = options.type === 'checkbox';
		const attrs = { id, class: choice ? 'cbi-input-select' : flag ? '' : 'cbi-input-text' };
		const input = choice
			? E(
					'select',
					attrs,
					choice.map((x) => {
						const [v, text] = Array.isArray(x) ? x : [x, x];
						return E('option', { value: v }, [text]);
					})
			  )
			: E('input', Object.assign(attrs, { type: options.type || 'text' }));
		if (flag) input.checked = !!obj[key];
		else input.value = obj[key] ?? '';
		const box = E('div', { class: 'cbi-value' }, [
			E('label', { for: id, class: 'cbi-value-title' }, [label]),
			E('div', { class: 'cbi-value-field' }, [input]),
		]);
		if (options.help) box.lastChild.append(E('div', { class: 'cbi-value-description' }, [options.help]));
		if (options.hints) {
			const list = E(
				'datalist',
				{ id: id + '-hints' },
				options.hints.map((x) => E('option', { value: x.ip, label: x.name || x.ip }))
			);
			input.setAttribute('list', list.id);
			box.append(list);
		}
		for (const k of ['min', 'max', 'pattern', 'placeholder']) if (options[k] != null) input.setAttribute(k, options[k]);
		input.required = !flag && !options.optional;
		const updated = () => {
			obj[key] = flag ? input.checked : input.value;
			sync();
			if (options.change) options.change();
		};
		input.addEventListener('input', updated);
		input.addEventListener('change', updated);
		node.append(box);
		inputs.push({ input, box, when: options.when });
		sync();
		return input;
	}
	function sync() {
		for (const { box, input, when } of inputs) {
			box.hidden = !!when && !when();
			input.disabled = !writable || box.hidden;
		}
	}
	function valid() {
		for (const { input } of inputs)
			if (!input.disabled && !input.checkValidity()) {
				const details = input.closest('details');
				if (details) details.open = true;
				input.reportValidity();
				throw Error(_('Check the highlighted field.'));
			}
	}
	return { node, field, valid, sync };
}
function endpoint(ep) {
	return (ep.host.includes(':') ? '[' + ep.host + ']' : ep.host) + ':' + ep.port;
}
return baseclass.extend({ collection, dialog, table, row, form, endpoint, opener });
