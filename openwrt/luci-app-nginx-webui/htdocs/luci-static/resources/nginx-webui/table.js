'use strict';
'require baseclass';
'require dom';
'require ui';
'require nginx-webui.editor as editor';

// A child modal temporarily replaces its parent in LuCI's single modal container.
const stack = [];
function show(frame) {
	frame.dialog = ui.showModal(frame.title, [frame.body, frame.error, frame.actions], 'cbi-modal');
}
function close(value) {
	const f = stack.pop();
	if (!f) return;
	const parent = stack[stack.length - 1];
	if (parent) show(parent);
	else {
		ui.hideModal();
		dom.content(f.dialog, null);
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
		// showModal() cleans the old tree's widget registry. Park the live
		// parent first; showing it again will clean only the discarded child.
		const parent = stack[stack.length - 1];
		if (parent) parent.dialog.replaceChildren();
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
	async function edit(i, trigger, diagnostic) {
		const creating = i < 0,
			original = items[i];
		const item = await opts.edit(creating ? opts.create() : copy(original), { creating, writable: opts.writable, diagnostic });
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
	return { node: host, read: () => items, refresh, open: (i, diagnostic) => edit(i, true, diagnostic) };
}
let seq = 0;
function form(obj, writable) {
	const node = E('div'),
		inputs = [];
	function field(key, label, options = {}) {
		const id = 'nw-' + ++seq + '.' + key, flag = options.type === 'checkbox', combo = !!options.suggestions;
		const title = E('label', { id: id + '-label', class: 'cbi-value-title' }, [label]);
		const mount = E('div'), box = E('div', { class: 'cbi-value' }, [title, E('div', { class: 'cbi-value-field' }, [mount])]);
		if (options.help) box.lastChild.append(E('div', { class: 'cbi-value-description' }, [options.help]));
		const pattern = options.pattern && new RegExp('^(?:' + options.pattern + ')$');
		let entries = options.suggestions || options.choices, widget, target, disabled = !writable, manual = false;
		const getValue = () => flag ? widget.isChecked() : widget.getValue() ?? '';
		function choicePairs(value) {
			const pairs = entries.map(x => Array.isArray(x) ? x : [x, x]);
			if (!combo && value && !pairs.some(([key]) => key === value)) pairs.push([value, value]);
			return pairs;
		}
		function render(value) {
			const opts = { id, disabled, optional: !!options.optional,
				datatype: flag ? null : options.datatype || (options.type === 'number' ? 'and(uinteger,range(' + options.min + ',' + options.max + '))' : 'string'),
				validate: flag ? null : v => {
					if ((!v && !options.optional) || (pattern && !pattern.test(v))) return _('Check the highlighted field.');
					return options.validate ? options.validate(v) : true;
				},
			};
			if (entries && !(combo && disabled)) {
				const pairs = choicePairs(value);
				opts.sort = [...new Set(pairs.map(x => x[0]))];
				widget = new (combo ? ui.Combobox : ui.Select)(value, Object.fromEntries(pairs), opts);
			} else widget = flag ? new ui.Checkbox(value ? '1' : '0', opts) : new ui.Textfield(value, opts);
			const el = widget.render();
			target = combo && !disabled ? el : el.querySelector('select,input');
			title.htmlFor = target.id;
			if (combo && !disabled) {
				target.setAttribute('role', 'combobox');
				target.setAttribute('aria-labelledby', title.id);
				el.setAttribute('aria-expanded', 'false');
				new MutationObserver(() => el.setAttribute('aria-expanded', String(el.hasAttribute('open'))))
					.observe(el, { attributes: true, attributeFilter: ['open'] });
				el.querySelector('.create-item-input').setAttribute('aria-label', label);
			}
			dom.content(mount, el);
		}
		function syncField() {
			box.hidden = !!options.when && !options.when();
			const next = !writable || box.hidden || manual;
			if (next === disabled) return;
			disabled = next;
			// A rich dropdown is a focusable div, not a natively disabled input.
			// Show its value in a disabled Textfield instead of hiding it from AT.
			if (combo) render(getValue());
			else target.disabled = next;
		}
		const handle = { node: box, getValue,
			setValue(v) { if (combo) render(v); else widget.setValue(flag ? (v ? '1' : '0') : v); obj[key] = getValue(); },
			setChoices(next) {
				const value = getValue();
				entries = next;
				if (target.matches('select')) {
					// 23.05 ui.Select reads its native select for getValue/setValue but
					// has no option-update API. Keep its control, listeners and focus.
					const pairs = choicePairs(value);
					if (options.optional && !pairs.some(([key]) => key === '')) pairs.unshift(['', _('-- Please choose --')]);
					if (target.length === pairs.length && pairs.every(([key, label], i) =>
						target.options[i].value === key && target.options[i].textContent === label)) return;
					target.replaceChildren(...pairs.map(([key, label]) => new Option(label, key)));
					widget.setValue(value);
				} else render(value);
				obj[key] = getValue();
			},
			setDisabled(v) { manual = v; syncField(); },
			validate() {
				if (disabled || flag) return true;
				widget.triggerValidation();
				if (widget.isValid()) return true;
				const details = box.closest('details');
				if (details) details.open = true;
				target.focus();
				throw Error(widget.getValidationError() || _('Check the highlighted field.'));
			},
		};
		render(obj[key] ?? '');
		const updated = () => {
			const value = getValue();
			if (obj[key] === value) return;
			obj[key] = value;
			sync();
			if (options.change) options.change();
		};
		mount.addEventListener('widget-change', updated);
		if (!entries && !flag) mount.addEventListener('input', updated);
		node.append(box);
		inputs.push({ syncField, handle });
		syncField();
		return handle;
	}
	function sync() { for (const input of inputs) input.syncField(); }
	function valid() { for (const input of inputs) input.handle.validate(); }
	return { node, field, valid, sync };
}
function endpoint(ep) {
	return (ep.host.includes(':') ? '[' + ep.host + ']' : ep.host) + ':' + ep.port;
}
return baseclass.extend({ collection, dialog, table, row, form, endpoint, opener });
