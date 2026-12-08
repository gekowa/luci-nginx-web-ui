'use strict';
'require baseclass';
'require dom';
'require nginx-webui.editor as editor';
'require nginx-webui.table as table';
'require ui';
'require nginx-webui.directive-catalog as catalog';

const scopes = new Map();
function choices(scope) {
	if (!scopes.has(scope)) {
		const entries = scope === 'location' ? catalog.candidates : catalog.candidates.filter(s =>
			s.contexts.includes(scope) || s.contexts.includes('any') || (scope === 'if in location' && s.contexts.includes('if')));
		scopes.set(scope, new Map(entries.map(s => [s.name, s])));
	}
	return scopes.get(scope);
}
function guidance(name) {
	if (name === 'proxy_set_header') return _('Enter the header name, then its value. Set Host with Host parameter; Upgrade and Connection with WebSocket. Forwarding identity headers are managed.');
	if (name === 'proxy_pass' || name.endsWith('_pass')) return _('Set the destination with Upstream protocol, Upstream host and Upstream port.');
	if (name.startsWith('proxy_ssl_')) return _('Set upstream identity with Upstream protocol and TLS verification name. The proxy manages its trust store.');
	if (name === 'access_log' || name === 'error_log') return _('Configure logging under Proxy settings. Custom log destinations are restricted.');
	if (name === 'location') return _('Use Path configuration for business routes. A nested location must remain inside its owning path.');
	if (name === 'include' || name === 'alias' || name === 'root') return _('Custom configuration files and filesystem paths are restricted. Use a managed upstream instead.');
	if (name === 'proxy_http_version') return _('Use WebSocket in the path settings for protocol upgrades.');
	return '';
}
let serial = 0;
// OpenWrt 23.05 has no search option for fixed dropdowns. The companion field
// filters choices, never the model. Only populate the full menu when it opens:
// a saved list with many rows otherwise builds hundreds of hidden items per row.
function namePicker(p, definitions, changed) {
	const search = {}, filter = table.form(search, true), mount = E('div', { class: 'cbi-value-field' });
	const id = 'nw-directive-' + ++serial, label = E('label', { id, class: 'cbi-value-title' }, [_('Directive')]);
	function render() {
		const current = p.name && definitions.has(p.name) ? { [p.name]: p.name } : {};
		const widget = new ui.Dropdown(p.name, current, { multiple: false, create: false, optional: true, sort: false, dropdown_items: 10 });
		const el = widget.render();
		el.setAttribute('role', 'combobox'); el.setAttribute('aria-labelledby', id); el.setAttribute('aria-expanded', 'false');
		new MutationObserver(() => el.setAttribute('aria-expanded', String(el.hasAttribute('open'))))
			.observe(el, { attributes: true, attributeFilter: ['open'] });
		function populate(event) {
			// LuCI 23.05 opens a closed Dropdown on arrow keys, not on Tab.
			if (event.type === 'keydown' && !['ArrowLeft', 'ArrowUp', 'ArrowRight', 'ArrowDown'].includes(event.key)) return;
			const query = (search.query || '').trim().toLowerCase(), names = [];
			for (const name of definitions.keys()) if (name.includes(query) && name !== p.name) names.push(name);
			widget.addChoices(names, {});
			el.removeEventListener('click', populate, true); el.removeEventListener('keydown', populate, true);
		}
		el.addEventListener('click', populate, true); el.addEventListener('keydown', populate, true);
		el.addEventListener('cbi-dropdown-change', () => {
			const name = widget.getValue() || ''; if (name !== p.name) changed(name);
		});
		dom.content(mount, el);
	}
	filter.field('query', _('Filter directive names'), { optional: true, change: render });
	render(); return E('div', {}, [filter.node, E('div', { class: 'cbi-value' }, [label, mount])]);
}
function editParams(rows, writable) {
	const node = E('div', {}, [E('p', { class: 'cbi-value-description' }, [
		_('Official location directives. Availability depends on the installed Nginx and its modules.'), ' ',
		_('Enter arguments in order. Quote an argument containing spaces; do not add a semicolon or braces.')
	])]);
	function level(items, scope, prefix) {
		const body = E('div'), list = E('div', { class: 'directive-list' }, [body]);
		const mime = scope === 'types', definitions = !mime && choices(scope);
		let validators;
		function render() {
			validators = [];
			dom.content(body, items.map((p, i) => {
				const path = prefix.concat(i), address = path.join('.');
				const row = E('section', { 'data-directive-row': address, tabindex: -1, class: 'cbi-section' });
				const title = E('strong', {}, [_('Row %s').format(path.map(n => n + 1).join('.'))]);
				const fields = E('div'), alert = E('div', { role: 'alert' });
				row.append(title);
				let check;
				function argumentsFor() {
					const def = !mime && definitions.get(p.name), f = table.form(p, writable), parts = [f.node];
					let child;
					if (mime) {
						f.field('name', _('MIME type'), { pattern: '[A-Za-z0-9][A-Za-z0-9.+_\\-]*/[A-Za-z0-9][A-Za-z0-9.+_\\-]*' });
						f.field('value', _('Extensions'), { help: _('Enter one or more extensions in order, separated by spaces.') });
					} else if (def) {
						const syntax = def.syntax, block = syntax.some(s => s.block);
						parts.unshift(E('div', { class: 'cbi-value-description' }, [
							...syntax.map(s => E('div', {}, [E('code', {}, [def.name + (s.args ? ' ' + s.args : '') + (s.block ? ' { … }' : ';')])])),
							E('a', { href: def.docURL, target: '_blank', rel: 'noopener noreferrer' }, [_('Official documentation'), ' · ', def.module]),
							E('div', {}, [guidance(def.name)])
						]));
						if (syntax.some(s => s.args)) {
							const hint = catalog.formHints[p.name], fixed = hint?.choices ||
								(syntax.length === 1 && syntax[0].args === 'on | off' ? ['on', 'off'] : undefined);
							// A required ui.Select displays its first choice immediately.
							if (fixed && !p.value) p.value = fixed[0];
							f.field('value', _('Arguments'), { choices: fixed, optional: !!hint?.empty,
								help: hint?.choices ? _('The proxy permits only the managed value shown here.') : undefined });
						}
						if (block) {
							child = level(p.children ||= [], p.name === 'if' ? 'if in location' : p.name, path);
							parts.push(child.node);
						}
					}
					check = () => {
						if (!mime && !def) {
							const msg = _('Choose a directive for this context.');
							focus(row, msg); throw Error(msg);
						}
						f.valid(); if (child) child.read();
					};
					dom.content(fields, parts);
				}
				if (!mime && writable) row.append(namePicker(p, definitions, name => {
					// A different grammar cannot inherit a previous directive's arguments or children.
					p.name = name; p.value = ''; delete p.children; alert.textContent = ''; argumentsFor();
				}));
				else if (!mime) row.append(E('code', {}, [p.name]));
				argumentsFor(); row.append(fields, alert);
				if (writable) {
					for (const [delta, text] of [[-1, _('Move up')], [1, _('Move down')]]) {
						const move = editor.button(text, () => {
							items.splice(i + delta, 0, items.splice(i, 1)[0]); render(); body.children[i + delta].focus();
						});
						move.disabled = !items[i + delta]; move.setAttribute('aria-label', text); row.append(move, ' ');
					}
					row.append(editor.button(_('Remove'), () => { items.splice(i, 1); render(); }, 'cbi-button-remove'));
				}
				validators.push(() => check()); return row;
			}));
		}
		render();
		if (writable && prefix.length < 8) list.append(editor.button(mime ? _('Add MIME entry') : _('Add directive'), () => {
			items.push({ name: '', value: '' }); render(); body.lastElementChild.focus();
		}, 'cbi-button-add'));
		return { node: list, read() { for (const validate of validators) validate(); } };
	}
	function focus(row, message) {
		for (let parent = row.parentElement; parent; parent = parent.parentElement) if (parent.tagName === 'DETAILS') parent.open = true;
		row.querySelector(':scope > [role="alert"]').textContent = message;
		row.focus();
	}
	const tree = level(rows, 'location', []); node.append(tree.node);
	return { node, read() { tree.read(); return rows; }, locate(path, message) {
		const row = node.querySelector('[data-directive-row="' + CSS.escape(path.join('.')) + '"]');
		if (row) focus(row, message);
	} };
}
return baseclass.extend({ editParams });
