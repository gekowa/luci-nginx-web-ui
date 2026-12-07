'use strict';
'require baseclass';
'require ui';

function group(panes, initial = panes[0].name) {
	const container = E('div'), node = E('div', {}, [container]);
	for (const { name, title, body, onActive } of panes) {
		const pane = E('div', { 'data-tab': name, 'data-tab-title': title }, [body]);
		if (name === initial) pane.setAttribute('data-tab-active', 'true');
		if (onActive) pane.addEventListener('cbi-tab-active', () => {
			// LuCI delivers the initial activation on the next animation frame.
			if (pane.getAttribute('data-tab-active') === 'true') onActive();
		});
		container.append(pane);
	}
	// LuCI inserts the native menu before the container. Keeping both in node
	// means parking and restoring a modal moves the original initialized group.
	ui.tabs.initTabGroup(container.children);
	return { node, activate(name) {
		container.previousElementSibling.querySelector('[data-tab="' + CSS.escape(name) + '"] a')?.click();
	} };
}

return baseclass.extend({ group });
