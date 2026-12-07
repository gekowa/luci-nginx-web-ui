'use strict';
'require baseclass';
'require ui';

function group(panes, initial = panes[0].name) {
	const container = E('div'), node = E('div', {}, [container]);
	for (const { name, title, body, onActive } of panes) {
		const pane = E('div', { 'data-tab': name, 'data-tab-title': title }, [body]);
		if (name === initial) pane.setAttribute('data-tab-active', 'true');
		pane.addEventListener('cbi-tab-active', () => {
			// Ignore an obsolete initial activation delivered on the next frame.
			if (pane.getAttribute('data-tab-active') !== 'true') return;
			// Stock LuCI clips the other panes visually but leaves them tabbable.
			for (const sibling of container.children) sibling.inert = sibling !== pane;
			if (onActive) onActive();
		});
		container.append(pane);
	}
	// LuCI inserts the native menu before the container. Keeping both in node
	// means parking and restoring a modal moves the original initialized group.
	ui.tabs.initTabGroup(container.children);
	for (const pane of container.children) pane.inert = pane.getAttribute('data-tab-active') !== 'true';
	return { node, activate(name) {
		container.previousElementSibling.querySelector('[data-tab="' + CSS.escape(name) + '"] a')?.click();
	} };
}

return baseclass.extend({ group });
