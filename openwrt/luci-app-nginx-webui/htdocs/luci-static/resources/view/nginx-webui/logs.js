'use strict';
'require view';
'require nginx-webui.editor as editor';
'require nginx-webui.rpc as api';
'require nginx-webui.table as table';
const titles = { renewal: _('Certificate renewal'), access: _('Nginx access'), error: _('Nginx errors') };
const states = { unknown: _('Unconfirmed'), pending: _('Pending'), succeeded: _('Succeeded'), failed: _('Failed') };
return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	render: function () {
		const life = editor.lifetime(),
			nav = E('ul', { class: 'cbi-tabmenu', role: 'tablist' }),
			message = E('div', { role: 'status' }),
			list = E('div'),
			filter = E('input', { type: 'text', maxlength: 64, placeholder: _('All certificates') }),
			filterBox = E('label', {}, [_('Certificate ID'), ' ', filter]);
		let source = 'renewal',
			serial = 0;
		const id = new URLSearchParams(location.search).get('certificate');
		if (id && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id)) filter.value = id;
		async function refresh() {
			const n = ++serial,
				alive = () => n === serial && life.alive;
			list.replaceChildren();
			editor.notice(message, _('Loading…'), false);
			try {
				const args = { source, limit: 100 };
				if (source === 'renewal' && filter.value) args.id = filter.value;
				const r = await api.call('getLogs', args);
				if (!alive()) return;
				const renewal = source === 'renewal';
				const cols = renewal
					? [
							_('Time'),
							_('Certificate ID'),
							_('Job / action / phase'),
							_('Issuance'),
							_('Deployment'),
							_('TXT cleanup'),
							_('Diagnostic'),
							_('Next attempt'),
					  ]
					: source === 'access'
					? [_('Time'), _('HTTP status')]
					: [_('Time'), _('Level'), _('Diagnostic')];
				const time = (t) => new Date(t).toLocaleString();
				const rows = r.entries.map((e) =>
					table.row([
						time(e.time),
						...(renewal
							? [
									e.id,
									[e.jobID, e.action, e.phase].join(' / '),
									states[e.issuance],
									states[e.deployment],
									states[e.cleanup],
									e.diagnostic === 'no-live-binding' ? _('No active site uses this material.') : e.diagnostic || '—',
									e.nextAttempt ? time(e.nextAttempt) : '—',
							  ]
							: source === 'access'
							? [String(e.status)]
							: [e.level, e.category]),
					])
				);
				list.replaceChildren(rows.length ? table.table(cols, rows) : E('p', {}, [_('No log entries.')]));
				editor.notice(
					message,
					r.collection === 'off'
						? _('Not collecting. Retained entries are shown below.')
						: r.collection === 'unknown'
						? _('Current collection state is unknown.')
						: renewal && !r.schedulerRunning
						? _('Certificate scheduler unavailable.')
						: '',
					false
				);
			} catch (e) {
				if (alive()) editor.notice(message, e.message, true);
			}
		}
		function select(key) {
			source = key;
			filterBox.hidden = key !== 'renewal';
			for (const li of nav.children) {
				const active = li.dataset.key === key;
				li.className = active ? 'cbi-tab' : 'cbi-tab-disabled';
				li.firstChild.setAttribute('aria-selected', String(active));
			}
			refresh();
		}
		for (const [key, title] of Object.entries(titles))
			nav.append(
				E('li', { 'data-key': key }, [
					E('button', { type: 'button', role: 'tab', class: 'cbi-button', click: () => select(key) }, [title]),
				])
			);
		filter.addEventListener('change', refresh);
		life.resume.push(refresh);
		select(source);
		return E('div', {}, [
			E('h2', {}, [_('Logs')]),
			nav,
			filterBox,
			' ',
			editor.button(_('Refresh'), refresh),
			message,
			list,
		]);
	},
});
