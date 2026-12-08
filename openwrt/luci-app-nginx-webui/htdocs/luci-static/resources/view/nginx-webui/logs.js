'use strict';
'require view';
'require ui';
'require nginx-webui.editor as editor';
'require nginx-webui.rpc as api';
'require nginx-webui.table as table';
'require nginx-webui.tabs as tabs';
const titles = { renewal: _('Certificate renewal'), access: _('Nginx access'), error: _('Nginx errors') };
const states = { unknown: _('Unconfirmed'), pending: _('Pending'), succeeded: _('Succeeded'), failed: _('Failed') };
return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
	render: function () {
		const life = editor.lifetime(), panels = {};
		let serial = 0, pendingSource, pendingID;
		const id = new URLSearchParams(location.search).get('certificate');
		const filter = new ui.Textfield(id && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id) ? id : '', {
			id: 'nw-log-certificate', maxlength: 64, placeholder: _('All certificates'),
		});
		const field = filter.render();
		const filterBox = E('div', { class: 'cbi-value' }, [
			E('label', { class: 'cbi-value-title', for: field.querySelector('input').id }, [_('Certificate ID')]),
			E('div', { class: 'cbi-value-field' }, [field]),
		]);
		async function refresh(source, certificateID) {
			if (!life.alive) return;
			const { message, list } = panels[source];
			const n = ++serial,
				alive = () => n === serial && life.alive;
			pendingSource = source;
			pendingID = certificateID;
			list.replaceChildren();
			editor.notice(message, _('Loading…'), false);
			try {
				const args = { source, limit: 100 };
				if (source === 'renewal' && certificateID) args.id = certificateID;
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
			} finally {
				if (n === serial) pendingSource = null;
			}
		}
		const group = tabs.group(Object.entries(titles).map(([source, title]) => {
			const message = E('div', { role: 'status' }), list = E('div');
			const read = (manual = false) => {
				const id = source === 'renewal' ? filter.getValue() : null;
				if (manual && pendingSource === source && pendingID === id) return;
				return refresh(source, id);
			};
			panels[source] = { message, list, read };
			const controls = E('form', { submit: ev => { ev.preventDefault(); read(true); } });
			if (source === 'renewal') controls.append(filterBox);
			controls.append(E('button', { type: 'submit', class: 'cbi-button cbi-button-neutral' }, [_('Refresh')]));
			return { name: source, title, body: E('div', {}, [controls, message, list]), onActive: read };
		}), 'renewal');
		life.resume.push(() => panels[group.node.querySelector('[data-tab-active="true"]').dataset.tab].read());
		return E('div', {}, [E('h2', {}, [_('Logs')]), group.node]);
	},
});
