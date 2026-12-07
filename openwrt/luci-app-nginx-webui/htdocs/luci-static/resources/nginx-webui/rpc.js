'use strict';
'require baseclass';
'require rpc';
'require request';

const object = 'nginx-webui';
const signatures = {
	addressChoices: [], getLogs: ['source', 'limit', 'id'],
	status: [], getDraft: [], saveDraft: ['revision', 'config'], apply: ['revision'], enableLast: [], stop: [],
	listCerts: ['cursor'], getJob: ['jobID'], requestCert: ['action', 'id', 'domains', 'environment', 'autoRenew'],
	setRenewal: ['id', 'enabled'], importCert: ['id', 'chainPEM', 'keyPEM'], removeCert: ['id'],
	setCredentials: ['provider', 'email', 'terms', 'secretId', 'secretKey', 'tokenId', 'tokenKey', 'remove']
};
const methods = {};
for (const name of Object.keys(signatures))
	methods[name] = rpc.declare({ object: object, method: name, params: signatures[name], reject: true });

async function call(name, args) {
	const result = await methods[name].apply(null, signatures[name].map(k => (args || {})[k]));
	if (!result || result.ok !== true) {
		let message = result && result.message || _('No confirmation from the manager. Refresh before retrying.');
		if (result && result.sites && result.sites.length) message += ' — ' + result.sites.join(', ');
		if (result && result.version) message += ' — ' + [result.id, result.version].join(' / ');
		const error = new Error(message);
		error.code = result && result.code;
		throw error;
	}
	return result;
}

// LuCI filters these untitled operator aliases against this login's ACL
// groups. Reading a menu requires no extra ubus grants. rpcd still checks
// the actual method on every call, including if a session loses permission.
async function writable(role) {
	const response = await request.get(L.url('admin/menu'), { cache: false });
	if (!response.ok) throw new Error(_('Could not verify current permissions.'));
	let node = response.json();
	for (const part of ['admin', 'services', 'nginx-webui', role])
		node = node && node.children && node.children[part];
	return !!(node && node.satisfied && !node.readonly);
}

// Publish atomically. Restart a read (never a write) once if a detail cursor expired.
async function catalogue(alive) {
	for (let attempt = 0; ; attempt++) {
		const rows = new Map(), cleanup = [];
		let cursor;
		try {
			do {
				if (!alive()) return null;
				const page = await call('listCerts', { cursor: cursor });
				if (!alive()) return null;
				for (const row of page.certificates) {
					if (!row.detailOffset) rows.set(row.id, row);
					else {
						const first = rows.get(row.id);
						first.sites.push(...row.sites);
						if (row.material) first.material.names.push(...row.material.names);
					}
				}
				if (page.cleanupJobs) cleanup.push(...page.cleanupJobs);
				cursor = page.nextCursor;
			} while (cursor);
			return { rows: Array.from(rows.values()), cleanup: cleanup };
		} catch (e) {
			if (!cursor || e.code !== 'stale-cursor' || attempt) throw e;
		}
	}
}

return baseclass.extend({ call: call, writable: writable, catalogue: catalogue });
