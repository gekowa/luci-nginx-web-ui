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

function directiveMessage(code) {
	switch (code) {
	case 'wrong-context': return _('This directive is not allowed in this context.');
	case 'invalid-arguments': return _('Check the directive arguments.');
	case 'invalid-block': return _('Check the directive block and its limits.');
	case 'managed-conflict': return _('This directive conflicts with another rule or a managed setting.');
	case 'restricted-resource': return _('This directive would use a restricted resource.');
	case 'module-unavailable': return _('The required module is unavailable in this Nginx instance.');
	case 'version-unavailable': return _('This Nginx version does not support this directive or argument form.');
	case 'candidate-rejected': return _('Nginx rejected the candidate configuration.');
	default: return null;
	}
}

function directiveLocation(d, code) {
	const index = n => Number.isInteger(n) && n >= 0 && n <= 2147483647;
	if (!d || d.code !== code || !index(d.siteIndex) || !(d.pathIndex === -1 || index(d.pathIndex)) ||
	    !Array.isArray(d.rowPath) || !d.rowPath.length || d.rowPath.length > 9 ||
	    !d.rowPath.every(n => index(n) && n <= 1024)) return null;
	return { siteIndex: d.siteIndex, pathIndex: d.pathIndex, rowPath: d.rowPath, code: code };
}

function diagnosticText(at, description) {
	const row = at.rowPath.map(n => n + 1).join('.');
	return description + ' — ' + (at.pathIndex < 0
		? _('Site %s, defaults, row %s').format(at.siteIndex + 1, row)
		: _('Site %s, path %s, row %s').format(at.siteIndex + 1, at.pathIndex + 1, row));
}
function lastError(status) {
	const description = directiveMessage(status.lastError);
	const at = description && directiveLocation(status.lastDiagnostic, status.lastError);
	if (at) return _('Last failed deployment (may refer to an older draft):') + ' ' + diagnosticText(at, description);
	// Legacy deployment messages in lastError are sanitized by the manager.
	// Never use raw diagnostic fields or a free-text RPC message here.
	return description || (status.lastDiagnostic ? _('Nginx rejected the candidate configuration.') : status.lastError);
}

// Only importCert can stage an imported production version before failing
// deployment. Its repository version has a nonzero counter and a digest.
function stagedImport(result) {
	if (!result || typeof result.id !== 'string' || typeof result.version !== 'string' ||
	    !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(result.id) ||
	    !/^production-(?!0{16}-)[0-9a-f]{16}-import-[0-9a-f]{64}$/.test(result.version)) return '';
	return ' — ' + result.id + ' / ' + result.version;
}

async function call(name, args) {
	const result = await methods[name].apply(null, signatures[name].map(k => (args || {})[k]));
	if (!result || result.ok !== true) {
		const code = result && result.code;
		const description = directiveMessage(code);
		let message, at, errorCode = code;
		// Native errors never use the server's free text, even if the
		// diagnostic is absent or malformed. Unlocated invalid-arguments
		// is the pre-existing RPC method/argument error, not a form row.
		if (result && (result.diagnostic || description && code !== 'invalid-arguments')) {
			at = description && directiveLocation(result.diagnostic, code);
			message = (at && description) || _('Nginx rejected the candidate configuration.');
			errorCode = at ? at.code : 'candidate-rejected';
			if (at && name !== 'importCert') message = diagnosticText(at, description);
		} else {
			message = result && result.message || _('No confirmation from the manager. Refresh before retrying.');
			if (name === 'removeCert' && result && result.sites && result.sites.length) message += ' — ' + result.sites.join(', ');
		}
		if (name === 'importCert') message += stagedImport(result);
		const error = new Error(message);
		error.code = errorCode;
		if (at && name !== 'importCert') error.diagnostic = at;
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

return baseclass.extend({ call: call, writable: writable, catalogue: catalogue, lastError });
