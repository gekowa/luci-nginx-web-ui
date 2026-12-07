'use strict';
'require baseclass';

function domains(names) {
	const canonical = name => name.toLowerCase().replace(/\.$/, '');
	if (names.length === 1) return canonical(names[0]);
	const unique = new Set(names.map(canonical));
	return Array.from(unique).sort((a, b) => a.startsWith('*.') - b.startsWith('*.') || a.localeCompare(b)).join(', ');
}

function title(row) {
	if (row.material?.names?.length) return domains(row.material.names);
	if (!row.material && row.policy?.domains?.length) return _('Requested domains: %s').format(domains(row.policy.domains));
	return row.id;
}

function environment(row) {
	return row.unavailable || row.policy?.environment || row.material?.environment;
}

function eligible(row, purpose) {
	return purpose === 'site' ? !!row.material : purpose === 'replace' && environment(row) === 'production';
}

// Add context only where operators would otherwise see indistinguishable labels.
function labels(rows) {
	const result = new Map();
	for (const row of rows) result.set(row.id, title(row));
	for (const qualifier of [row => {
		const env = environment(row);
		return env === 'production' ? _('Production') : env === 'staging' ? _('Staging') : env;
	}, row => row.material?.notAfter?.slice(0, 10), row => row.id]) {
		const seen = new Set(), duplicates = new Set();
		for (const label of result.values()) {
			if (seen.has(label)) duplicates.add(label);
			seen.add(label);
		}
		if (!duplicates.size) break;
		for (const row of rows) {
			const label = result.get(row.id);
			if (!duplicates.has(label)) continue;
			const suffix = qualifier(row);
			if (suffix) result.set(row.id, label + ' · ' + suffix);
		}
	}
	return result;
}

function options(rows, purpose, currentID) {
	const choices = rows ? labels(rows.filter(row => eligible(row, purpose))) : new Map();
	const entries = Array.from(choices).sort((a, b) => a[1].localeCompare(b[1]));
	entries.unshift(['', purpose === 'replace' ? _('New certificate ID') : _('-- Please choose --')]);
	if (currentID && !choices.has(currentID)) entries.push([currentID, rows ? currentID + ' · ' + _('Not in current list') : currentID]);
	return entries;
}

return baseclass.extend({ title, labels, eligible, options });
