'use strict';
const plist = require('./plist');
const { run } = require('./exec');

// Pure: Xcode keeps the teams of every signed-in Apple ID in its preferences.
function parseTeams(raw) {
  const byAccount = (raw && raw.IDEProvisioningTeamByIdentifier) || {};
  const seen = new Set();
  const teams = [];
  for (const list of Object.values(byAccount)) {
    for (const t of Array.isArray(list) ? list : []) {
      if (!t || !/^[A-Z0-9]{10}$/.test(t.teamID || '') || seen.has(t.teamID)) continue;
      seen.add(t.teamID);
      teams.push({
        teamId: t.teamID,
        name: t.teamName || t.teamID,
        free: Boolean(t.isFreeProvisioningTeam),
        type: t.teamType || '',
      });
    }
  }
  return teams.sort((a, b) => Number(a.free) - Number(b.free) || a.name.localeCompare(b.name));
}

// Reads the teams only. No account name, e-mail or token is read or kept.
async function listTeams() {
  const res = await run('defaults', ['export', 'com.apple.dt.Xcode', '-']);
  if (res.code !== 0 || !res.stdout.includes('<plist')) return [];
  return parseTeams(plist.parse(res.stdout));
}

module.exports = { parseTeams, listTeams };
