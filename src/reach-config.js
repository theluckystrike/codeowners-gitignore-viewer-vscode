'use strict';
module.exports = {
  prefix: 'zovoOwnview',
  triesKey: 'zovoOwnview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditIgnoreRules', title: 'Audit ignore and CODEOWNERS rules', command: 'zovoOwnview.auditIgnoreRules' },
    { id: 'diffRules', title: 'Compare two ignore or CODEOWNERS files', command: 'zovoOwnview.diffRules' },
    { id: 'exportPolicyDoc', title: 'Export ownership and ignore policy', command: 'zovoOwnview.exportPolicyDoc' },
  ],
};
