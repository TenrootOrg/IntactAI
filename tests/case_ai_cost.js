// Drives the REAL _usd/_aiBudgetLine/_aiCostHtml from cases.html (see test_case_ai_cost.py).
const fs = require('fs'), path = require('path'), assert = require('assert');
const html = fs.readFileSync(path.join(__dirname, '..', 'modules/nginx/html/cases.html'), 'utf8');
const grab = name => { const i = html.indexOf('function ' + name + '('); assert(i >= 0, name);
  let d = 0, j = html.indexOf('{', i); for (; j < html.length; j++) { if (html[j] === '{') d++; else if (html[j] === '}' && --d === 0) break; }
  return html.slice(i, j + 1); };
const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const curInfo = null, jsa = esc;
eval(['_usd', '_editCaseLink', '_aiBudgetLine', '_aiCostHtml', '_aiCostChip'].map(grab).join('\n') +
     '\nglobal._usd=_usd; global._aiBudgetLine=_aiBudgetLine; global._aiCostHtml=_aiCostHtml; global._aiCostChip=_aiCostChip;');

// the page's existing money format (also the cost badge's)
assert.strictEqual(_usd(1.5), '$1.50');
assert.strictEqual(_usd(0.0042), '$0.0042', 'a tiny call still shows a price');

// header warning line: only once used up (below that, the header's AI spend bar says it)
const d = (cost, budget) => ({ cost_usd: cost, budget_usd: budget, used_pct: budget ? 100 * cost / budget : null });
assert.strictEqual(_aiBudgetLine(d(7, 10)), '');
assert.strictEqual(_aiBudgetLine(d(7, null)), '', 'no budget, no warning');
assert.strictEqual(_aiBudgetLine(d(9.5, 10)), '', 'the amber line is gone: the bar shows 80%+');
assert(/used up: \$10\.50 of \$10\.00.*No new AI calls/.test(_aiBudgetLine(d(10.5, 10))));
assert(/onclick="editCaseThere\('c9'\)"/.test(_aiBudgetLine({ ...d(10.5, 10), case_id: 'c9' })), 'it opens the place where the budget is set');

// configuration block
const empty = _aiCostHtml({ calls: 0, budget_usd: 5 });
assert(/no AI calls recorded/.test(empty) && /Budget \$5\.00\./.test(empty));
assert(!/Settings/.test(html.slice(html.indexOf('function _aiCostHtml('), html.indexOf('function loadAiCost('))),
       'no platform-wide default any more: each case has its own budget');
const full = _aiCostHtml({ calls: 3, cost_usd: 1.75, estimated_usd: 1.0, since: '2026-11-22T10:00:00Z',
                           budget_usd: 5, used_pct: 35,
                           by_source: [{ name: 'chat', calls: 2, cost_usd: 1.25 }, { name: 'report', calls: 1, cost_usd: 0.5 }],
                           by_model: [{ name: '<m>', calls: 3, cost_usd: 1.75 }] });
assert(/AI cost: <b>\$1\.75<\/b> across 3 call\(s\) since 2026-11-22 \(\$1\.00 of it estimated\)\./.test(full));
assert(/Budget \$5\.00, 35% used\./.test(full));
assert(/chat <span[^>]*>\(2 call\(s\)\)<\/span><\/span><span>\$1\.25/.test(full), 'by source');
assert(/&lt;m&gt;/.test(full) && !/<m>/.test(full), 'names are escaped');
assert(/No budget set\./.test(_aiCostHtml({ calls: 1, cost_usd: 0.1, estimated_usd: 0, by_source: [], by_model: [] })));

// Case Management: each case's cost on its card (the list carries ai_cost_usd)
assert.strictEqual(_aiCostChip({}), '', 'the Analysis header has no list cost: no chip');
const chip = (c, b) => _aiCostChip({ ai_cost_usd: c, ai_budget_usd: b }).replace(/<[^>]+>/g, '');
assert.strictEqual(chip(0.43), 'AI cost $0.430', 'no budget: the spend alone');
assert.strictEqual(chip(0), 'AI cost $0.00', 'zero reads as $0.00, not $0.0000');
assert.strictEqual(chip(1, 5), 'AI cost $1.00 / $5.00');
assert(/width:20%;background:var\(--ok\)/.test(_aiCostChip({ ai_cost_usd: 1, ai_budget_usd: 5 })), 'bar 20%, green');
assert(/var\(--high\)/.test(_aiCostChip({ ai_cost_usd: 4, ai_budget_usd: 5 })), 'amber from 80%');
assert(/width:100%;background:var\(--crit\)/.test(_aiCostChip({ ai_cost_usd: 7, ai_budget_usd: 5 })), 'red, bar capped');

// the Analysis header: the same item, a click opens the breakdown in Configuration
assert(/onclick="setTab\('config'\)"/.test(_aiCostChip({ ai_cost_usd: 1 }, true)) && /Click to see the details/.test(_aiCostChip({ ai_cost_usd: 1 }, true)));
assert(!/onclick/.test(_aiCostChip({ ai_cost_usd: 1 })), 'not a link on the Case Management card');
// it is refreshed after a chat answer and while a report is being written
assert(/done\(content(, acts)?\);\s*loadAiCost\(id\);/.test(html), 'after a chat answer');   // acts: its cards
assert(/if\(info\.report_generating && curInfo && curInfo\.case_id===id\) loadAiCost\(id\);/.test(html), 'while a report is written');
assert(/<div id="case-meta">\$\{caseMetaHtml\(info,true[,)]/.test(html), 'the header passes link=true');
console.log('ok');
