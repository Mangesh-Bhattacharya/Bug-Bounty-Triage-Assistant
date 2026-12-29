/* Bug Bounty Triage dashboard.
 * Same structure as the PRISM dashboard: header chips, flow canvas, stat
 * tiles, live stream with severity filters, distribution widgets, ticket
 * queue and a detail drawer. Triage itself is the real browser logic in
 * triage.js (window.BBTriage), mirroring the Python package.
 */
import { FlowCanvas, SEV_COLOR } from './flow.js';
import { SCENARIOS, DUPLICATE_REPORT, UNIQUE_REPORT } from './demo.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));

const flow = new FlowCanvas($('flowCanvas'));
const items = [];        // {id, time, report, result}
let seq = 0;
let filter = 'all';
let paused = false;
let scenarioIdx = 0;

function severityOf(item) {
  return (item.result.cvss31 ? item.result.cvss31.severity : 'Info').toLowerCase();
}

function triageReport(report) {
  const result = window.BBTriage.triage(report);
  const item = { id: ++seq, time: new Date(), report, result };
  items.unshift(item);
  flow.add(item);
  render();
  return item;
}

function matches(item) {
  if (filter === 'all') return true;
  if (filter === 'duplicate') return item.result.duplicate.verdict !== 'unique';
  return severityOf(item) === filter;
}

function render() {
  const shown = items.filter(matches);
  $('streamCount').textContent = `${shown.length} shown`;
  $('stream').innerHTML = shown.length ? shown.map((item) => {
    const sev = severityOf(item);
    const dup = item.result.duplicate;
    const score = item.result.cvss31 ? item.result.cvss31.score.toFixed(1) : '—';
    return `<div class="row" data-id="${item.id}" tabindex="0" role="button" aria-label="${esc(item.report.title)}">
      <span class="bar" style="background:${SEV_COLOR[sev] || SEV_COLOR.info}"></span>
      <span class="time">${item.time.toLocaleTimeString([], { hour12: false })}</span>
      <span class="body">
        <span class="title">${esc(item.report.title)}</span>
        <span class="meta">${esc(item.report.asset)} · ${esc(item.report.vuln_type || 'unspecified')}</span>
        <span class="sum">${esc(item.result.disposition)}</span>
      </span>
      <span class="right">
        <span class="sev sev-${sev}">${sev}</span>
        <span class="score">CVSS <b>${score}</b></span>
        ${dup.verdict !== 'unique' ? `<span class="pill inj">${dup.verdict.replace('_', ' ')} ${dup.best_similarity}</span>` : '<span class="pill clamp">unique</span>'}
      </span>
    </div>`;
  }).join('') : '<div class="empty">no reports match this filter</div>';

  document.querySelectorAll('#stream .row').forEach((row) => {
    const open = () => openDrawer(items.find((i) => i.id === Number(row.dataset.id)));
    row.addEventListener('click', open);
    row.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
  });

  // stat tiles
  const total = items.length;
  const dups = items.filter((i) => i.result.duplicate.verdict === 'duplicate').length;
  const possible = items.filter((i) => i.result.duplicate.verdict === 'possible_duplicate').length;
  const scored = items.filter((i) => i.result.cvss31);
  const avg = scored.length
    ? (scored.reduce((a, i) => a + i.result.cvss31.score, 0) / scored.length) : 0;
  const completeness = total
    ? Math.round(items.reduce((a, i) => a + i.result.checklist.completeness, 0) / total) : 0;
  $('statSaved').textContent = total ? Math.round((dups / total) * 100) : 0;
  $('statSavedSub').textContent = `${dups} duplicates / ${total} reports`;
  $('statRate').textContent = total;
  $('statP95').textContent = avg.toFixed(1);
  $('statInj').textContent = dups;
  $('statInjSub').textContent = `${possible} possible duplicates`;
  $('tileInj').className = 'tile' + (dups ? ' alarm' : '');
  const tickets = items.filter((i) => i.result.duplicate.verdict !== 'duplicate');
  $('statInc').textContent = tickets.length;
  $('statIncSub').textContent = `${completeness}% report completeness`;
  $('queueChip').innerHTML = `queue <b>${tickets.length}</b>`;
  $('scenarioCount').textContent = 'synthetic reports · lab.example.test';

  // severity distribution
  const lanes = ['critical', 'high', 'medium', 'low', 'info'];
  $('dist').innerHTML = lanes.map((sev) => {
    const n = items.filter((i) => severityOf(i) === sev).length;
    const pct = total ? Math.round((n / total) * 100) : 0;
    return `<div class="lane"><span class="lbl">${sev}</span>
      <span class="track"><span class="fill" style="width:${pct}%;background:${SEV_COLOR[sev]}"></span></span>
      <span class="n">${n}</span></div>`;
  }).join('');

  // top vulnerability types
  const byType = {};
  items.forEach((i) => {
    const t = i.report.vuln_type || 'unspecified';
    byType[t] = (byType[t] || 0) + 1;
  });
  const top = Object.entries(byType).sort((a, b) => b[1] - a[1]).slice(0, 5);
  $('tech').innerHTML = top.length ? top.map(([t, n]) =>
    `<div class="t"><span class="tid">${esc(t.split(' ')[0].toUpperCase())}</span><span class="tn">${esc(t)}</span><span class="tc">${n}</span></div>`
  ).join('') : '<div class="empty">no reports triaged yet</div>';

  // ticket queue
  $('incCount').textContent = tickets.length;
  $('incidents').innerHTML = tickets.length ? tickets.map((item) => `
    <div class="inc" data-id="${item.id}">
      <div class="ih"><span class="sev sev-${severityOf(item)}">${severityOf(item)}</span>
      <span class="it">${esc(item.report.title)}</span></div>
      <div class="im">${esc(item.report.asset)} · completeness ${item.result.checklist.completeness}%</div>
    </div>`).join('') : '<div class="empty">no tickets yet</div>';
  document.querySelectorAll('#incidents .inc').forEach((el) => {
    el.addEventListener('click', () =>
      openDrawer(items.find((i) => i.id === Number(el.dataset.id))));
  });
}

function openDrawer(item) {
  if (!item) return;
  const { report, result } = item;
  const sev = severityOf(item);
  $('dHead').innerHTML = `
    <div class="dtop"><span class="sev sev-${sev}">${sev}</span>
      <span class="pill">${esc(result.duplicate.verdict.replace('_', ' '))}</span>
      <button class="dclose" id="dClose" aria-label="Close">×</button></div>
    <h2>${esc(report.title)}</h2>
    <div class="dsub">${esc(report.asset)} · ${esc(report.vuln_type || 'unspecified')} · reporter ${esc(report.reporter || 'unspecified')}</div>`;
  $('dBody').innerHTML = `
    <div class="sect"><h4>Disposition</h4><p class="lead">${esc(result.disposition)}</p>
      <dl class="kv">
        <dt>CVSS 3.1</dt><dd>${result.cvss31 ? `${result.cvss31.score} ${result.cvss31.severity} — ${esc(result.cvss31.vector)}` : 'not scored'}</dd>
        <dt>Duplicate similarity</dt><dd>${result.duplicate.best_similarity} (gate 0.85)</dd>
        <dt>Completeness</dt><dd>${result.checklist.completeness}%</dd>
      </dl>
      ${result.cvss31 ? `<div class="scorebar"><i style="width:${result.cvss31.score * 10}%;background:${SEV_COLOR[sev]}"></i></div>` : ''}
    </div>
    <div class="sect"><h4>Description</h4><p>${esc(report.description || 'Not provided.')}</p></div>
    <div class="sect"><h4>Lab reproduction checklist</h4>
      <ul>${result.checklist.items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul></div>
    <div class="sect"><h4>Remediation steps</h4>
      <ul>${result.remediation.map((i) => `<li>${esc(i)}</li>`).join('')}</ul></div>
    <div class="sect"><h4>Ticket preview</h4>
      <pre class="ticketpre">${esc(result.ticket)}</pre>
      <div class="rowbtns" style="display:flex;gap:8px;margin-top:10px">
        <button class="ctl" id="btnCopy">copy ticket</button>
        <button class="ctl" id="btnDownload">download ticket.md</button>
      </div></div>`;
  $('drawer').classList.add('open');
  $('scrim').classList.add('on');
  $('dClose').addEventListener('click', closeDrawer);
  $('btnCopy').addEventListener('click', () =>
    navigator.clipboard && navigator.clipboard.writeText(result.ticket));
  $('btnDownload').addEventListener('click', () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([result.ticket], { type: 'text/markdown' }));
    a.download = 'ticket.md';
    a.click();
    URL.revokeObjectURL(a.href);
  });
}

function closeDrawer() {
  $('drawer').classList.remove('open');
  $('scrim').classList.remove('on');
}
$('scrim').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

// filters
document.querySelectorAll('.filters .f').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filters .f').forEach((b) => b.classList.remove('on'));
    btn.classList.add('on');
    filter = btn.dataset.sev;
    render();
  });
});

// header controls, mirroring PRISM inject/chain/pause
$('btnDuplicate').addEventListener('click', () => triageReport({ ...DUPLICATE_REPORT }));
$('btnUnique').addEventListener('click', () => triageReport({ ...UNIQUE_REPORT }));
$('btnPause').addEventListener('click', () => {
  paused = !paused;
  $('btnPause').textContent = paused ? 'resume feed' : 'pause feed';
  $('liveText').textContent = paused ? 'feed paused' : 'live in browser';
  $('liveDot').className = 'dot' + (paused ? ' down' : '');
});

// intake: paste a report, triage updates in real time
let intakeTimer = null;
$('intake').addEventListener('input', () => {
  clearTimeout(intakeTimer);
  intakeTimer = setTimeout(() => {
    const text = $('intake').value.trim();
    $('intakeError').textContent = '';
    if (!text) return;
    try {
      const item = triageReport(window.BBTriage.parseReport(text));
      openDrawer(item);
    } catch (e) {
      $('intakeError').textContent = e.message;
    }
  }, 600);
});
$('btnSample').addEventListener('click', () => {
  $('intake').value = JSON.stringify(window.BBTriage.SAMPLE_REPORT, null, 2);
  $('intake').dispatchEvent(new Event('input'));
});
$('btnClear').addEventListener('click', () => {
  $('intake').value = '';
  $('intakeError').textContent = '';
});

// replay synthetic scenarios so a fresh visitor lands on a live stream
function tick() {
  if (!paused) {
    triageReport({ ...SCENARIOS[scenarioIdx % SCENARIOS.length] });
    scenarioIdx += 1;
  }
}
tick(); tick(); tick();
setInterval(tick, 6000);
render();
