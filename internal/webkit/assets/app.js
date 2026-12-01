'use strict';

// Inspectyn local console. All report content is untrusted: it is rendered
// with textContent and SVG attributes only, never as HTML.

const byId = id => document.getElementById(id);
const state = {
  session: null, jobs: [], cache: new Map(), selected: null, active: null, ready: false, submitting: false, canceling: null,
  pollTimer: null, pollBusy: false, selectionRevision: 0, dataRevision: 0, rendered: '', historySignature: '', tab: 'findings',
  visibleFindings: 40, lastAnnouncement: '', composerOpen: true,
  filters: { hidden: new Set(), target: '', query: '' }
};
const form = byId('run-form');
const severities = ['critical', 'high', 'medium', 'low', 'info'];
const severityNames = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', unknown: 'Unknown' };
const kindName = kind => kind === 'recon' ? 'DNS recon' : 'HTTPS scan';
const text = value => value === null || value === undefined ? '' : String(value);
const displayText = value => text(value).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, '');
const make = (tag, className, value) => { const node = document.createElement(tag); if (className) node.className = className; if (value !== undefined) node.textContent = displayText(value); return node; };
const countLabel = (count, singular, plural = `${singular}s`) => `${count} ${count === 1 ? singular : plural}`;
const currentKind = () => form.elements.kind.value;
const targetsFromForm = () => byId('targets').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
const selectedJob = () => state.cache.get(state.selected);
const levelOf = severity => severities.includes(severity) ? severity : 'unknown';
const hostOf = value => { try { return new URL(value).hostname; } catch { return displayText(value); } };
const actionable = finding => finding.state === undefined || finding.state === '' || finding.state === 'Needs review';

/* Theme: follows the system unless the person picks light or dark. */
const themes = ['system', 'light', 'dark'];
const themeLabels = { system: 'System', light: 'Light', dark: 'Dark' };
function readTheme() { try { return themes.includes(localStorage.getItem('inspectyn-theme')) ? localStorage.getItem('inspectyn-theme') : 'system'; } catch { return 'system'; } }
function applyTheme(theme) {
  if (theme === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.dataset.theme = theme;
  byId('theme-toggle').textContent = themeLabels[theme];
  byId('theme-toggle').setAttribute('aria-label', `Theme: ${themeLabels[theme].toLowerCase()}. Change theme`);
}
applyTheme(readTheme());
byId('theme-toggle').addEventListener('click', () => {
  const next = themes[(themes.indexOf(readTheme()) + 1) % themes.length];
  try { localStorage.setItem('inspectyn-theme', next); } catch { /* Storage can be unavailable; the choice then lasts for this page. */ }
  applyTheme(next);
});

function announce(message) {
  if (message === state.lastAnnouncement) return;
  state.lastAnnouncement = message;
  byId('announcements').textContent = message;
}

function timeLabel(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
}

function dateLabel(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'time unavailable';
}

function fullDateLabel(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString([], { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }) : displayText(value);
}

function setConnection(connected, message = '') {
  byId('connection-state').dataset.connected = String(connected);
  byId('connection-state').textContent = connected ? 'Connected' : 'Disconnected';
  byId('connection-error').hidden = connected;
  byId('connection-message').textContent = message;
  state.ready = connected && Boolean(state.session);
  updateFormState();
}

async function api(path, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  const headers = { Accept: 'application/json', ...options.headers };
  if (options.method && options.method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    headers['X-Inspectyn-Token'] = state.session?.token ?? '';
  }
  try {
    const response = await fetch(path, { ...options, headers, credentials: 'same-origin', cache: 'no-store', signal: controller.signal });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(typeof data.error === 'string' ? data.error : `Request failed (${response.status}).`);
      error.status = response.status;
      throw error;
    }
    return data;
  } catch (error) {
    if (error.status) throw error;
    throw new Error("Can't reach the local server. Check that inspectyn-web is still running, then reconnect.");
  } finally { clearTimeout(timer); }
}

/* Composer */
function setComposer(open) {
  state.composerOpen = open;
  byId('composer').hidden = !open;
  byId('collapse-composer').hidden = !open || state.jobs.length === 0;
  byId('new-run').setAttribute('aria-expanded', String(open));
}

function updateMode() {
  const recon = currentKind() === 'recon';
  byId('mode-help').textContent = recon ? 'Looks up DNS records for exact names. Makes no connection to the hosts.' : 'One HTTPS request per target. Redirects are recorded, not followed.';
  byId('target-help').textContent = recon ? 'One hostname or HTTPS origin per line, without a path.' : 'One HTTPS URL per line. Public hosts on port 443 only.';
  byId('targets').placeholder = recon ? 'your-domain.com\napi.your-domain.com' : 'https://your-domain.com\nhttps://api.your-domain.com/health';
  for (const option of form.querySelectorAll('[data-scan-only] input')) option.disabled = recon;
  // Threat intel matches products found by HTTPS scans, so recon never uses it.
  byId('intel').disabled = recon || !state.session?.intel?.available;
  clearTargetError();
  updateFormState();
}

function updateFormState() {
  const button = byId('start-run');
  button.disabled = !state.ready || state.submitting || Boolean(state.active);
  button.textContent = state.submitting ? 'Starting…' : state.active ? 'Run in progress' : `Run ${kindName(currentKind())}`;
  byId('active-notice').hidden = !state.active;
}

function clearTargetError() {
  byId('target-error').hidden = true;
  byId('targets').removeAttribute('aria-invalid');
}

function validateTargets(targets, kind) {
  const maximum = state.session?.maxTargets ?? 20;
  if (targets.length < 1 || targets.length > maximum) return `Enter between 1 and ${maximum} targets, one per line.`;
  const seen = new Set();
  for (const [index, target] of targets.entries()) {
    let url;
    try { url = new URL(kind === 'recon' && !target.includes('://') ? `https://${target}` : target); } catch { return `Target ${index + 1} needs ${kind === 'recon' ? 'a hostname or HTTPS origin' : 'a complete HTTPS URL'}.`; }
    if (target.length > 2048 || /[\s\\\u0000-\u001f\u007f]/.test(target) || url.protocol !== 'https:' || url.username || url.password || url.search || target.includes('?') || target.includes('#') || (url.port && url.port !== '443')) return `Target ${index + 1} must use HTTPS on port 443, without credentials, query strings or fragments.`;
    if (!url.hostname.includes('.') || url.hostname.endsWith('.') || url.hostname.includes(':') || !/^[a-z0-9.-]+$/i.test(url.hostname) || /^(?:\d+\.){3}\d+$/.test(url.hostname)) return `Target ${index + 1} needs a fully qualified DNS hostname. IP addresses and wildcards aren't supported.`;
    if (kind === 'recon' && url.pathname !== '/') return `Target ${index + 1} has a path. DNS recon takes a hostname or HTTPS origin only.`;
    if (seen.has(url.href)) return `Target ${index + 1} repeats an earlier target.`;
    seen.add(url.href);
  }
  return '';
}

function renderIntelOption(intel) {
  const checkbox = byId('intel');
  const sources = Array.isArray(intel?.sources) ? intel.sources : [];
  checkbox.disabled = !intel?.available || currentKind() === 'recon';
  checkbox.checked = Boolean(intel?.available);
  const chip = byId('intel-state');
  chip.hidden = !sources.length;
  if (!sources.length) { byId('intel-help').textContent = 'Start inspectyn-web with --kev, --epss or --intel to enable'; return; }
  const stale = sources.filter(source => source.stale).length;
  chip.textContent = `Intel: ${countLabel(sources.length, 'file')}${stale ? `, ${stale} stale` : ''}`;
  byId('intel-help').textContent = `${sources.map(source => `${source.kind} (${source.snapshotDate ? source.snapshotDate.slice(0, 10) : 'undated'}${source.stale ? ', stale' : ''})`).join(', ')}. Read locally.`;
}

/* History */
function jobStatus(job) {
  if (job.state === 'running') return { label: state.canceling === job.id ? 'Canceling' : 'Running', tone: 'running' };
  if (job.state === 'canceled') return { label: 'Canceled', tone: 'warning' };
  if (job.state === 'failed') return { label: 'Failed', tone: 'error' };
  if (job.exitCode === 2) return { label: 'Incomplete', tone: 'warning' };
  if (job.exitCode === 1) return { label: 'Gate reached', tone: 'warning' };
  return { label: 'Completed', tone: 'success' };
}

function saveJob(job) {
  if (!job || typeof job.id !== 'string') throw new Error('The local server returned an invalid run.');
  state.cache.set(job.id, job);
  const previous = state.jobs.findIndex(item => item.id === job.id);
  if (previous >= 0) state.jobs[previous] = job;
  else state.jobs.unshift(job);
  state.active = state.jobs.find(item => item.state === 'running')?.id ?? null;
  if (state.canceling === job.id && job.state !== 'running') state.canceling = null;
  updateFormState();
  renderHistory();
}

function renderHistory() {
  const signature = JSON.stringify([state.selected, state.canceling, state.jobs.map(job => [job.id, job.kind, job.targets, job.state, job.createdAt, job.exitCode])]);
  if (signature === state.historySignature) return;
  state.historySignature = signature;
  const focusedId = byId('history-list').contains(document.activeElement) ? document.activeElement.dataset.jobId : null;
  const items = state.jobs.map(job => {
    const item = make('li');
    const button = make('button', 'history-button');
    button.type = 'button';
    button.dataset.jobId = job.id;
    button.setAttribute('aria-current', String(job.id === state.selected));
    const targets = Array.isArray(job.targets) ? job.targets : [];
    const status = jobStatus(job);
    const dot = make('span', 'history-dot');
    dot.dataset.tone = status.tone;
    const name = targets.length === 1 ? hostOf(targets[0]) : countLabel(targets.length, 'target');
    button.append(dot, make('span', 'history-name', name), make('span', 'history-time', timeLabel(job.createdAt)), make('span', 'history-meta', `${job.kind === 'recon' ? 'DNS recon' : 'HTTPS scan'}, ${status.label.toLowerCase()}`));
    button.addEventListener('click', () => void selectJob(job.id));
    item.append(button);
    return item;
  });
  byId('history-list').replaceChildren(...items);
  if (focusedId) [...byId('history-list').querySelectorAll('button')].find(button => button.dataset.jobId === focusedId)?.focus({ preventScroll: true });
  byId('history-empty').hidden = state.jobs.length > 0;
  byId('history-count').textContent = state.jobs.length ? `${state.jobs.length}/${state.session?.historyLimit ?? 10}` : '';
}

function resetResultView() {
  state.tab = 'findings';
  state.visibleFindings = 40;
  state.rendered = '';
  state.filters = { hidden: new Set(), target: '', query: '' };
  byId('finding-search').value = '';
  surfaceState.signature = '';
}

async function selectJob(id) {
  const revision = ++state.selectionRevision;
  state.selected = id;
  resetResultView();
  setComposer(false);
  renderHistory();
  if (state.cache.has(id)) renderJob(state.cache.get(id));
  else {
    const summary = state.jobs.find(job => job.id === id);
    if (summary) renderJob(summary);
  }
  try {
    const job = await api(`/api/jobs/${encodeURIComponent(id)}`);
    saveJob(job);
    if (revision !== state.selectionRevision) return;
    renderJob(job);
  } catch (error) {
    if (revision !== state.selectionRevision) return;
    byId('job-error').textContent = error.message;
    byId('job-error').hidden = false;
    byId('job-output').hidden = false;
    byId('empty-output').hidden = true;
    announce(error.message);
  }
}

/* Small rendering helpers */
function detailList(entries, className = 'details') {
  const dl = make('dl', className);
  for (const [label, value] of entries) {
    if (value === undefined || value === null || value === '') continue;
    dl.append(make('dt', '', label), make('dd', '', Array.isArray(value) ? value.join('\n') : value));
  }
  return dl;
}

function rawContext(label, value) {
  const detail = make('details', 'raw');
  detail.append(make('summary', '', label), make('pre', '', JSON.stringify(value, null, 2)));
  return detail;
}

function severityTag(severity) {
  const tag = make('span', 'sev-pill', severityNames[levelOf(severity)] || displayText(severity));
  tag.dataset.level = levelOf(severity);
  return tag;
}

// Short, plain tags that say what kind of problem a finding is.
function findingTags(finding) {
  const id = text(finding.ruleId);
  const tags = [];
  if (id.startsWith('INSPECTYN_EXPLOITED_TECH')) tags.push(['Known exploited', !id.endsWith('OUTSIDE_RANGE')], [id.endsWith('VERSION_MATCH') ? 'Version match' : id.endsWith('EXPOSED') ? 'Version unknown' : 'Outside range', false]);
  else if (id.startsWith('INSPECTYN_DNS_DANGLING')) tags.push(['Dangling DNS', true]);
  else if (id.startsWith('INSPECTYN_TLS')) tags.push(['TLS', false]);
  else if (/_(HSTS|CSP|FRAMING|NOSNIFF|CONTENT_TYPE)/.test(id)) tags.push(['Headers', false]);
  else if (/_(SPF|DMARC)/.test(id)) tags.push(['Mail policy', false]);
  else if (id.includes('_COOKIE')) tags.push(['Cookies', false]);
  else if (id.includes('SECURITY_TXT')) tags.push(['security.txt', false]);
  else if (id.includes('_HTTP_')) tags.push(['HTTP', false]);
  else if (id.includes('_DNS_')) tags.push(['DNS', false]);
  return tags.map(([label, alert]) => make('span', `chip-tag${alert ? ' alert' : ''}`, label));
}

function countSeverities(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  for (const finding of findings) counts[levelOf(finding.severity)]++;
  return counts;
}

/* Verdict: one sentence that states the situation, then the facts behind it. */
function verdictFor(report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const threat = report.threatContext;
  const inRange = findings.filter(finding => finding.ruleId === 'INSPECTYN_EXPLOITED_TECH_VERSION_MATCH');
  const exposed = findings.filter(finding => finding.ruleId === 'INSPECTYN_EXPLOITED_TECH_EXPOSED');
  const dangling = findings.filter(finding => finding.ruleId === 'INSPECTYN_DNS_DANGLING_CANDIDATE');
  const serious = findings.filter(finding => actionable(finding) && ['critical', 'high'].includes(finding.severity));
  const review = findings.filter(finding => actionable(finding) && ['medium', 'low'].includes(finding.severity));
  if (inRange.length) return { level: 'critical', text: `${countLabel(inRange.length, 'exposed product')} ${inRange.length === 1 ? 'sits' : 'sit'} in a known-exploited version range.` };
  if (dangling.length) return { level: 'high', text: `${countLabel(dangling.length, 'hostname')} may point at an unclaimed resource.` };
  if (exposed.length) return { level: 'high', text: `${countLabel(exposed.length, 'exposed product')} ${exposed.length === 1 ? 'has' : 'have'} known-exploited vulnerabilities. The versions couldn't be confirmed.` };
  if (serious.length) return { level: 'high', text: `${countLabel(serious.length, 'high-severity finding')} ${serious.length === 1 ? 'needs' : 'need'} review.` };
  if (review.length) return { level: review.some(finding => finding.severity === 'medium') ? 'medium' : 'low', text: `Nothing high-severity. ${countLabel(review.length, 'lower-severity item')} to review.` };
  if (threat && !threat.candidates?.length) return { level: 'clear', text: 'Nothing flagged, and no observed product matched your threat intel.' };
  return { level: 'clear', text: 'Nothing flagged in the checks you ran.' };
}

function verdictContext(job, report) {
  const context = report.context ?? {};
  const parts = [`Checked ${countLabel(report.targets?.length ?? 0, 'target')}`];
  const extras = [];
  if (context.dnsDetails) extras.push('DNS details');
  if (context.pageAnalysis) extras.push('page analysis');
  if (context.securityTxt) extras.push('security.txt');
  if (extras.length) parts.push(` with ${extras.length > 1 ? `${extras.slice(0, -1).join(', ')} and ${extras[extras.length - 1]}` : extras[0]}`);
  parts.push('.');
  const threat = report.threatContext;
  if (threat) parts.push(` Threat intel came from ${countLabel(threat.sources?.length ?? 0, 'local file')}${threat.summary?.staleSources ? `, ${threat.summary.staleSources} of them stale` : ''}.`);
  else if (job.kind === 'scan') parts.push(' Threat intel wasn\'t applied.');
  if (!report.complete) parts.push(' Some checks didn\'t finish, so this result is incomplete.');
  else parts.push(' This covers only these checks; it isn\'t proof the targets are secure.');
  return parts.join('');
}

function renderVerdict(job, report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const verdict = verdictFor(report);
  byId('verdict').hidden = false;
  byId('verdict').dataset.level = verdict.level;
  byId('verdict-text').textContent = verdict.text;
  byId('verdict-context').textContent = verdictContext(job, report);
  const counts = countSeverities(findings);
  const spectrum = byId('spectrum');
  const segments = severities.filter(level => counts[level]).map(level => { const span = make('span', `sev-${level}`); span.style.flexGrow = String(counts[level]); return span; });
  spectrum.replaceChildren(...segments);
  spectrum.setAttribute('aria-label', severities.map(level => `${counts[level]} ${severityNames[level].toLowerCase()}`).join(', '));
  byId('spectrum-legend').replaceChildren(...severities.map(level => { const item = make('li', `sev-${level}`); item.append(make('strong', '', counts[level]), document.createTextNode(severityNames[level])); return item; }));
}

/* Needs attention: the few things to act on first, linked to their detail. */
function attentionItems(report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const priority = finding => {
    if (finding.ruleId === 'INSPECTYN_EXPLOITED_TECH_VERSION_MATCH') return 0;
    if (finding.ruleId === 'INSPECTYN_DNS_DANGLING_CANDIDATE') return 1;
    if (finding.ruleId === 'INSPECTYN_EXPLOITED_TECH_EXPOSED') return 2;
    return 3 + ['critical', 'high', 'medium', 'low', 'info', 'unknown'].indexOf(levelOf(finding.severity));
  };
  return findings.map((finding, index) => ({ finding, index })).filter(item => actionable(item.finding) && item.finding.severity !== 'info')
    .sort((a, b) => priority(a.finding) - priority(b.finding) || a.index - b.index).slice(0, 6);
}

function renderAttention(report) {
  const items = attentionItems(report);
  const list = byId('attention-list');
  byId('attention-count').textContent = items.length ? String(items.length) : '';
  if (!items.length) { list.replaceChildren(make('li', 'attention-empty', 'Nothing needs action from these checks. The Findings tab lists informational observations.')); return; }
  list.replaceChildren(...items.map(({ finding, index }) => {
    const item = make('li', 'attention-card');
    const button = make('button');
    button.type = 'button';
    const tags = make('span', 'tag-row');
    tags.append(severityTag(finding.severity), ...findingTags(finding).slice(0, 1));
    button.append(tags, make('span', 'attention-title', finding.title), make('span', 'attention-where', hostOf(finding.target)));
    button.addEventListener('click', () => openFinding(index));
    item.append(button);
    return item;
  }));
}

function openFinding(index) {
  state.filters = { hidden: new Set(), target: '', query: '' };
  byId('finding-search').value = '';
  state.visibleFindings = Math.max(state.visibleFindings, index + 1);
  const report = selectedJob()?.report;
  if (report) renderFindings(report);
  setTab('findings');
  const node = byId(`finding-${index}`);
  if (node) { node.open = true; node.scrollIntoView({ block: 'center', behavior: 'smooth' }); node.querySelector('summary')?.focus({ preventScroll: true }); }
}

function renderPreview(report) {
  const surface = report.surface;
  const container = byId('preview-map');
  const summary = surface?.summary ?? {};
  byId('preview-stats').replaceChildren(...[['Hosts', summary.hosts], ['Providers', summary.providers], ['Third-party origins', summary.thirdPartyOrigins], ['Related names', summary.relatedNames]].map(([label, value]) => { const row = make('div'); row.append(make('dt', '', label), make('dd', '', value ?? 0)); return row; }));
  if (!surface?.nodes?.length) { container.replaceChildren(make('p', 'muted small', 'No relationships were recorded.')); return; }
  // The preview answers "what fronts these hosts and what runs on them"; the full map has the rest.
  const hidden = new Set(['name', 'origin', 'address', 'alias', 'certificate', 'nameserver', 'mailserver']);
  container.replaceChildren(drawMap(surface, { compact: true, hidden }).svg);
}

/* Findings */
function renderSeverityFilters(findings) {
  const counts = countSeverities(findings);
  const chips = severities.filter(level => counts[level]).map(level => {
    const chip = make('button', 'chip', `${severityNames[level]} ${counts[level]}`);
    chip.type = 'button';
    chip.style.setProperty('--swatch', `var(--sev-${level})`);
    chip.setAttribute('aria-pressed', String(!state.filters.hidden.has(level)));
    chip.addEventListener('click', () => {
      if (state.filters.hidden.has(level)) state.filters.hidden.delete(level); else state.filters.hidden.add(level);
      renderFindings(selectedJob().report);
    });
    return chip;
  });
  byId('severity-filters').replaceChildren(...chips);
  const select = byId('target-filter');
  const targets = [...new Set(findings.map(finding => finding.target))];
  const current = state.filters.target;
  select.replaceChildren(make('option', '', 'All targets'), ...targets.map(target => { const option = make('option', '', target); option.value = target; return option; }));
  select.firstChild.value = '';
  select.value = targets.includes(current) ? current : '';
}

function renderFindings(report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  renderSeverityFilters(findings);
  const query = state.filters.query.toLowerCase();
  const visible = findings.map((finding, index) => ({ finding, index })).filter(({ finding }) =>
    !state.filters.hidden.has(levelOf(finding.severity)) && (!state.filters.target || finding.target === state.filters.target) &&
    (!query || [finding.title, finding.ruleId, finding.target, finding.evidence].some(value => text(value).toLowerCase().includes(query))));
  const order = level => [...severities, 'unknown'].indexOf(level);
  visible.sort((a, b) => order(levelOf(a.finding.severity)) - order(levelOf(b.finding.severity)) || a.index - b.index);
  const nodes = [];
  let lastLevel = '';
  for (const { finding, index } of visible.slice(0, state.visibleFindings)) {
    const level = levelOf(finding.severity);
    if (level !== lastLevel) { nodes.push(make('h4', 'label group-heading', `${severityNames[level]} (${visible.filter(item => levelOf(item.finding.severity) === level).length})`)); lastLevel = level; }
    const detail = make('details', 'finding');
    detail.id = `finding-${index}`;
    const summary = make('summary');
    const head = make('span', 'tag-row');
    head.append(severityTag(finding.severity), ...findingTags(finding));
    summary.append(head, make('span', 'finding-title', finding.title), make('span', 'finding-state', finding.state || 'Needs review'), make('span', 'finding-where', finding.target));
    const body = make('dl', 'finding-body');
    const evidence = make('div');
    const evidenceValue = make('dd');
    evidenceValue.append(make('div', 'evidence-block', finding.evidence || 'No evidence text supplied.'));
    evidence.append(make('dt', '', 'Evidence'), evidenceValue);
    const fix = make('div');
    fix.append(make('dt', '', 'What to do'), make('dd', '', finding.remediation || 'No remediation text supplied.'));
    const rule = make('div');
    const code = make('dd');
    code.append(make('code', 'chip-tag', finding.ruleId));
    rule.append(make('dt', '', 'Rule'), code);
    body.append(evidence, fix, rule);
    detail.append(summary, body);
    nodes.push(detail);
  }
  if (!findings.length) nodes.push(make('p', 'empty-note', report.complete ? 'No findings from these checks. Review the evidence and coverage before drawing conclusions.' : 'No findings from the checks that finished. This run is incomplete; see the checks that didn\'t finish above.'));
  else if (!visible.length) nodes.push(make('p', 'empty-note', 'No findings match these filters.'));
  byId('findings-list').replaceChildren(...nodes);
  byId('show-more').hidden = visible.length <= state.visibleFindings;
  byId('show-more').textContent = `Show ${Math.min(40, visible.length - state.visibleFindings)} more`;
}

/* Threat context */
const assessmentLabels = { 'in-range': 'Version in range', 'not-assessable': 'Version unknown', 'outside-range': 'Outside range' };

function renderThreat(report, job) {
  const threat = report.threatContext;
  const nodes = [];
  if (!threat) {
    const message = job.kind === 'recon' ? 'Threat context needs an HTTPS scan, which identifies the products a host runs.' : state.session?.intel?.available ? 'Threat intel wasn\'t applied to this run. Turn on Threat intel in the run options to match products against your files.' : 'No threat intel was applied. Start inspectyn-web with --kev, --epss or --intel to match observed products against local KEV, EPSS or exploited-tech files.';
    nodes.push(make('p', 'empty-note', message));
    byId('threat-list').replaceChildren(...nodes);
    return;
  }
  nodes.push(make('p', 'threat-statement', threat.statement));
  const table = make('table', 'sources');
  const head = make('tr');
  for (const label of ['Source', 'File', 'Snapshot', 'Entries', 'SHA-256']) head.append(make('th', '', label));
  table.append(head);
  for (const source of threat.sources ?? []) {
    const row = make('tr');
    const snapshot = make('td', source.stale ? 'stale' : '', `${source.snapshotDate ? source.snapshotDate.slice(0, 10) : 'Undated'}${source.ageDays !== undefined ? ` (${countLabel(source.ageDays, 'day')} old)` : ''}${source.stale ? ', stale' : ''}`);
    const hash = make('td');
    hash.append(make('code', '', `${text(source.sha256).slice(0, 16)}…`));
    hash.title = text(source.sha256);
    row.append(make('td', '', source.kind), make('td', '', source.file), snapshot, make('td', '', source.entries), hash);
    table.append(row);
  }
  const sourcesPanel = make('div', 'panel sources-panel');
  sourcesPanel.append(table);
  nodes.push(sourcesPanel);
  const candidates = Array.isArray(threat.candidates) ? threat.candidates : [];
  if (!candidates.length) nodes.push(make('p', 'empty-note', 'No observed product matched the supplied intel. That doesn\'t mean the hosts are free of exploited vulnerabilities.'));
  candidates.forEach((candidate, index) => {
    const card = make('details', 'candidate');
    card.id = `candidate-${index}`;
    const summary = make('summary');
    const badge = make('span', 'sev-pill assessment', assessmentLabels[candidate.assessment] || candidate.assessment);
    badge.dataset.assessment = candidate.assessment;
    const title = make('span');
    title.append(make('span', 'candidate-cve', candidate.cve), document.createTextNode(' '), make('span', 'candidate-product', `${candidate.technology}${candidate.version ? ` ${candidate.version}` : ''}`));
    const tags = make('span', 'candidate-tags');
    if (candidate.kev) tags.append(make('span', `chip-tag${candidate.kev.knownRansomwareUse === 'Known' ? ' alert' : ''}`, candidate.kev.knownRansomwareUse === 'Known' ? 'KEV, ransomware' : 'KEV'));
    if (candidate.epss) tags.append(make('span', 'chip-tag', `EPSS ${Number(candidate.epss.score).toFixed(2)}`));
    for (const actor of (candidate.actors ?? []).slice(0, 2)) tags.append(make('span', 'chip-tag', actor.name));
    summary.append(badge, title, tags, make('span', 'candidate-where', candidate.target));
    const entries = [['Vulnerability', candidate.vulnerability], ['Named in intel as', `${candidate.intelVendor} ${candidate.intelProduct}`], ['How it matched', candidate.method === 'cpe' ? 'CPE vendor and product' : 'Vendor and product name'], ['Assessment', candidate.assessmentReason]];
    if (candidate.affectedVersions?.length) entries.push(['Affected ranges', candidate.affectedVersions.map(range => [range.introduced && `from ${range.introduced}`, range.fixed && `fixed in ${range.fixed}`, range.lastAffected && `last affected ${range.lastAffected}`].filter(Boolean).join(', ')).join('\n')]);
    if (candidate.kev) entries.push(['KEV', `Added ${candidate.kev.dateAdded || 'on an unknown date'}. Ransomware use: ${candidate.kev.knownRansomwareUse || 'not stated'}.`]);
    if (candidate.epss) entries.push(['EPSS', `${Number(candidate.epss.score).toFixed(4)}, percentile ${(Number(candidate.epss.percentile) * 100).toFixed(1)}${candidate.epss.date ? ` (${candidate.epss.date.slice(0, 10)})` : ''}`]);
    if (candidate.actors?.length) entries.push(['Actors', candidate.actors.map(actor => `${actor.name}${actor.attribution?.state ? ` (${actor.attribution.state}${actor.attribution.source ? `, ${actor.attribution.source}` : ''})` : ''}`).join('\n')]);
    entries.push(['Briefing', candidate.briefing]);
    const body = make('div', 'candidate-body');
    body.append(detailList(entries));
    card.append(summary, body);
    nodes.push(card);
  });
  byId('threat-list').replaceChildren(...nodes);
}

/* Surface map: layered columns of labelled boxes; edges attach to box sides. */
const surfaceColumns = [['provider', 'nameserver', 'mailserver'], ['host'], ['address', 'alias', 'certificate'], ['technology', 'origin', 'name', 'more']];
const columnHeadings = ['Providers and DNS', 'Hosts', 'Addresses and certificates', 'Software, origins and names'];
const surfaceTypeLabels = { host: 'Hosts', provider: 'Providers', nameserver: 'Nameservers', mailserver: 'Mail servers', address: 'Addresses', alias: 'DNS aliases', certificate: 'Certificates', technology: 'Technologies', origin: 'Third-party origins', name: 'Related names', more: 'Grouped names' };
const edgeLabels = { 'resolves-to': 'resolves to', aliases: 'is an alias of', presents: 'presents', covers: 'covers', 'delegated-to': 'is delegated to', 'mail-via': 'receives mail via', 'served-by': 'is served by', 'protected-by': 'is protected by', 'hosted-on': 'is hosted on', 'dns-by': 'uses DNS from', 'mail-by': 'uses mail from', 'certificate-by': 'has a certificate from', runs: 'runs', 'loads-from': 'loads content from', 'redirects-to': 'redirects to' };
const surfaceState = { hidden: new Set(), selected: null, signature: '', zoom: 1, expanded: new Set() };
const SVG = 'http://www.w3.org/2000/svg';
const svgNode = (tag, attributes = {}) => { const node = document.createElementNS(SVG, tag); for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value)); return node; };
const NAME_GROUP_LIMIT = 6;

// Collapse long "covers" lists into one grouped node per certificate.
function groupedSurface(surface, expanded) {
  const nodes = new Map(surface.nodes.map(node => [node.id, node]));
  const covers = new Map();
  for (const edge of surface.edges) {
    if (edge.type === 'covers' && nodes.get(edge.to)?.type === 'name') {
      if (!covers.has(edge.from)) covers.set(edge.from, []);
      covers.get(edge.from).push(edge.to);
    }
  }
  const hiddenNames = new Set();
  const extraNodes = [];
  const extraEdges = [];
  for (const [certificate, names] of covers) {
    if (names.length <= NAME_GROUP_LIMIT + 1 || expanded.has(certificate)) continue;
    const rest = names.slice(NAME_GROUP_LIMIT);
    rest.forEach(name => hiddenNames.add(name));
    const id = `more:${certificate}`;
    extraNodes.push({ id, type: 'more', label: `${rest.length} more names`, attributes: { certificate }, group: certificate });
    extraEdges.push({ from: certificate, to: id, type: 'covers' });
  }
  const stillLinked = new Set();
  for (const edge of surface.edges) if (!(edge.type === 'covers' && hiddenNames.has(edge.to))) { stillLinked.add(edge.to); stillLinked.add(edge.from); }
  return {
    nodes: [...surface.nodes.filter(node => !hiddenNames.has(node.id) || stillLinked.has(node.id)), ...extraNodes],
    edges: [...surface.edges.filter(edge => !(edge.type === 'covers' && hiddenNames.has(edge.to))), ...extraEdges]
  };
}

function drawMap(surface, options = {}) {
  const compact = Boolean(options.compact);
  const hidden = options.hidden ?? new Set();
  const graph = groupedSurface(surface, options.expanded ?? new Set());
  const visible = graph.nodes.filter(node => !hidden.has(node.type) && !(node.type === 'more' && hidden.has('name')));
  const visibleIds = new Set(visible.map(node => node.id));
  const nodeById = new Map(visible.map(node => [node.id, node]));
  const edges = graph.edges.filter(edge => visibleIds.has(edge.from) && visibleIds.has(edge.to));
  const columnOf = {};
  surfaceColumns.forEach((types, index) => types.forEach(type => { columnOf[type] = index; }));
  const columns = surfaceColumns.map(() => []);
  for (const node of visible) if (columnOf[node.type] !== undefined) columns[columnOf[node.type]].push(node);
  const neighbours = new Map();
  for (const edge of edges) {
    for (const [a, b] of [[edge.from, edge.to], [edge.to, edge.from]]) {
      if (!neighbours.has(a)) neighbours.set(a, []);
      neighbours.get(a).push(b);
    }
  }
  const order = new Map();
  columns[1].sort((a, b) => a.label.localeCompare(b.label)).forEach((node, index) => order.set(node.id, index / Math.max(1, columns[1].length - 1)));
  const barycentre = node => { const values = (neighbours.get(node.id) ?? []).map(id => order.get(id)).filter(value => value !== undefined); return values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : 2; };
  for (const index of [0, 2, 3]) {
    const rank = type => surfaceColumns[index].indexOf(type);
    columns[index].sort((a, b) => rank(a.type) - rank(b.type) || barycentre(a) - barycentre(b) || a.label.localeCompare(b.label));
    columns[index].forEach((node, position) => order.set(node.id, position / Math.max(1, columns[index].length - 1)));
  }
  const used = columns.map((column, index) => ({ column, index })).filter(entry => entry.column.length);
  const boxWidth = compact ? 150 : 206, boxHeight = compact ? 20 : 24, rowHeight = compact ? 26 : 32, gap = compact ? 44 : 64, top = compact ? 8 : 40, side = 12;
  const tallest = Math.max(1, ...used.map(entry => entry.column.length));
  const width = side * 2 + used.length * boxWidth + Math.max(0, used.length - 1) * gap;
  const height = top + tallest * rowHeight + 10;
  const position = new Map();
  const columnX = new Map();
  used.forEach((entry, slot) => {
    const x = side + slot * (boxWidth + gap);
    columnX.set(entry.index, x);
    const offset = (tallest - entry.column.length) * rowHeight / 2;
    entry.column.forEach((node, row) => position.set(node.id, { x, y: top + offset + row * rowHeight, column: entry.index }));
  });
  const svg = svgNode('svg', { viewBox: `0 0 ${width} ${height}`, width, height, class: `surface-svg${compact ? ' compact' : ''}`, role: compact ? 'img' : 'group', 'aria-label': compact ? 'Surface map preview' : 'Attack surface map' });
  if (!compact) used.forEach(entry => { const heading = svgNode('text', { x: columnX.get(entry.index), y: 20, class: 'column-heading' }); heading.textContent = columnHeadings[entry.index]; svg.append(heading); });
  const selected = options.selected;
  const linked = new Set(selected ? [selected, ...(neighbours.get(selected) ?? [])] : []);
  const edgeLayer = svgNode('g');
  for (const edge of edges) {
    const a = position.get(edge.from), b = position.get(edge.to);
    if (!a || !b || a.column === b.column) continue;
    const [left, right] = a.column < b.column ? [a, b] : [b, a];
    const x1 = left.x + boxWidth, y1 = left.y + boxHeight / 2, x2 = right.x, y2 = right.y + boxHeight / 2, middle = (x1 + x2) / 2;
    const active = selected && (edge.from === selected || edge.to === selected);
    const farType = nodeById.get(a.column === 1 ? edge.to : edge.from)?.type ?? 'host';
    const path = svgNode('path', { d: `M${x1} ${y1} C${middle} ${y1} ${middle} ${y2} ${x2} ${y2}`, class: `edge t-${farType}${active ? ' active' : selected ? ' dim' : ''}` });
    const title = svgNode('title');
    title.textContent = edgeLabels[edge.type] || edge.type;
    path.append(title);
    edgeLayer.append(path);
  }
  const nodeLayer = svgNode('g');
  const maxChars = Math.floor((boxWidth - 18) / (compact ? 6 : 6.7));
  for (const node of visible) {
    const point = position.get(node.id);
    if (!point) continue;
    const classes = ['node', `t-${node.type}`];
    if (node.inScope) classes.push('in-scope');
    if (node.attributes?.dangling) classes.push('dangling');
    if (node.type === 'origin' && node.attributes?.scheme === 'http') classes.push('insecure');
    if (selected && !linked.has(node.id)) classes.push('dim');
    if (node.id === selected) classes.push('selected');
    const label = displayText(node.label);
    const group = svgNode('g', { class: classes.join(' '), transform: `translate(${point.x} ${point.y})` });
    if (!compact) { group.setAttribute('tabindex', '0'); group.setAttribute('role', 'button'); group.setAttribute('aria-label', `${surfaceTypeLabels[node.type] || node.type}: ${label}`); group.dataset.id = node.id; }
    const title = svgNode('title');
    title.textContent = label;
    group.append(title, svgNode('rect', { width: boxWidth, height: boxHeight, rx: 4 }), svgNode('rect', { class: 'stripe', width: 3, height: boxHeight - 10, x: 6, y: 5, rx: 1.5 }));
    const textNode = svgNode('text', { x: 14, y: boxHeight / 2 + 4 });
    textNode.textContent = label.length > maxChars ? `${label.slice(0, maxChars - 1)}…` : label;
    group.append(textNode);
    if (options.onSelect) {
      group.addEventListener('click', () => options.onSelect(node));
      group.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); options.onSelect(node); } });
    }
    nodeLayer.append(group);
  }
  svg.append(edgeLayer, nodeLayer);
  return { svg, width, height };
}

function renderSurface(report) {
  const surface = report.surface;
  if (!surface?.nodes?.length) {
    byId('surface-highlights').replaceChildren();
    byId('surface-filters').replaceChildren();
    byId('surface-canvas').replaceChildren(make('p', 'empty-note', 'No relationships were recorded for this run.'));
    byId('surface-detail').replaceChildren();
    return;
  }
  const signature = `${state.selected}:${surface.nodes.length}:${surface.edges.length}`;
  if (surfaceState.signature !== signature) {
    Object.assign(surfaceState, { signature, selected: null, hidden: new Set(), zoom: 0, expanded: new Set() });
  }
  byId('surface-highlights').replaceChildren(...(surface.highlights ?? []).map(highlight => make('li', '', highlight)));
  renderSurfaceFilters(surface);
  drawSurface();
  renderSurfaceDetail();
}

function renderSurfaceFilters(surface) {
  const counts = {};
  for (const node of surface.nodes) counts[node.type] = (counts[node.type] ?? 0) + 1;
  const chips = Object.keys(surfaceTypeLabels).filter(type => counts[type]).map(type => {
    const label = make('label', `type-filter t-${type}`);
    const input = make('input');
    input.type = 'checkbox';
    input.checked = !surfaceState.hidden.has(type);
    input.addEventListener('change', () => { if (input.checked) surfaceState.hidden.delete(type); else surfaceState.hidden.add(type); drawSurface(); });
    label.append(input, make('span', 'swatch'), make('span', '', `${surfaceTypeLabels[type]} ${counts[type]}`));
    return label;
  });
  const fieldset = byId('surface-filters');
  fieldset.replaceChildren(make('legend', 'sr-only', 'Show node types'), ...chips);
  if (surface.truncated) fieldset.append(make('span', 'muted small', 'The map reached its size limit; the JSON report lists what was kept.'));
}

function selectSurfaceNode(node) {
  if (node.type === 'more') { surfaceState.expanded.add(node.group); drawSurface(); return; }
  surfaceState.selected = surfaceState.selected === node.id ? null : node.id;
  drawSurface();
  renderSurfaceDetail();
  byId('surface-canvas').querySelector(`[data-id="${CSS.escape(node.id)}"]`)?.focus({ preventScroll: true });
}

function drawSurface() {
  const surface = selectedJob()?.report?.surface;
  if (!surface) return;
  const canvas = byId('surface-canvas');
  const drawn = drawMap(surface, { hidden: surfaceState.hidden, selected: surfaceState.selected, expanded: surfaceState.expanded, onSelect: selectSurfaceNode });
  // Fit once the canvas is visible; a hidden tab has no width to fit to.
  if (!surfaceState.zoom && canvas.clientWidth) surfaceState.zoom = Math.min(1, Math.max(0.45, (canvas.clientWidth - 2) / drawn.width));
  const zoom = surfaceState.zoom || 1;
  drawn.svg.setAttribute('width', String(Math.round(drawn.width * zoom)));
  drawn.svg.setAttribute('height', String(Math.round(drawn.height * zoom)));
  canvas.replaceChildren(drawn.svg);
}

function relatedFindings(host) {
  const report = selectedJob()?.report;
  return (report?.findings ?? []).map((finding, index) => ({ finding, index })).filter(({ finding }) => hostOf(finding.target) === host);
}

function renderSurfaceDetail() {
  const surface = selectedJob()?.report?.surface;
  const panel = byId('surface-detail');
  const node = surface?.nodes.find(item => item.id === surfaceState.selected);
  if (!node) { panel.replaceChildren(make('p', 'muted small', 'Select a node to see its evidence and connections. Grouped names expand when selected.')); return; }
  const nodes = new Map(surface.nodes.map(item => [item.id, item]));
  const entries = [['Type', surfaceTypeLabels[node.type] || node.type], ['Category', node.category], ['Scope', node.inScope ? 'Configured target' : 'Related asset, not scanned']];
  for (const [key, value] of Object.entries(node.attributes ?? {})) entries.push([key, value]);
  const connections = make('ul', 'connection-list');
  const edges = surface.edges.filter(edge => edge.from === node.id || edge.to === node.id);
  for (const edge of edges.slice(0, 60)) {
    const other = nodes.get(edge.from === node.id ? edge.to : edge.from);
    const item = make('li');
    const phrase = edgeLabels[edge.type] || edge.type;
    const link = make('button', '', other?.label ?? 'unknown');
    link.type = 'button';
    if (other) link.addEventListener('click', () => { surfaceState.selected = other.id; drawSurface(); renderSurfaceDetail(); });
    if (edge.from === node.id) item.append(document.createTextNode(`${phrase[0].toUpperCase()}${phrase.slice(1)} `), link);
    else item.append(link, document.createTextNode(` ${phrase} this`));
    connections.append(item);
  }
  if (edges.length > 60) connections.append(make('li', 'muted', `${edges.length - 60} more`));
  const parts = [make('h4', '', node.label), detailList(entries), make('h4', 'node-related', countLabel(edges.length, 'connection')), connections];
  if (node.type === 'host') {
    const related = relatedFindings(node.label);
    if (related.length) {
      const list = make('ul', 'connection-list');
      for (const { finding, index } of related.slice(0, 12)) {
        const item = make('li');
        const link = make('button', '', `${severityNames[levelOf(finding.severity)]}: ${finding.title}`);
        link.type = 'button';
        link.addEventListener('click', () => openFinding(index));
        item.append(link);
        list.append(item);
      }
      parts.push(make('h4', 'node-related', countLabel(related.length, 'finding')), list);
    }
  }
  panel.replaceChildren(...parts);
}

function zoomBy(factor) {
  if (!surfaceState.zoom) return;
  surfaceState.zoom = Math.min(2, Math.max(0.35, surfaceState.zoom * factor));
  drawSurface();
}

/* Technologies */
function renderTechnologies(report) {
  const groups = (report.observations ?? []).filter(observation => observation.technologies?.length);
  if (!groups.length) { byId('technologies-list').replaceChildren(make('p', 'empty-note', report.kind === 'scan' ? 'No technologies were identified from the available evidence.' : 'DNS recon only identifies providers from DNS answers, and none matched.')); return; }
  const nodes = [make('p', 'muted small', 'Identified from the response already received and from DNS answers. These are observations, not vulnerability claims.')];
  for (const observation of groups) {
    const group = make('section', 'tech-group');
    const table = make('table', 'tech-table');
    const head = make('tr');
    for (const label of ['Technology', 'Category', 'Confidence', 'Evidence']) head.append(make('th', '', label));
    table.append(head);
    for (const technology of observation.technologies) {
      const row = make('tr');
      const confidence = make('td', 'confidence', technology.confidence);
      confidence.dataset.level = technology.confidence;
      const evidence = make('td', 'tech-evidence', (technology.evidence ?? []).join('\n'));
      row.append(make('td', '', `${technology.name}${technology.version ? ` ${technology.version}` : ''}`), make('td', '', technology.category), confidence, evidence);
      table.append(row);
    }
    group.classList.add('panel');
    group.append(make('div', 'panel-head', observation.url || observation.hostname), table);
    nodes.push(group);
  }
  byId('technologies-list').replaceChildren(...nodes);
}

/* Evidence */
const observationStatus = value => ({ ok: 'Observed', present: 'Received', absent: 'Not found', error: 'Failed', skipped: 'Not requested', invalid: 'Needs review' })[value] || displayText(value || 'Not available');
const yesNo = value => value ? 'Yes' : 'No';
const pageReasons = { DISABLED: 'Page analysis was off for this run.', NO_CONTENT: 'The response had no content.', REDIRECT: 'Redirect responses aren\'t analyzed.', UNSUPPORTED_CONTENT_TYPE: 'The response isn\'t HTML or text.', ENCODED: 'The response was compressed and wasn\'t decoded.', TEXT_ONLY: 'Text response, checked for provider markers only.' };
const redirectStatus = { recorded: 'Destination recorded, not requested', missing: 'No Location header', ambiguous: 'Several Location headers', unsupported: 'Unsupported destination', 'non-public': 'Destination is a non-public address' };

function renderObservations(report) {
  const nodes = (Array.isArray(report.observations) ? report.observations : []).map(observation => {
    const detail = make('details', 'observation');
    const summary = make('summary');
    summary.append(make('span', 'observation-name', observation.url || observation.hostname || 'Target'), make('span', 'muted small', `Observed ${dateLabel(observation.observedAt)}`));
    const body = make('div', 'observation-body');
    body.append(detailList([['Hostname', observation.hostname], ['Connected IP', observation.address], ['Resolved IPs', observation.addresses?.length ? observation.addresses : 'None']]));
    const tls = observation.tls;
    if (tls) body.append(make('h4', '', 'TLS certificate'), detailList([['Verification', tls.authorized ? 'Certificate and hostname verified' : 'Not verified'], ['Protocol', tls.protocol], ['Cipher suite', tls.cipherSuite], ['Expires', tls.validTo && fullDateLabel(tls.validTo)], ['Subject', tls.subject], ['Issuer', tls.issuer], ['Names', tls.dnsNames], ['Public key', tls.publicKeyAlgorithm && `${tls.publicKeyAlgorithm}${tls.publicKeyBits ? `, ${tls.publicKeyBits} bits` : ''}`], ['SHA-256', tls.fingerprintSha256]]));
    const http = observation.http;
    if (http) {
      body.append(make('h4', '', `HTTP response ${http.status ?? ''}`), detailList(Object.entries(http.headers ?? {})));
      if (http.redirect) body.append(detailList([['Redirect', redirectStatus[http.redirect.status] || http.redirect.status], ['Destination', http.redirect.origin], ['Same host', http.redirect.origin ? yesNo(http.redirect.sameHost) : '']]));
      if (http.cookies) {
        body.append(make('h4', '', 'Cookies'), make('p', 'muted small', 'Values aren\'t recorded. Attributes apply to this response only.'));
        body.append(detailList((http.cookies.items ?? []).map(cookie => [cookie.name || `Cookie ${cookie.index}`, [cookie.secure ? 'Secure' : 'no Secure', cookie.httpOnly ? 'HttpOnly' : 'no HttpOnly', `SameSite ${cookie.sameSite}`, cookie.domainScoped ? 'Domain set' : '', cookie.partitioned ? 'Partitioned' : ''].filter(Boolean).join(', ')])));
      }
    }
    const page = observation.page;
    if (page) {
      body.append(make('h4', '', 'Page analysis'), detailList([['Status', ({ analyzed: 'Analyzed', truncated: 'Analyzed, first 512 KiB', skipped: 'Not analyzed', error: 'Read failed' })[page.status] || page.status], ['Detail', page.reason && (pageReasons[page.reason] || page.reason)], ['Bytes read', page.bytesRead ? page.bytesRead.toLocaleString() : ''], ['Generator', page.generator], ['External scripts', page.externalScripts ? `${page.externalScripts}, ${page.externalScriptsWithIntegrity ?? 0} with integrity` : '']]));
      if (page.thirdPartyOrigins?.length) {
        const list = make('ul', 'record-list');
        list.append(...page.thirdPartyOrigins.map(origin => make('li', '', `${origin.origin}  ${(origin.kinds ?? []).join(', ')}, ${countLabel(origin.count ?? 0, 'reference')}`)));
        body.append(make('p', 'muted small', 'Third-party origins referenced'), list);
      }
    }
    if (observation.dns) {
      body.append(make('h4', '', 'DNS'));
      const rows = [];
      for (const [name, result] of Object.entries(observation.dns)) {
        if (!result || typeof result !== 'object') continue;
        const records = Array.isArray(result.records) && result.records.length ? result.records.join('\n') : result.status === 'error' ? `Lookup failed${result.error ? ` (${result.error})` : ''}` : observationStatus(result.status);
        rows.push([name === 'cname' ? 'Canonical name' : name.toUpperCase(), records]);
      }
      body.append(detailList(rows));
    }
    if (observation.securityTxt) {
      const securityTxt = observation.securityTxt;
      body.append(make('h4', '', 'security.txt'), detailList([['URL', securityTxt.url], ['Status', observationStatus(securityTxt.status)], ['Contacts', securityTxt.contactCount], ['Expires', securityTxt.expires && fullDateLabel(securityTxt.expires)], ['Issues', securityTxt.issues?.length ? securityTxt.issues.join(', ') : '']]));
    }
    body.append(rawContext('Raw observation JSON', observation));
    detail.append(summary, body);
    return detail;
  });
  if (!nodes.length) nodes.push(make('p', 'empty-note', 'No observations were recorded for this run.'));
  if (report.context) nodes.push(rawContext('Run context and coverage', report.context));
  byId('observations-list').replaceChildren(...nodes);
}

/* Tabs and job rendering */
const tabNames = ['findings', 'threat', 'surface', 'technologies', 'observations'];

function setTab(tab, focus = false) {
  state.tab = tab;
  for (const name of tabNames) {
    const selected = name === tab;
    const button = byId(`${name}-tab`);
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
    byId(`${name}-view`).hidden = !selected;
    if (selected && focus) button.focus();
  }
  if (tab === 'surface' && surfaceState.zoom === 0) drawSurface();
}

function setTabLabel(name, label, count) {
  const button = byId(`${name}-tab`);
  button.replaceChildren(document.createTextNode(label));
  if (count !== undefined) button.append(make('span', 'count', count));
}

function renderJob(job) {
  const signature = JSON.stringify([job, state.canceling === job.id]);
  if (signature === state.rendered) return;
  state.rendered = signature;
  byId('empty-output').hidden = true;
  byId('job-output').hidden = false;
  const targets = Array.isArray(job.targets) ? job.targets : [];
  byId('job-title').textContent = `${kindName(job.kind)} of ${targets.length === 1 ? hostOf(targets[0]) : countLabel(targets.length, 'target')}`;
  byId('verdict').hidden = !job.report;
  const status = jobStatus(job);
  byId('job-state').textContent = status.label;
  byId('job-state').dataset.tone = status.tone;
  const finished = job.finishedAt ? `, finished ${timeLabel(job.finishedAt)}` : '';
  byId('job-meta').textContent = `Started ${dateLabel(job.createdAt)}${finished}.${job.exitCode !== undefined ? ` Exit code ${job.exitCode}.` : ''}`;
  byId('running-state').hidden = job.state !== 'running';
  byId('running-copy').textContent = state.canceling === job.id ? 'Cancel requested. Waiting for the active checks to stop.' : job.kind === 'recon' ? 'Querying DNS for the configured names. No connections are made to the hosts.' : 'Checking the configured endpoints. Results appear when the run finishes.';
  byId('cancel-run').hidden = job.state !== 'running';
  byId('cancel-run').disabled = state.canceling === job.id;
  byId('cancel-run').textContent = state.canceling === job.id ? 'Canceling…' : 'Cancel run';
  const errorMessage = job.error || (job.state === 'canceled' ? 'This run was canceled. Any results are incomplete.' : job.state === 'failed' ? 'The run couldn\'t finish. Check the targets and try again.' : '');
  byId('job-error').textContent = errorMessage;
  byId('job-error').hidden = !errorMessage;
  const report = job.report;
  byId('report-output').hidden = !report;
  byId('download-controls').hidden = !report;
  byId('download-error').hidden = true;
  if (report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    renderVerdict(job, report);
    renderAttention(report);
    renderPreview(report);
    const errors = Array.isArray(report.errors) ? report.errors : [];
    byId('report-errors').hidden = errors.length === 0;
    byId('errors-list').replaceChildren(...errors.map(error => make('li', '', `${error.target || 'Target'}: ${error.message || error.code || 'The check failed.'}`)));
    setTabLabel('findings', 'Findings', findings.length);
    setTabLabel('threat', 'Threat context', report.threatContext ? report.threatContext.candidates?.length ?? 0 : undefined);
    setTabLabel('surface', 'Surface map', report.surface?.nodes?.length);
    setTabLabel('technologies', 'Technologies', (report.observations ?? []).reduce((sum, observation) => sum + (observation.technologies?.length ?? 0), 0));
    setTabLabel('observations', 'Evidence', (report.observations ?? []).length);
    renderFindings(report);
    renderThreat(report, job);
    renderSurface(report);
    renderTechnologies(report);
    renderObservations(report);
    setTab(state.tab);
  }
  announce(`${kindName(job.kind)} ${status.label.toLowerCase()}${job.exitCode !== undefined ? `, exit code ${job.exitCode}` : ''}.`);
}

async function refreshJobs() {
  const revision = state.dataRevision;
  const response = await api('/api/jobs');
  if (revision !== state.dataRevision) return;
  state.jobs = (Array.isArray(response.jobs) ? response.jobs : []).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  state.active = state.jobs.find(job => job.state === 'running')?.id ?? null;
  if (state.canceling && !state.jobs.some(job => job.id === state.canceling && job.state === 'running')) state.canceling = null;
  const available = new Set(state.jobs.map(job => job.id));
  for (const id of state.cache.keys()) if (!available.has(id)) state.cache.delete(id);
  if (!state.selected || !available.has(state.selected)) {
    state.selected = state.active ?? state.jobs[0]?.id ?? null;
    resetResultView();
    if (state.selected) setComposer(false);
  }
  renderHistory();
  updateFormState();
  if (state.selected) {
    const summary = state.jobs.find(job => job.id === state.selected);
    const cached = state.cache.get(state.selected);
    if (!cached || cached.state === 'running' || cached.state !== summary.state) {
      const id = state.selected;
      const job = await api(`/api/jobs/${encodeURIComponent(id)}`);
      saveJob(job);
      if (state.selected === id) renderJob(job);
    } else renderJob(cached);
  } else {
    byId('empty-output').hidden = false;
    byId('job-output').hidden = true;
    setComposer(true);
  }
}

function schedulePoll() {
  clearTimeout(state.pollTimer);
  state.pollTimer = setTimeout(async () => {
    if (state.pollBusy || state.submitting) { schedulePoll(); return; }
    if (!state.session) { await startSession(); return; }
    state.pollBusy = true;
    try { await refreshJobs(); setConnection(true); }
    catch (error) { setConnection(false, error.message); }
    finally { state.pollBusy = false; schedulePoll(); }
  }, state.active ? 1000 : 5000);
}

async function startSession() {
  clearTimeout(state.pollTimer);
  byId('reconnect').disabled = true;
  try {
    const session = await api('/api/session');
    if (typeof session.token !== 'string' || !session.token) throw new Error('The local session couldn\'t start. Reconnect to try again.');
    state.session = session;
    byId('version').textContent = `v${text(session.version)}`;
    byId('history-note').textContent = `The latest ${session.historyLimit ?? 10} runs stay in memory until Inspectyn stops. Download reports you want to keep.`;
    renderIntelOption(session.intel);
    updateTargetCount();
    await refreshJobs();
    setConnection(true);
  } catch (error) { setConnection(false, error.message); }
  finally { byId('reconnect').disabled = false; schedulePoll(); }
}

function updateTargetCount() {
  byId('target-count').textContent = `${targetsFromForm().length} / ${state.session?.maxTargets ?? 20}`;
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (!state.ready || state.submitting || state.active) return;
  byId('form-error').hidden = true;
  clearTargetError();
  const targets = targetsFromForm();
  const error = validateTargets(targets, currentKind());
  if (error) {
    byId('target-error').textContent = error;
    byId('target-error').hidden = false;
    byId('targets').setAttribute('aria-invalid', 'true');
    byId('targets').focus();
    announce(error);
    return;
  }
  for (const id of ['timeout', 'concurrency']) {
    if (!byId(id).validity.valid) { byId('advanced').open = true; byId(id).reportValidity(); return; }
  }
  const scan = currentKind() === 'scan';
  const request = { kind: currentKind(), targets, dns: byId('dns').checked, dnsDetails: byId('dns-details').checked, securityTxt: scan && byId('security-txt').checked, noBody: scan && !byId('page-analysis').checked, intel: scan && Boolean(state.session?.intel?.available) && byId('intel').checked, timeoutMs: Number(byId('timeout').value), concurrency: Number(byId('concurrency').value), failOn: byId('fail-on').value };
  state.submitting = true;
  state.dataRevision++;
  updateFormState();
  try {
    const job = await api('/api/jobs', { method: 'POST', body: JSON.stringify(request) });
    saveJob(job);
    state.selected = job.id;
    state.selectionRevision++;
    resetResultView();
    setComposer(false);
    renderHistory();
    renderJob(job);
    schedulePoll();
  } catch (error) {
    byId('form-error').textContent = error.message;
    byId('form-error').hidden = false;
    byId('form-error').focus();
    if (error.status === 409) { try { await refreshJobs(); } catch { /* The busy message stays visible. */ } }
    if (error.status === 403) { state.session = null; setConnection(false, 'The local session changed. Reconnect before starting another run.'); }
  } finally { state.submitting = false; updateFormState(); }
});

byId('cancel-run').addEventListener('click', async () => {
  const job = selectedJob();
  if (!job || job.state !== 'running' || state.canceling === job.id) return;
  state.canceling = job.id;
  state.dataRevision++;
  renderJob(job);
  try {
    const updated = await api(`/api/jobs/${encodeURIComponent(job.id)}/cancel`, { method: 'POST', body: '{}' });
    saveJob(updated);
    if (state.selected === updated.id) renderJob(updated);
  } catch (error) {
    state.canceling = null;
    if (state.selected === job.id) { state.rendered = ''; renderJob(job); byId('job-error').textContent = error.message; byId('job-error').hidden = false; }
    announce(error.message);
  }
  schedulePoll();
});

byId('download-report').addEventListener('click', async () => {
  const job = selectedJob();
  if (!job?.report) return;
  const button = byId('download-report');
  button.disabled = true;
  button.textContent = 'Preparing…';
  byId('download-error').hidden = true;
  const format = byId('download-format').value;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(`/api/jobs/${encodeURIComponent(job.id)}/report?format=${encodeURIComponent(format)}`, { credentials: 'same-origin', cache: 'no-store', signal: controller.signal });
    if (!response.ok) { const result = await response.json().catch(() => ({})); throw new Error(result.error || 'The report couldn\'t be downloaded. Try again.'); }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = make('a');
    link.href = url;
    link.download = `inspectyn-${job.kind}-${job.id.replace(/[^a-zA-Z0-9_-]/g, '')}.${({ json: 'json', html: 'html', markdown: 'md', text: 'txt' })[format]}`;
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce('Report downloaded.');
  } catch (error) { if (state.selected === job.id) { byId('download-error').textContent = error.name === 'AbortError' ? 'The download timed out. Check that inspectyn-web is running and try again.' : error.message; byId('download-error').hidden = false; } }
  finally { clearTimeout(timeout); button.disabled = false; button.textContent = 'Download'; }
});

byId('targets').addEventListener('input', () => { updateTargetCount(); clearTargetError(); });
form.querySelectorAll('input[name="kind"]').forEach(input => input.addEventListener('change', updateMode));
byId('view-active').addEventListener('click', () => { if (state.active) void selectJob(state.active); });
byId('reconnect').addEventListener('click', () => void startSession());
byId('new-run').addEventListener('click', () => { setComposer(true); byId('targets').focus(); });
byId('collapse-composer').addEventListener('click', () => setComposer(false));
byId('show-more').addEventListener('click', () => { state.visibleFindings += 40; if (selectedJob()?.report) renderFindings(selectedJob().report); });
byId('target-filter').addEventListener('change', event => { state.filters.target = event.target.value; renderFindings(selectedJob().report); });
byId('finding-search').addEventListener('input', event => { state.filters.query = event.target.value.trim(); renderFindings(selectedJob().report); });
byId('open-map').addEventListener('click', () => setTab('surface', true));
byId('preview-map').addEventListener('click', () => setTab('surface', true));
byId('zoom-in').addEventListener('click', () => zoomBy(1.25));
byId('zoom-out').addEventListener('click', () => zoomBy(0.8));
byId('zoom-fit').addEventListener('click', () => { surfaceState.zoom = 0; drawSurface(); });
for (const name of tabNames) {
  byId(`${name}-tab`).addEventListener('click', () => setTab(name));
  byId(`${name}-tab`).addEventListener('keydown', event => {
    const offset = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
    if (event.key === 'Home' || event.key === 'End') { event.preventDefault(); setTab(event.key === 'Home' ? tabNames[0] : tabNames[tabNames.length - 1], true); return; }
    if (!offset) return;
    event.preventDefault();
    setTab(tabNames[(tabNames.indexOf(name) + offset + tabNames.length) % tabNames.length], true);
  });
}
window.addEventListener('pagehide', () => clearTimeout(state.pollTimer));
updateMode();
setComposer(true);
void startSession();
