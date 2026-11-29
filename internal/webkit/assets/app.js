'use strict';

const byId = id => document.getElementById(id);
const state = { session: null, jobs: [], cache: new Map(), selected: null, active: null, ready: false, submitting: false, canceling: null, pollTimer: null, pollBusy: false, selectionRevision: 0, dataRevision: 0, rendered: '', historySignature: '', tab: 'findings', visibleFindings: 30, lastAnnouncement: '' };
const form = byId('run-form');
const kindName = kind => kind === 'recon' ? 'DNS recon' : 'HTTPS scan';
const text = value => value === null || value === undefined ? '' : String(value);
const displayText = value => text(value).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '');
const make = (tag, className, value) => { const node = document.createElement(tag); if (className) node.className = className; if (value !== undefined) node.textContent = displayText(value); return node; };
const countLabel = (count, singular, plural = `${singular}s`) => `${count} ${count === 1 ? singular : plural}`;
const currentKind = () => form.elements.kind.value;
const targetsFromForm = () => byId('targets').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
const selectedJob = () => state.cache.get(state.selected);

function announce(message) {
  if (message === state.lastAnnouncement) return;
  state.lastAnnouncement = message;
  byId('announcements').textContent = message;
}

function dateLabel(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : 'Time unavailable';
}

function fullDateLabel(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString([], { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }) : displayText(value);
}

function setConnection(connected, message = '') {
  document.querySelector('.session-state').dataset.connected = String(connected);
  byId('connection-state').textContent = connected ? 'Local session' : 'Disconnected';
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
    throw new Error('Cannot reach the local server. Check that Inspectyn is still running, then reconnect.');
  } finally { clearTimeout(timer); }
}

function updateMode() {
  const recon = currentKind() === 'recon';
  byId('mode-help').textContent = recon ? 'DNS records for exact names. No endpoint connections or host enumeration.' : 'TLS, headers, cookies, technologies and page references from one response. Redirects are recorded, not followed.';
  byId('target-help').textContent = recon ? 'One hostname or HTTPS origin per line. No endpoint paths.' : 'One authorized HTTPS URL per line. Public hosts on port 443 only.';
  byId('targets').placeholder = recon ? 'your-domain.com\napi.your-domain.com' : 'https://your-domain.com\nhttps://api.your-domain.com/health';
  byId('security-txt').disabled = recon;
  if (recon) byId('security-txt').checked = false;
  byId('page-analysis').disabled = recon;
  clearTargetError();
  updateFormState();
}

function updateFormState() {
  const button = byId('start-run');
  button.disabled = !state.ready || state.submitting || Boolean(state.active);
  button.textContent = state.submitting ? 'Starting run…' : state.active ? 'Run in progress' : currentKind() === 'recon' ? 'Run DNS recon' : 'Run HTTPS checks';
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
    if (target.length > 2048 || /[\s\\\u0000-\u001f\u007f]/.test(target) || url.protocol !== 'https:' || url.username || url.password || url.search || target.includes('?') || target.includes('#') || (url.port && url.port !== '443')) return `Target ${index + 1} must use HTTPS on port 443, without credentials, query strings, or fragments.`;
    if (!url.hostname.includes('.') || url.hostname.endsWith('.') || url.hostname.includes(':') || !/^[a-z0-9.-]+$/i.test(url.hostname) || /^(?:\d+\.){3}\d+$/.test(url.hostname)) return `Target ${index + 1} needs a fully qualified DNS hostname; IP addresses and wildcards are not supported.`;
    if (kind === 'recon' && url.pathname !== '/') return `Target ${index + 1} includes a path. DNS recon accepts a hostname or HTTPS origin only.`;
    if (seen.has(url.href)) return `Target ${index + 1} duplicates an earlier target.`;
    seen.add(url.href);
  }
  return '';
}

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
  const signature = JSON.stringify([state.selected, state.jobs.map(job => [job.id, job.kind, job.targets, job.state, job.createdAt, job.exitCode])]);
  if (signature === state.historySignature) return;
  state.historySignature = signature;
  const focusedId = byId('history-list').contains(document.activeElement) ? document.activeElement.dataset.jobId : null;
  const items = state.jobs.map(job => {
    const item = make('li', 'history-item');
    const button = make('button', 'history-button');
    button.type = 'button';
    button.dataset.jobId = job.id;
    button.setAttribute('aria-current', String(job.id === state.selected));
    const targets = Array.isArray(job.targets) ? job.targets : [];
    const name = targets.length === 1 ? targets[0] : countLabel(targets.length, 'target');
    button.append(make('span', 'history-name', name), make('span', 'history-state', jobStatus(job).label), make('span', 'history-date', `${kindName(job.kind)} · ${dateLabel(job.createdAt)}`));
    button.addEventListener('click', () => void selectJob(job.id));
    item.append(button);
    return item;
  });
  byId('history-list').replaceChildren(...items);
  if (focusedId) [...byId('history-list').querySelectorAll('button')].find(button => button.dataset.jobId === focusedId)?.focus({ preventScroll: true });
  byId('history-empty').hidden = state.jobs.length > 0;
  byId('history-count').textContent = state.jobs.length ? `${state.jobs.length} / ${state.session?.historyLimit ?? 10}` : '';
}

async function selectJob(id) {
  const revision = ++state.selectionRevision;
  state.selected = id;
  state.tab = 'findings';
  state.visibleFindings = 30;
  state.rendered = '';
  renderHistory();
  if (state.cache.has(id)) renderJob(state.cache.get(id));
  else {
    const summary = state.jobs.find(job => job.id === id);
    if (summary) renderJob(summary);
    byId('output-label').textContent = 'Loading details…';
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

function detailList(entries) {
  const dl = make('dl', 'record-list');
  for (const [label, value] of entries) {
    const row = make('div');
    row.append(make('dt', '', label), make('dd', '', Array.isArray(value) ? value.join('\n') : value));
    dl.append(row);
  }
  return dl;
}

function rawContext(label, value) {
  const detail = make('details', 'raw-context');
  detail.append(make('summary', '', label), make('pre', '', JSON.stringify(value, null, 2)));
  return detail;
}

const observationStatus = value => ({ ok: 'Observed', present: 'Received', absent: 'Not found', error: 'Failed', skipped: 'Not requested', invalid: 'Needs review', unassessed: 'Not assessed', redirect: 'Redirect not followed' })[value] || displayText(value || 'Not available');
const yesNo = value => value ? 'Yes' : 'No';

function renderTLS(tls) {
  const entries = [['Verification', tls.authorized ? 'Certificate and hostname verified' : 'Not verified'], ['Protocol', tls.protocol || 'Not available'], ['Expires', tls.validTo ? fullDateLabel(tls.validTo) : 'Not available']];
  for (const [label, key] of [['Subject', 'subject'], ['Issuer', 'issuer'], ['Cipher suite', 'cipherSuite'], ['Application protocol', 'negotiatedProtocol'], ['Signature algorithm', 'signatureAlgorithm'], ['Serial number', 'serialNumber'], ['SHA-256 fingerprint', 'fingerprintSha256']]) {
    if (tls[key]) entries.push([label, tls[key]]);
  }
  if (tls.validFrom) entries.push(['Valid from', fullDateLabel(tls.validFrom)]);
  if (tls.dnsNames?.length) entries.push(['Certificate names', tls.dnsNames]);
  if (tls.dnsNamesTruncated) entries.push(['Name limit', 'Additional certificate names were omitted.']);
  if (tls.publicKeyAlgorithm) entries.push(['Public key', `${tls.publicKeyAlgorithm}${tls.publicKeyBits ? ` (${tls.publicKeyBits} bits)` : ''}`]);
  if (tls.verifiedChainLength) entries.push(['Verified chain', countLabel(tls.verifiedChainLength, 'certificate')]);
  return detailList(entries);
}

function renderCookies(cookies) {
  const section = make('div', 'cookie-observations');
  section.append(make('h4', '', 'Cookie attributes'), detailList([['Status', observationStatus(cookies.status)], ['Received', cookies.total ?? 0], ['Invalid or unassessed', cookies.invalid ?? 0]]));
  section.append(make('p', 'field-help', 'Cookie values are not recorded. Attributes apply to this response only.'));
  for (const cookie of Array.isArray(cookies.items) ? cookies.items : []) {
    const item = make('details', 'raw-context cookie-item');
    item.append(make('summary', '', `Cookie ${cookie.index ?? ''}${cookie.name ? `: ${cookie.name}` : ''}`), detailList([
      ['Secure', yesNo(cookie.secure)], ['HttpOnly', yesNo(cookie.httpOnly)], ['SameSite', ({ unspecified: 'Not specified', lax: 'Lax', strict: 'Strict', none: 'None' })[cookie.sameSite] || cookie.sameSite || 'Not specified'],
      ['Domain attribute', yesNo(cookie.domainScoped)], ['Path is /', cookie.pathRoot ? 'Yes' : 'No or not set'], ['Partitioned', yesNo(cookie.partitioned)]
    ]));
    section.append(item);
  }
  return section;
}

const securityTXTIssueLabels = {
  INVALID_TARGET: 'The security.txt URL is invalid.',
  REDIRECT_NOT_FOLLOWED: 'The response redirects to another URL; it was not followed.',
  HTTP_STATUS: 'The HTTP status prevented assessment.',
  BODY_LIMIT: 'The response exceeds the 64 KiB size limit.',
  SIGNATURE_UNVERIFIED: 'A signature wrapper was found; the signature was not verified.',
  CONTENT_TYPE: 'The response Content-Type is not text/plain.',
  AMBIGUOUS_CONTENT_TYPE: 'The response has ambiguous Content-Type headers.',
  UTF8: 'The response is not valid UTF-8.',
  INVALID_UTF8: 'The response is not valid UTF-8.',
  LINE_ENDING: 'The response has an unsupported line ending.',
  SYNTAX: 'A field could not be parsed.',
  CONTACT_URI: 'A Contact field contains an invalid URI.',
  EXPIRES_DATE: 'The Expires value is invalid.',
  EXPIRED: 'The expiry date has passed.',
  CONTACT_REQUIRED: 'No valid Contact field was found.',
  EXPIRES_REQUIRED_ONCE: 'Exactly one Expires field is required.',
  CANONICAL_MISMATCH: 'Canonical does not match the requested URL.',
  BODY_READ_FAILED: 'The response body could not be read.',
  TIMEOUT: 'The request timed out.',
  ETIMEDOUT: 'The request timed out.',
  CANCELED: 'The request was canceled.',
  TLS_CERTIFICATE_INVALID: 'The TLS certificate could not be verified.',
  TLS_DESTINATION_MISMATCH: 'The connection did not match the validated destination.',
  DESTINATION_BLOCKED: 'The destination address is outside the permitted scope.',
  NETWORK_ERROR: 'The request failed.'
};

function renderSecurityTXT(observation) {
  const section = make('div', 'security-txt-observation');
  const entries = [['URL', observation.url], ['Status', observationStatus(observation.status)]];
  if (observation.httpStatus) entries.push(['HTTP status', observation.httpStatus]);
  if (['present', 'invalid'].includes(observation.status)) {
    entries.push(['Contact fields', observation.contactCount ?? 0]);
    if (observation.expires) entries.push(['Expires', fullDateLabel(observation.expires)]);
    entries.push(['Canonical', !observation.canonicalPresent ? 'Not present' : observation.canonicalMatches ? 'Matches the requested URL' : 'Does not match the requested URL']);
  }
  if (observation.signed || ['present', 'invalid'].includes(observation.status)) entries.push(['Signature wrapper', observation.signed ? 'Present; signature not verified' : 'Not present']);
  section.append(make('h4', '', 'security.txt'), detailList(entries));
  if (Array.isArray(observation.issues) && observation.issues.length) {
    const issues = make('ul', 'observation-issues');
    issues.append(...observation.issues.map(issue => make('li', '', Object.hasOwn(securityTXTIssueLabels, issue) ? securityTXTIssueLabels[issue] : displayText(issue).toLowerCase().replace(/[_-]+/g, ' '))));
    section.append(issues);
  }
  return section;
}

function renderFindings(report) {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const nodes = findings.slice(0, state.visibleFindings).map(finding => {
    const detail = make('details', 'finding');
    const summary = make('summary');
    const heading = make('span', 'finding-heading');
    const severity = make('span', 'severity', finding.severity ?? 'unknown');
    severity.dataset.level = ['critical', 'high', 'medium', 'low', 'info'].includes(finding.severity) ? finding.severity : 'unknown';
    heading.append(severity, make('span', 'finding-title', finding.title));
    summary.append(heading, make('span', 'finding-target', finding.target));
    const body = make('div', 'finding-detail');
    const metadata = make('p', 'metadata');
    metadata.append(make('span', '', finding.state ?? 'Needs review'), make('code', '', finding.ruleId));
    const dl = make('dl');
    dl.append(make('dt', '', 'Evidence'), make('dd', '', finding.evidence || 'No evidence text supplied.'), make('dt', '', 'Remediation'), make('dd', '', finding.remediation || 'No remediation text supplied.'));
    body.append(metadata, dl);
    detail.append(summary, body);
    return detail;
  });
  if (!nodes.length) nodes.push(make('p', 'result-empty', report.complete ? 'No findings were produced for these checks. Review the observations and coverage before drawing conclusions.' : 'No findings are available from the completed checks. This run is incomplete; review the errors above.'));
  byId('findings-list').replaceChildren(...nodes);
  byId('show-more').hidden = findings.length <= state.visibleFindings;
  byId('show-more').textContent = `Show ${Math.min(30, findings.length - state.visibleFindings)} more findings`;
}

function renderObservations(report) {
  const nodes = (Array.isArray(report.observations) ? report.observations : []).map(observation => {
    const detail = make('details', 'observation');
    const summary = make('summary');
    summary.append(make('span', 'observation-name', observation.url || observation.hostname || 'Target observation'), make('span', 'observation-meta', `Observed ${dateLabel(observation.observedAt)}`));
    const body = make('div', 'observation-body');
    const destination = [];
    if (observation.hostname) destination.push(['Hostname', observation.hostname]);
    if (observation.address) destination.push(['Connected IP', observation.address]);
    if (observation.addresses?.length) destination.push(['Resolved IPs', observation.addresses]);
    if (destination.length) body.append(detailList(destination));
    if (observation.tls) {
      body.append(make('h4', '', 'TLS certificate'), renderTLS(observation.tls));
    }
    if (observation.http) {
      body.append(make('h4', '', `HTTP response ${observation.http.status ?? ''}`));
      const headers = Object.entries(observation.http.headers ?? {});
      body.append(headers.length ? detailList(headers) : make('p', 'field-help', 'No selected response headers were recorded.'));
      if (observation.http.cookies) body.append(renderCookies(observation.http.cookies));
    }
    if (observation.dns) {
      body.append(make('h4', '', 'DNS records'));
      for (const [name, result] of Object.entries(observation.dns)) {
        if (!result || typeof result !== 'object') continue;
        const heading = make('div', 'record-label');
        heading.append(make('strong', '', name === 'cname' ? 'Canonical name' : name.toUpperCase()), make('span', 'quiet', observationStatus(result.status)));
        body.append(heading);
        if (Array.isArray(result.records) && result.records.length) {
          const list = make('ul', 'dns-records');
          list.append(...result.records.map(record => make('li', '', record)));
          body.append(list);
        } else body.append(make('p', 'field-help', result.status === 'skipped' ? 'Not requested.' : result.status === 'error' ? `Lookup failed${result.error ? ` (${displayText(result.error)})` : ''}.` : 'No records returned.'));
      }
    }
    if (observation.http?.redirect) body.append(renderRedirect(observation.http.redirect));
    if (observation.securityTxt) body.append(renderSecurityTXT(observation.securityTxt));
    if (observation.page) body.append(renderPage(observation.page));
    if (observation.technologies?.length) body.append(make('h4', '', 'Technologies'), technologyList(observation.technologies));
    body.append(rawContext('Raw observation', observation));
    detail.append(summary, body);
    return detail;
  });
  if (!nodes.length) nodes.push(make('p', 'result-empty', 'No endpoint observations were recorded for this run.'));
  if (report.context) nodes.push(rawContext('Run context and coverage', report.context));
  byId('observations-list').replaceChildren(...nodes);
}

const pageReasons = { DISABLED: 'Page analysis was turned off for this run.', NO_CONTENT: 'The response had no content to analyze.', REDIRECT: 'Redirect responses are not analyzed.', UNSUPPORTED_CONTENT_TYPE: 'The response is not HTML or text.', ENCODED: 'The response used a content encoding and was not decoded.', TEXT_ONLY: 'Text response: checked for provider markers only.' };
const redirectStatus = { recorded: 'Destination recorded; not requested', missing: 'No Location header', ambiguous: 'Multiple Location headers', unsupported: 'Unsupported destination', 'non-public': 'Destination is a non-public address' };

function renderIntelOption(intel) {
  const checkbox = byId('intel');
  const sources = Array.isArray(intel?.sources) ? intel.sources : [];
  checkbox.disabled = !intel?.available;
  checkbox.checked = Boolean(intel?.available);
  if (!sources.length) { byId('intel-help').textContent = 'No intel files loaded. Start inspectyn-web with --kev, --epss or --intel.'; return; }
  byId('intel-help').textContent = `Loaded: ${sources.map(source => `${source.kind} ${source.file}${source.snapshotDate ? ` (${source.snapshotDate.slice(0, 10)})` : ''}${source.stale ? ', stale' : ''}`).join('; ')}. Read locally; nothing is downloaded.`;
}

function renderRedirect(redirect) {
  const entries = [['Status', redirectStatus[redirect.status] || displayText(redirect.status)]];
  if (redirect.origin) entries.push(['Destination origin', redirect.origin], ['Same host', yesNo(redirect.sameHost)]);
  const section = make('div');
  section.append(make('h4', '', 'Redirect'), detailList(entries));
  return section;
}

function renderPage(page) {
  const section = make('div', 'page-observation');
  const entries = [['Status', ({ analyzed: 'Analyzed', truncated: 'Analyzed (first 512 KiB)', skipped: 'Not analyzed', error: 'Read failed' })[page.status] || displayText(page.status)]];
  if (page.reason) entries.push(['Detail', pageReasons[page.reason] || displayText(page.reason)]);
  if (page.bytesRead) entries.push(['Bytes read', page.bytesRead.toLocaleString()]);
  if (page.generator) entries.push(['Generator', page.generator]);
  if (page.externalScripts) entries.push(['External scripts', `${page.externalScripts} (${page.externalScriptsWithIntegrity ?? 0} with integrity)`]);
  section.append(make('h4', '', 'Page analysis'), detailList(entries));
  const origins = Array.isArray(page.thirdPartyOrigins) ? page.thirdPartyOrigins : [];
  if (origins.length) {
    const list = make('ul', 'origin-list');
    list.append(...origins.map(origin => { const item = make('li'); item.append(make('code', '', origin.origin), make('span', 'quiet', ` ${(origin.kinds || []).join(', ')} · ${countLabel(origin.count ?? 0, 'reference')}`)); return item; }));
    section.append(make('p', 'field-help', `Third-party origins referenced${page.originsTruncated ? ' (limit reached)' : ''}:`), list);
  }
  return section;
}

function technologyList(technologies) {
  const list = make('ul', 'tech-list');
  for (const technology of technologies) {
    const item = make('li', 'tech-item');
    const name = make('span', 'tech-name', `${technology.name}${technology.version ? ` ${technology.version}` : ''}`);
    const meta = make('span', 'tech-meta', `${technology.category} · ${technology.confidence} confidence`);
    item.append(name, meta);
    if (Array.isArray(technology.evidence) && technology.evidence.length) item.append(make('span', 'tech-evidence', technology.evidence.join(' · ')));
    list.append(item);
  }
  return list;
}

function statTiles(entries) {
  const row = make('div', 'stat-row');
  for (const [label, value, tone] of entries) {
    const tile = make('div', 'stat');
    if (tone) tile.dataset.tone = tone;
    tile.append(make('span', 'stat-value', value), make('span', 'stat-label', label));
    row.append(tile);
  }
  return row;
}

const assessmentLabels = { 'in-range': 'Version in affected range', 'not-assessable': 'Version not assessable', 'outside-range': 'Outside affected ranges' };

function renderThreat(report) {
  const nodes = [];
  const threat = report.threatContext;
  const groups = (Array.isArray(report.observations) ? report.observations : []).filter(observation => observation.technologies?.length);
  if (!threat) {
    nodes.push(make('p', 'notice', state.session?.intel?.available ? 'Threat intel was not applied to this run. Tick "Apply threat intel" in Run options to match technologies against your loaded files.' : 'No threat intel was applied. Start inspectyn-web with --kev, --epss or --intel to match observed technologies against local KEV, EPSS or exploited-tech files.'));
  } else {
    const summary = threat.summary ?? {};
    nodes.push(make('p', 'field-help threat-statement', threat.statement));
    nodes.push(statTiles([['Candidates', summary.candidates ?? 0], ['Version in range', summary.inRange ?? 0, summary.inRange ? 'alert' : ''], ['Not assessable', summary.notAssessable ?? 0], ['KEV listed', summary.kev ?? 0], ['Ransomware use known', summary.knownRansomware ?? 0, summary.knownRansomware ? 'alert' : ''], ['Stale sources', summary.staleSources ?? 0, summary.staleSources ? 'warn' : '']]));
    const sources = make('details', 'raw-context threat-sources');
    sources.append(make('summary', '', `Intel sources (${threat.sources?.length ?? 0})`));
    sources.append(detailList((threat.sources ?? []).map(source => [`${source.kind}`, `${source.file}\nSnapshot: ${source.snapshotDate || 'not dated'}${source.ageDays !== undefined ? ` (${source.ageDays} days old)` : ''}${source.stale ? ' — STALE' : ''}\nEntries: ${source.entries}\nSHA-256: ${source.sha256}`])));
    nodes.push(sources);
    const candidates = Array.isArray(threat.candidates) ? threat.candidates : [];
    if (!candidates.length) nodes.push(make('p', 'result-empty', 'No observed technology matched the supplied intel. This does not establish that the endpoints are free of exploited vulnerabilities.'));
    for (const candidate of candidates) {
      const card = make('details', 'candidate');
      card.dataset.assessment = candidate.assessment;
      const summaryRow = make('summary');
      const heading = make('span', 'candidate-heading');
      heading.append(make('span', 'candidate-badge', assessmentLabels[candidate.assessment] || candidate.assessment), make('span', 'candidate-cve', candidate.cve), make('span', 'candidate-tech', `${candidate.technology}${candidate.version ? ` ${candidate.version}` : ''}`));
      const tags = make('span', 'candidate-tags');
      if (candidate.kev) tags.append(make('span', 'tag', `KEV${candidate.kev.knownRansomwareUse === 'Known' ? ' · ransomware' : ''}`));
      if (candidate.epss) tags.append(make('span', 'tag', `EPSS ${Number(candidate.epss.score).toFixed(2)}`));
      if (candidate.actors?.length) tags.append(make('span', 'tag', candidate.actors.map(actor => actor.name).join(', ')));
      summaryRow.append(heading, tags, make('span', 'finding-target', candidate.target));
      const body = make('div', 'finding-detail');
      const entries = [];
      if (candidate.vulnerability) entries.push(['Vulnerability', candidate.vulnerability]);
      entries.push(['Intel names', `${candidate.intelVendor} / ${candidate.intelProduct}`], ['Match', candidate.method === 'cpe' ? 'CPE vendor and product' : 'Vendor and product name'], ['Assessment', candidate.assessmentReason]);
      if (candidate.affectedVersions?.length) entries.push(['Affected ranges', candidate.affectedVersions.map(range => [range.introduced && `from ${range.introduced}`, range.fixed && `fixed in ${range.fixed}`, range.lastAffected && `last affected ${range.lastAffected}`].filter(Boolean).join(', ')).join('\n')]);
      if (candidate.kev) entries.push(['KEV', `Added ${candidate.kev.dateAdded || 'date not given'} · ransomware use: ${candidate.kev.knownRansomwareUse || 'not stated'}`]);
      if (candidate.epss) entries.push(['EPSS', `${Number(candidate.epss.score).toFixed(4)} (percentile ${(Number(candidate.epss.percentile) * 100).toFixed(1)})${candidate.epss.date ? ` · ${candidate.epss.date.slice(0, 10)}` : ''}`]);
      if (candidate.actors?.length) entries.push(['Actors', candidate.actors.map(actor => `${actor.name}${actor.attribution?.state ? ` (${actor.attribution.state}${actor.attribution.source ? `, ${actor.attribution.source}` : ''})` : ''}`).join('\n')]);
      if (candidate.briefing) entries.push(['Briefing', candidate.briefing]);
      body.append(detailList(entries));
      card.append(summaryRow, body);
      nodes.push(card);
    }
  }
  if (groups.length) {
    nodes.push(make('h4', 'section-heading', 'Technologies observed'));
    nodes.push(make('p', 'field-help', 'Identified passively from the response already received and DNS answers. These are observations, not vulnerability claims.'));
    for (const observation of groups) {
      const group = make('div', 'tech-group');
      group.append(make('p', 'tech-target', observation.url || observation.hostname), technologyList(observation.technologies));
      nodes.push(group);
    }
  } else if (report.kind === 'scan') nodes.push(make('p', 'field-help', 'No technologies were identified from the available evidence.'));
  byId('threat-list').replaceChildren(...nodes);
}

// Surface map: deterministic layered layout drawn as SVG with DOM APIs only.
const SVG = 'http://www.w3.org/2000/svg';
const svgNode = (tag, attributes = {}) => { const node = document.createElementNS(SVG, tag); for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value)); return node; };
const surfaceColumns = [['provider', 'nameserver', 'mailserver'], ['host'], ['address', 'alias', 'certificate'], ['technology', 'origin', 'name']];
const surfaceTypeLabels = { host: 'Hosts in scope', provider: 'Providers', nameserver: 'Nameservers', mailserver: 'Mail servers', address: 'Addresses', alias: 'DNS aliases', certificate: 'Certificates', technology: 'Technologies', origin: 'Third-party origins', name: 'Related names' };
const edgeLabels = { 'resolves-to': 'resolves to', aliases: 'is an alias of', presents: 'presents', covers: 'covers', 'delegated-to': 'is delegated to', 'mail-via': 'receives mail via', 'served-by': 'is served by', 'protected-by': 'is protected by', 'hosted-on': 'is hosted on', 'dns-by': 'uses DNS from', 'mail-by': 'uses mail from', 'certificate-by': 'has a certificate from', runs: 'runs', 'loads-from': 'loads content from', 'redirects-to': 'redirects to' };
const surfaceState = { report: null, hidden: new Set(), selected: null, signature: '' };

function renderSurface(report) {
  const surface = report.surface;
  const canvas = byId('surface-canvas');
  if (!surface || !Array.isArray(surface.nodes) || !surface.nodes.length) {
    byId('surface-summary').replaceChildren(make('p', 'result-empty', 'No surface relationships were recorded for this run.'));
    byId('surface-highlights').replaceChildren();
    byId('surface-filters').replaceChildren();
    canvas.replaceChildren();
    return;
  }
  const signature = `${state.selected}:${surface.nodes.length}:${surface.edges.length}`;
  if (surfaceState.signature !== signature) {
    surfaceState.signature = signature;
    surfaceState.selected = null;
    surfaceState.hidden = new Set();
    const counts = {};
    for (const node of surface.nodes) counts[node.type] = (counts[node.type] ?? 0) + 1;
    if ((counts.name ?? 0) > 40) surfaceState.hidden.add('name');
    renderSurfaceDetail();
  }
  surfaceState.report = report;
  const summary = surface.summary ?? {};
  byId('surface-summary').replaceChildren(statTiles([['Hosts', summary.hosts ?? 0], ['Addresses', summary.addresses ?? 0], [summary.sharedCertificates ? `Certificates (${summary.sharedCertificates} shared)` : 'Certificates', summary.certificates ?? 0], ['Providers', summary.providers ?? 0], ['Technologies', summary.technologies ?? 0], ['Third-party origins', summary.thirdPartyOrigins ?? 0], ['Related names', summary.relatedNames ?? 0], ['Dangling candidates', summary.danglingCandidates ?? 0, summary.danglingCandidates ? 'alert' : '']]));
  byId('surface-highlights').replaceChildren(...(surface.highlights ?? []).map(highlight => make('li', '', highlight)));
  renderSurfaceFilters(surface);
  drawSurface();
}

function renderSurfaceFilters(surface) {
  const counts = {};
  for (const node of surface.nodes) counts[node.type] = (counts[node.type] ?? 0) + 1;
  const fieldset = byId('surface-filters');
  const legend = make('legend', 'sr-only', 'Show node types');
  const chips = Object.keys(surfaceTypeLabels).filter(type => counts[type]).map(type => {
    const label = make('label', `filter-chip type-${type}`);
    const input = make('input');
    input.type = 'checkbox';
    input.checked = !surfaceState.hidden.has(type);
    input.addEventListener('change', () => { if (input.checked) surfaceState.hidden.delete(type); else surfaceState.hidden.add(type); drawSurface(); });
    label.append(input, make('span', 'swatch'), make('span', '', `${surfaceTypeLabels[type]} (${counts[type]})`));
    return label;
  });
  fieldset.replaceChildren(legend, ...chips);
  if (surface.truncated) fieldset.append(make('span', 'quiet', 'The map reached its size limit; the JSON report lists what was kept.'));
}

function drawSurface() {
  const surface = surfaceState.report?.surface;
  if (!surface) return;
  const visible = surface.nodes.filter(node => !surfaceState.hidden.has(node.type));
  const visibleIds = new Set(visible.map(node => node.id));
  const edges = surface.edges.filter(edge => visibleIds.has(edge.from) && visibleIds.has(edge.to));
  const columnOf = {};
  surfaceColumns.forEach((types, index) => types.forEach(type => { columnOf[type] = index; }));
  const columns = surfaceColumns.map(() => []);
  for (const node of visible) if (columnOf[node.type] !== undefined) columns[columnOf[node.type]].push(node);
  const neighbours = new Map();
  for (const edge of edges) {
    if (!neighbours.has(edge.from)) neighbours.set(edge.from, []);
    if (!neighbours.has(edge.to)) neighbours.set(edge.to, []);
    neighbours.get(edge.from).push(edge.to);
    neighbours.get(edge.to).push(edge.from);
  }
  const order = new Map();
  columns[1].sort((a, b) => a.label.localeCompare(b.label)).forEach((node, index) => order.set(node.id, index / Math.max(1, columns[1].length - 1)));
  const barycentre = node => { const values = (neighbours.get(node.id) ?? []).map(id => order.get(id)).filter(value => value !== undefined); return values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : 2; };
  for (const index of [0, 2, 3]) {
    const typeRank = type => surfaceColumns[index].indexOf(type);
    columns[index].sort((a, b) => typeRank(a.type) - typeRank(b.type) || barycentre(a) - barycentre(b) || a.label.localeCompare(b.label));
    columns[index].forEach((node, position) => order.set(node.id, position / Math.max(1, columns[index].length - 1)));
  }
  const rowHeight = 28, top = 44, columnWidth = 245, width = columnWidth * 4 + 20;
  const height = top + Math.max(1, ...columns.map(column => column.length)) * rowHeight + 20;
  const position = new Map();
  columns.forEach((column, index) => {
    const offset = (Math.max(...columns.map(c => c.length)) - column.length) * rowHeight / 2;
    column.forEach((node, row) => position.set(node.id, { x: index * columnWidth + 16, y: top + offset + row * rowHeight }));
  });
  const svg = svgNode('svg', { viewBox: `0 0 ${width} ${height}`, class: 'surface-svg', role: 'group', 'aria-label': 'Attack surface map' });
  ['Providers and DNS', 'Hosts in scope', 'Addresses, aliases, certificates', 'Technologies, origins, names'].forEach((heading, index) => {
    const label = svgNode('text', { x: index * columnWidth + 16, y: 20, class: 'column-heading' });
    label.textContent = heading;
    svg.append(label);
  });
  const edgeLayer = svgNode('g', { class: 'edges' });
  const nodeLayer = svgNode('g', { class: 'nodes' });
  const selected = surfaceState.selected;
  const linked = new Set(selected ? [selected, ...(neighbours.get(selected) ?? [])] : []);
  for (const edge of edges) {
    const from = position.get(edge.from), to = position.get(edge.to);
    if (!from || !to) continue;
    const middle = (from.x + to.x) / 2;
    const path = svgNode('path', { d: `M${from.x} ${from.y} C${middle} ${from.y} ${middle} ${to.y} ${to.x} ${to.y}`, class: `edge edge-${edge.type}${selected && (edge.from === selected || edge.to === selected) ? ' active' : selected ? ' dim' : ''}` });
    const title = svgNode('title');
    title.textContent = edgeLabels[edge.type] || edge.type;
    path.append(title);
    edgeLayer.append(path);
  }
  for (const node of visible) {
    const point = position.get(node.id);
    if (!point) continue;
    const classes = ['node', `type-${node.type}`];
    if (node.attributes?.dangling) classes.push('dangling');
    if (node.type === 'origin' && node.attributes?.scheme === 'http') classes.push('insecure');
    if (selected && !linked.has(node.id)) classes.push('dim');
    if (node.id === selected) classes.push('selected');
    const group = svgNode('g', { class: classes.join(' '), tabindex: 0, role: 'button', 'aria-label': `${surfaceTypeLabels[node.type] || node.type}: ${displayText(node.label)}`, transform: `translate(${point.x} ${point.y})` });
    group.append(svgNode('circle', { r: node.type === 'host' ? 7 : 5 }));
    const label = svgNode('text', { x: 12, y: 4 });
    const textValue = displayText(node.label);
    label.textContent = textValue.length > 28 ? `${textValue.slice(0, 27)}…` : textValue;
    group.append(label);
    const choose = () => { surfaceState.selected = surfaceState.selected === node.id ? null : node.id; drawSurface(); renderSurfaceDetail(); };
    group.addEventListener('click', choose);
    group.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); choose(); } });
    nodeLayer.append(group);
  }
  svg.append(edgeLayer, nodeLayer);
  byId('surface-canvas').replaceChildren(svg);
  if (selected) [...nodeLayer.children].find(child => child.classList.contains('selected'))?.focus({ preventScroll: true });
}

function renderSurfaceDetail() {
  const surface = surfaceState.report?.surface;
  const panel = byId('surface-detail');
  const node = surface?.nodes.find(item => item.id === surfaceState.selected);
  if (!node) { panel.replaceChildren(make('p', 'field-help', 'Select a node to see its evidence and connections.')); return; }
  const labels = new Map(surface.nodes.map(item => [item.id, item]));
  const entries = [['Type', surfaceTypeLabels[node.type] || node.type]];
  if (node.category) entries.push(['Category', node.category]);
  entries.push(['Scope', node.inScope ? 'Configured target' : 'Related asset (not scanned)']);
  for (const [key, value] of Object.entries(node.attributes ?? {})) entries.push([key, value]);
  const connections = surface.edges.filter(edge => edge.from === node.id || edge.to === node.id).map(edge => {
    const other = labels.get(edge.from === node.id ? edge.to : edge.from);
    const phrase = edgeLabels[edge.type] || edge.type;
    return edge.from === node.id ? `${phrase} ${other?.label ?? '?'}` : `${other?.label ?? '?'} ${phrase} this`;
  });
  const heading = make('h4', '', node.label);
  const list = make('ul', 'connection-list');
  list.append(...connections.slice(0, 40).map(connection => make('li', '', connection)));
  if (connections.length > 40) list.append(make('li', 'quiet', `${connections.length - 40} more connections`));
  panel.replaceChildren(heading, detailList(entries), make('p', 'field-help', countLabel(connections.length, 'connection')), list);
}

const tabNames = ['findings', 'threat', 'surface', 'observations'];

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
}

function renderJob(job) {
  const signature = JSON.stringify([job, state.canceling === job.id]);
  if (signature === state.rendered) return;
  state.rendered = signature;
  byId('empty-output').hidden = true;
  byId('job-output').hidden = false;
  byId('output-label').textContent = job.state === 'running' ? 'Live run' : 'Saved in this session';
  byId('job-title').textContent = kindName(job.kind);
  const status = jobStatus(job);
  byId('job-state').textContent = status.label;
  byId('job-state').dataset.tone = status.tone;
  byId('job-meta').textContent = `${countLabel(job.targets?.length ?? 0, 'target')} · Started ${dateLabel(job.createdAt)}${job.finishedAt ? ` · Finished ${dateLabel(job.finishedAt)}` : ''}`;
  byId('running-state').hidden = job.state !== 'running';
  byId('running-copy').textContent = state.canceling === job.id ? 'Cancellation requested. Waiting for active checks to stop.' : job.kind === 'recon' ? 'Querying DNS records for the configured names. No endpoint connections are made.' : 'Checking the configured endpoints. Results will appear when the run finishes.';
  byId('cancel-run').hidden = job.state !== 'running';
  byId('cancel-run').disabled = state.canceling === job.id;
  byId('cancel-run').textContent = state.canceling === job.id ? 'Canceling…' : 'Cancel run';
  const errorMessage = job.error || (job.state === 'canceled' ? 'This run was canceled. Any available results are incomplete.' : job.state === 'failed' ? 'The run could not complete. Review the targets and try again.' : '');
  byId('job-error').textContent = errorMessage;
  byId('job-error').hidden = !errorMessage;
  const report = job.report;
  byId('report-output').hidden = !report;
  byId('download-error').hidden = true;
  if (report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const observations = Array.isArray(report.observations) ? report.observations : [];
    byId('report-summary').textContent = `${countLabel(findings.length, 'finding')} · ${countLabel(observations.length, 'observation')}${job.exitCode !== undefined ? ` · Exit code ${job.exitCode}` : ''}`;
    byId('report-coverage').textContent = `${report.complete ? '' : 'Incomplete evidence. '}${report.context?.scope || 'Only the configured targets and requested checks were assessed.'} No findings does not establish that a target is secure.`;
    const errors = Array.isArray(report.errors) ? report.errors : [];
    byId('report-errors').hidden = errors.length === 0;
    byId('errors-list').replaceChildren(...errors.map(error => make('li', '', `${error.target || 'Target'} — ${error.message || error.code || 'Check failed'}`)));
    byId('findings-tab').textContent = `Findings (${findings.length})`;
    byId('observations-tab').textContent = `Observations (${observations.length})`;
    const candidates = report.threatContext?.candidates?.length;
    byId('threat-tab').textContent = report.threatContext ? `Threat context (${candidates ?? 0})` : 'Threat context';
    byId('surface-tab').textContent = report.surface ? `Surface map (${report.surface.nodes?.length ?? 0})` : 'Surface map';
    renderFindings(report);
    renderThreat(report);
    renderSurface(report);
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
    state.rendered = '';
    state.visibleFindings = 30;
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
    byId('output-label').textContent = 'No run selected';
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
    if (typeof session.token !== 'string' || !session.token) throw new Error('The local session could not be initialized. Reconnect to try again.');
    state.session = session;
    byId('version').textContent = `v${text(session.version)}`;
    byId('target-limit').textContent = `Up to ${session.maxTargets ?? 20} targets`;
    byId('history-note').textContent = `The latest ${session.historyLimit ?? 10} runs stay in server memory. Download reports before stopping Inspectyn.`;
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
  const request = { kind: currentKind(), targets, dns: byId('dns').checked, dnsDetails: byId('dns-details').checked, securityTxt: currentKind() === 'scan' && byId('security-txt').checked, noBody: currentKind() === 'scan' && !byId('page-analysis').checked, intel: Boolean(state.session?.intel?.available) && byId('intel').checked, timeoutMs: Number(byId('timeout').value), concurrency: Number(byId('concurrency').value), failOn: byId('fail-on').value };
  state.submitting = true;
  state.dataRevision++;
  updateFormState();
  try {
    const job = await api('/api/jobs', { method: 'POST', body: JSON.stringify(request) });
    saveJob(job);
    state.selected = job.id;
    state.selectionRevision++;
    state.rendered = '';
    state.tab = 'findings';
    state.visibleFindings = 30;
    renderHistory();
    renderJob(job);
    schedulePoll();
  } catch (error) {
    byId('form-error').textContent = error.message;
    byId('form-error').hidden = false;
    byId('form-error').focus();
    if (error.status === 409) { try { await refreshJobs(); } catch { /* The original busy message remains visible. */ } }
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
    if (!response.ok) { const result = await response.json().catch(() => ({})); throw new Error(result.error || 'The report could not be downloaded. Try again.'); }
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
    announce(`${format.toUpperCase()} report download prepared.`);
  } catch (error) { if (state.selected === job.id) { byId('download-error').textContent = error.name === 'AbortError' ? 'The report download timed out. Check the local server and try again.' : error.message; byId('download-error').hidden = false; } }
  finally { clearTimeout(timeout); button.disabled = false; button.textContent = 'Download'; }
});

byId('targets').addEventListener('input', () => { updateTargetCount(); clearTargetError(); });
form.querySelectorAll('input[name="kind"]').forEach(input => input.addEventListener('change', updateMode));
byId('view-active').addEventListener('click', () => { if (state.active) void selectJob(state.active); });
byId('reconnect').addEventListener('click', () => void startSession());
byId('show-more').addEventListener('click', () => { state.visibleFindings += 30; if (selectedJob()?.report) renderFindings(selectedJob().report); });
for (const name of tabNames) {
  byId(`${name}-tab`).addEventListener('click', () => setTab(name));
  byId(`${name}-tab`).addEventListener('keydown', event => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    setTab(event.key === 'Home' ? 'findings' : event.key === 'End' ? 'observations' : name === 'findings' ? 'observations' : 'findings', true);
  });
}
window.addEventListener('pagehide', () => clearTimeout(state.pollTimer));
updateMode();
void startSession();
