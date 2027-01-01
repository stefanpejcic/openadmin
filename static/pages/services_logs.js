const el = id => document.getElementById(id);
const PAGE = 1500;
let logLines = [], logShown = [], logFrom = 0, logLevel = '', logAsk = 0;

// the level a line says itself, a status code decides for a line of an access log
function levelOf(line) {
    const http = line.match(/"[A-Z]+ [^"]*HTTP\/[\d.]+"\s+(\d{3})/);
    if (http) return http[1] >= '500' ? 'error' : '';
    const field = line.match(/\b(?:level|lvl|severity)["']?\s*[=:]\s*["']?(\w+)/i) || line.match(/\[(?:\w+:)?(error|err|crit|critical|alert|emerg|fatal|warn|warning|info|notice|debug|note|system)\]/i);
    const word = field ? field[1] : (line.match(/\b(ERROR|FATAL|CRITICAL|PANIC|WARN|WARNING|INFO|DEBUG|NOTICE)\b/) || line.match(/\b(error|fatal|panic|warning)\b\s*:/i) || line.match(/\b(failed|failure|Traceback)\b/) || [])[1];
    if (!word) return '';
    if (/^(err|error|crit|critical|alert|emerg|fatal|panic|failed|failure|traceback|dpanic)$/i.test(word)) return 'error';
    return /^warn/i.test(word) ? 'warn' : '';
}

function lineNodes(list) {
    const box = document.createDocumentFragment();
    list.forEach(l => {
        const row = document.createElement('span');
        row.className = 'log-line' + (l.level ? ' is-' + l.level : '');
        const time = l.text.match(/^\[?(?:\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d[^\s\]]*|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d)\]?/);
        if (time) {
            const t = document.createElement('span');
            t.className = 'log-time';
            t.textContent = time[0];
            row.append(t, l.text.slice(time[0].length));
        } else row.append(l.text);
        row.append('\n');
        box.append(row);
    });
    return box;
}

function showLines() {
    const q = el('log-filter').value.toLowerCase();
    logShown = logLines.filter(l => (!logLevel || l.level === logLevel) && (!q || l.text.toLowerCase().includes(q)));
    logFrom = Math.max(0, logShown.length - PAGE);
    const content = el('log-content');
    if (logShown.length) content.replaceChildren(lineNodes(logShown.slice(logFrom)));
    else content.textContent = 'No line matches.';
    el('log-earlier').hidden = !logFrom;
    el('log-count').textContent = (logShown.length < logLines.length ? logShown.length.toLocaleString('en') + ' of ' : '') + logLines.length.toLocaleString('en') + (logLines.length === 1 ? ' line' : ' lines');
    toNewest();
}

// a long log is drawn from its end, the part above comes when it is asked for
function showEarlier() {
    const screen = el('log-screen'), below = screen.scrollHeight - screen.scrollTop, to = logFrom;
    logFrom = Math.max(0, logFrom - PAGE);
    el('log-content').prepend(lineNodes(logShown.slice(logFrom, to)));
    el('log-earlier').hidden = !logFrom;
    screen.scrollTop = screen.scrollHeight - below;
}

function toNewest() { const s = el('log-screen'); s.scrollTop = s.scrollHeight; atNewest(); }
function atNewest() { const s = el('log-screen'); el('log-newest').hidden = el('log-term').dataset.state !== 'lines' || s.scrollHeight - s.scrollTop - s.clientHeight < 80; }

function showState(state, text, note) {
    el('log-term').dataset.state = state;
    if (text) el('log-content').textContent = text;
    el('log-note').textContent = note || '';
    el('log-earlier').hidden = true;
    if (state !== 'lines') el('log-count').textContent = '';
    atNewest();
}

function chosen() {
    const option = el('log-select').selectedOptions[0];
    const path = (option.textContent.match(/\(([^()]*)\)\s*$/) || [])[1] || '';
    return { name: option.value, path, container: !path.includes('/') };
}

// SHOW LOG FILE CONTENT
function fetchLog() {
    const logName = el('log-select').value;
    if (logName === '/settings/updates/log/' || logName === '/services/crashlogs/log/') {
        window.location.href = logName;
        return;
    }
    if (!logName) return;
    const ask = ++logAsk, log = chosen();
    showState('loading', 'Loading…', log.path);
    el('log-list').hidden = true;

    fetch(`/services/logs/raw?log_name=${encodeURIComponent(logName)}&lines=${el('lines-select').value}`)
        .then(response => response.json().then(data => ({ status: response.status, data })))
        .then(({ status, data }) => {
            if (ask !== logAsk) return;
            const text = data.content || '', failed = log.container && text.startsWith('Error retrieving logs from ');
            logLines = [];
            if (status === 404) showState('missing', 'There is no such file on this server.', log.path + ' was never written, or it was removed.');
            else if (data.error || failed) showState('error', 'This log could not be read.', data.error || text.trim());
            else if (!text.trim()) showState('empty', 'The log file is empty.', log.path);
            else {
                // container logs carry terminal colours
                logLines = text.replace(/\x1b\[[\d;]*m/g, '').replace(/\r?\n$/, '').split(/\r?\n/).map(t => ({ text: t, level: levelOf(t) }));
                logLevel = '';
                showState('lines');
                document.querySelectorAll('[data-level]').forEach(b => {
                    const n = logLines.filter(l => l.level === b.dataset.level).length;
                    b.hidden = !n;
                    b.setAttribute('aria-pressed', 'false');
                    b.textContent = n.toLocaleString('en') + (b.dataset.level === 'error' ? (n === 1 ? ' error' : ' errors') : (n === 1 ? ' warning' : ' warnings'));
                });
                showLines();
            }
            // a container's log is rotated by podman, there is no file to delete
            el('truncate-btn').classList.toggle('hidden', log.container || status === 404);
            el('download-btn').classList.toggle('hidden', status === 404);
        })
        .catch(error => {
            if (ask !== logAsk) return;
            console.error('Error fetching log:', error);
            showState('error', 'Error fetching log data.', 'The server did not answer, try again.');
        });
}

function updateURLParams() {
    const url = new URL(window.location);
    url.searchParams.set('log_name', el('log-select').value);
    url.searchParams.set('lines', el('lines-select').value);
    // Update URL without reloading the page
    history.replaceState(null, '', url.toString());
}

// DOWNLOAD LOG FILE
function downloadLog() {
    const log = chosen();
    const save = blob => {
        const downloadUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = downloadUrl;
        a.download = `${log.name}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(downloadUrl);
    };
    // no file behind a container's log, what is loaded is saved
    if (log.container) return save(new Blob([logLines.map(l => l.text).join('\n') + '\n'], { type: 'text/plain' }));

    fetch(`/services/logs/raw?log_name=${encodeURIComponent(log.name)}`, {
        method: 'POST',
        headers: {
            'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content
        }
    })
    .then(response => { if (!response.ok) throw new Error(response.status); return response.blob(); })
    .then(save)
    .catch(error => {
        console.error('Error downloading log:', error);
        showToast('Error downloading log file.', 'error');
    });
}

// EMPTY LOG CONTENT
async function truncateLog() {
    const log = chosen();
    if (!(await opConfirm(`Delete everything in ${log.name}? The file stays, its lines can't be brought back.`))) return;
    fetch(`/services/logs/raw?log_name=${encodeURIComponent(log.name)}`, {
        method: 'DELETE',
        headers: {
            'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content
        }
    })
    .then(response => response.json())
    .then(data => { showToast(data.error || data.message, data.error ? 'error' : 'success'); if (!data.error) fetchLog(); })
    .catch(() => showToast('Failed to reach the server.', 'error'));
}

document.addEventListener('DOMContentLoaded', function () {
    const params = new URLSearchParams(window.location.search);
    const pick = (select, value) => { const o = [...select.options].find(o => o.value === value && !o.disabled); if (o) o.selected = true; return !!o; };
    const changed = () => { fetchLog(); updateURLParams(); };
    pick(el('lines-select'), params.get('lines'));
    if (params.get('log_name') && pick(el('log-select'), params.get('log_name'))) fetchLog();

    el('log-select').addEventListener('change', changed);
    el('lines-select').addEventListener('change', () => { if (el('log-select').value) changed(); });
    el('truncate-btn').addEventListener('click', truncateLog);
    el('log-earlier').addEventListener('click', showEarlier);
    el('log-newest').addEventListener('click', toNewest);
    el('log-screen').addEventListener('scroll', atNewest, { passive: true });
    let wait;
    el('log-filter').addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(showLines, 120); });
    document.querySelectorAll('[data-level]').forEach(b => b.addEventListener('click', () => {
        logLevel = logLevel === b.dataset.level ? '' : b.dataset.level;
        document.querySelectorAll('[data-level]').forEach(o => o.setAttribute('aria-pressed', String(o.dataset.level === logLevel)));
        showLines();
    }));
    el('log-wrap').addEventListener('click', e => {
        const on = el('log-term').classList.toggle('is-long');
        e.currentTarget.setAttribute('aria-pressed', String(!on));
    });
    el('log-copy').addEventListener('click', () => {
        const text = logShown.map(l => l.text).join('\n');
        navigator.clipboard.writeText(text).then(() => showToast('Copied.', 'success'), () => showToast('Could not copy, select the lines instead.', 'error'));
    });
    el('log-list').addEventListener('click', e => {
        const a = e.target.closest('a[data-log]');
        if (!a || e.ctrlKey || e.metaKey || e.shiftKey) return;
        e.preventDefault();
        if (pick(el('log-select'), a.dataset.log)) { changed(); el('log-screen').focus({ preventScroll: true }); }
    });
});
