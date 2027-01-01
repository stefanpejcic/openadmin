// pages of the account backups: /backups/accounts, one account and /backups/settings
(function () {
    const MASK = '********';
    const enc = encodeURIComponent;

    async function call(url, body, method) {
        let res;
        try {
            res = await fetch(url, {
                method: method || (body === undefined ? 'GET' : 'POST'),
                cache: 'no-store',
                headers: body === undefined ? {} : { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch', 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content },
                body: body === undefined ? undefined : JSON.stringify(body),
            });
        } catch (e) { throw new Error('The server could not be reached, try again.'); }
        const type = res.headers.get('Content-Type') || '';
        if (!type.includes('json') || res.redirected) throw new Error(res.ok ? 'You were signed out, load the page again.' : 'Something went wrong, try again.');
        if (res.ok && res.headers.get('Content-Disposition')) return res;
        const data = await res.json();
        if (!res.ok || (data && data.error)) throw new Error((data && (data.error || data.message)) || 'Something went wrong, try again.');
        return data;
    }

    // a file from a POST, so a key never sits behind a plain link
    async function save(url, body) {
        const res = await call(url, body);
        if (!res.headers) return;
        const name = /filename="?([^";]+)/.exec(res.headers.get('Content-Disposition') || '');
        const a = document.createElement('a');
        a.href = URL.createObjectURL(await res.blob());
        a.download = name ? name[1] : 'backup-keys.json';
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }

    function size(n) {
        n = Number(n) || 0;
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let i = 0;
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
        return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + units[i];
    }
    function when(t) {
        const d = new Date(typeof t === 'number' ? t * 1000 : t || NaN);
        if (isNaN(d) || d.getFullYear() < 1971) return '';
        const p = n => String(n).padStart(2, '0');
        return p(d.getDate()) + '.' + p(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
    }
    function lasted(s) {
        s = Math.round(Number(s) || 0);
        if (!s) return '';
        return s < 60 ? s + ' s' : s < 3600 ? Math.round(s / 60) + ' min' : Math.floor(s / 3600) + ' h ' + Math.round(s % 3600 / 60) + ' min';
    }

    const asks = {
        cancel: ['Cancel the running job?', { title: 'Cancel?', ok: 'Stop it', danger: true }],
        disable: ['New backups are no longer made. The ones you have are kept.', { title: 'Turn off backups?', ok: 'Turn off', danger: true }],
        prune: ['Backups past their time are deleted, the way the settings say. This can take a while.', { title: 'Clean up now?', ok: 'Clean up', danger: false }],
        unlock: ['Only do this when nothing is running for this account, on this or another server.', { title: 'Unlock the storage?', ok: 'Unlock', danger: false }],
    };
    // with several servers the master passes the click on to the right one
    const on = server => server ? '/_cluster/n/' + enc(server) : '';
    async function act(username, action, server) {
        if (asks[action] && !await opConfirm(...asks[action])) return false;
        try {
            const r = await call(on(server) + '/backups/accounts/' + enc(username) + '/' + action, {});
            showToast(r.message, 'success');
            return true;
        } catch (e) { showToast(e.message, 'error'); return false; }
    }

    // ---- accounts

    function accounts(running) {
        return {
            when,
            init() {
                // rows with a running job follow it
                let left = running ? Infinity : 0;
                this.watch = () => { left = 5; };
                setInterval(async () => {
                    if (document.hidden || left <= 0) return;
                    left--;
                    await opRefresh('backups');
                    if (document.querySelector('#backup_accounts [data-state=running]')) left = Math.max(left, 2); else if (left === Infinity) left = 0;
                }, 5000);
            },
            async act(username, action, server) {
                if (await act(username, action, server)) { this.watch(); opRefresh('backups'); }
            },
        };
    }

    // ---- settings

    // a cron line as the simple choices, custom when they can't say it
    function parseCron(text) {
        const c = { every: 'custom', step: '6', wday: '1', mday: 1, at: '03:00', text: text || '' };
        const named = { '@hourly': '0 * * * *', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@weekly': '0 0 * * 0', '@monthly': '0 0 1 * *' };
        const p = (named[c.text] || c.text).trim().split(/\s+/);
        if (p.length !== 5) return c;
        const num = (s, max) => /^\d{1,2}$/.test(s) && +s <= max, [m, h, d, mo, w] = p;
        if (mo !== '*' || !num(m, 59)) return c;
        if (d === '*' && w === '*' && m === '0') {
            const step = h === '*' ? '1' : (h.match(/^\*\/(2|3|4|6|8|12)$/) || [])[1];
            if (step) return { ...c, every: 'hour', step };
        }
        if (!num(h, 23)) return c;
        c.at = h.padStart(2, '0') + ':' + m.padStart(2, '0');
        if (d === '*' && w === '*') c.every = 'day';
        else if (d === '*' && num(w, 7)) { c.every = 'week'; c.wday = String(w % 7); }
        else if (w === '*' && num(d, 28) && +d > 0) { c.every = 'month'; c.mday = +d; }
        return c;
    }
    function cronText(c) {
        const [h, m] = (c.at || '03:00').split(':').map(Number);
        switch (c.every) {
            case 'hour': return c.step === '1' ? '0 * * * *' : '0 */' + c.step + ' * * *';
            case 'day': return `${m} ${h} * * *`;
            case 'week': return `${m} ${h} * * ${c.wday}`;
            case 'month': return `${m} ${h} ${c.mday} * *`;
        }
        return c.text.trim();
    }
    const lines = t => t.split('\n').map(l => l.trim()).filter(Boolean);

    function settings(reseller) {
        return {
            s: null, all: {}, cron: {}, exclude: '', iexclude: '', advanced: false, busy: false, tested: null, copied: false, publicKey: '', installing: false, once: '', savedType: '', wasOn: false,
            init() {
                this.fill(window.bkSettingsData);
                // #keys and the links of the section menu may point into the closed part
                const jump = () => { if (['#exclude', '#upkeep', '#limits'].includes(location.hash)) { this.advanced = true; this.$nextTick(() => document.querySelector(location.hash).scrollIntoView()); } };
                addEventListener('hashchange', jump);
                jump();
            },
            fill(s) {
                s.exclude = s.exclude || []; s.iexclude = s.iexclude || []; s.notify.urls = s.notify.urls || [];
                this.all = {};
                if (s.destination.type) this.all[s.destination.type] = Object.fromEntries(Object.entries(s.destination.values || {}).map(([k, v]) => [k, v === 'true' ? true : v]));
                this.cron = parseCron(s.schedule);
                this.exclude = s.exclude.join('\n');
                this.iexclude = s.iexclude.join('\n');
                this.s = s;
                this.wasOn = s.enabled;
                this.savedType = s.destination.type;
                this.copied = !reseller && !s.enabled && !!s.destination.type;
            },
            // what was typed for one destination is still there after a look at another
            values(type) {
                if (!this.all[type]) this.all[type] = {};
                return this.all[type];
            },
            // the first click on a saved password takes all of it, half a mask is no password
            whole(e) { if (e.target.value.includes(MASK)) e.target.select(); },
            changed() { this.$refs.form.dispatchEvent(new Event('op-unsaved', { bubbles: true })); },
            // the server knows a masked address by its place, the ones after a removed one have to be typed again
            dropURL(i) {
                const u = this.s.notify.urls;
                u.splice(i, 1);
                let lost = false;
                for (let n = i; n < u.length; n++) if (u[n].includes(MASK)) { u[n] = ''; lost = true; }
                if (lost) showToast('Enter the addresses below it again, they are saved without showing them.', 'error');
                this.changed();
            },
            keeps() {
                const r = this.s.retention, one = (n, w) => n + ' ' + w + (+n === 1 ? '' : 's');
                switch (r.mode) {
                    case 'days': return 'Backups older than ' + one(r.days, 'day') + ' are deleted.';
                    case 'last': return 'Only the newest ' + one(r.last, 'backup') + (+r.last === 1 ? ' is kept.' : ' are kept.');
                    case 'buckets': return 'One backup is kept for every one of these periods, and the newest ones on top. 0 leaves a period out.';
                }
                return 'Nothing is ever deleted, the storage keeps growing.';
            },
            body() {
                const s = JSON.parse(JSON.stringify(this.s));
                delete s.needs;
                const v = this.all[s.destination.type] || {};
                s.destination.values = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x === true ? 'true' : x === false ? '' : String(x).trim()]));
                s.schedule = cronText(this.cron);
                s.exclude = lines(this.exclude);
                s.iexclude = lines(this.iexclude);
                s.notify.urls = s.notify.urls.map(u => u.trim()).filter(Boolean);
                // an emptied number field
                for (const g of ['retention', 'prune', 'check', 'limits']) for (const k in s[g]) if (s[g][k] === '') s[g][k] = 0;
                if (reseller) for (const k of ['cpu', 'memory', 'parallel']) delete s.limits[k];
                return s;
            },
            async test() {
                this.busy = true;
                this.tested = { ok: true, text: 'Connecting…' };
                try { this.tested = { ok: true, text: (await call('/backups/settings/test', this.body())).message }; this.s.needs = []; }
                catch (e) { this.tested = { ok: false, text: e.message }; }
                this.busy = false;
            },
            async save() {
                // a wrong number in the closed part would stop the save without a word
                if (!reseller || this.s.enabled) {
                    const bad = this.$refs.form.querySelector(':is(input, select, textarea):invalid');
                    if (bad) {
                        if (bad.closest('#advanced-box')) this.advanced = true;
                        this.$nextTick(() => bad.reportValidity());
                        return;
                    }
                }
                if (reseller && !this.s.enabled && !await opConfirm('Your accounts go to the administrator\'s storage from the next backup on. Backups in your own storage stay there.', { title: 'Use the administrator\'s settings?', ok: 'Save' })) return;
                this.busy = true;
                try {
                    const r = await call('/backups/settings', this.body());
                    opClearUnsaved();
                    this.fill(await call('/backups/settings?output=json'));
                    showToast(r.message, 'success');
                } catch (e) { showToast(e.message, 'error'); }
                this.busy = false;
            },
            // set by opencli when the old destination used a password, an own key solves it too
            needsKey() { return !!this.s && (this.s.needs || []).includes('ssh_key') && this.s.destination.type === 'ssh' && !this.ownKey(); },
            ownKey() { const k = this.values('ssh').SSH_IDENTITY; return !!k && k !== MASK; },
            toKey() {
                if (reseller) this.s.enabled = true;
                this.$nextTick(() => { document.getElementById('ssh-step').scrollIntoView({ block: 'center' }); if (!this.publicKey) this.showKey(); });
            },
            async showKey() {
                this.busy = true;
                try {
                    // opencli makes the key for a saved SSH destination
                    if (this.savedType && this.savedType !== 'ssh') await this.keepForKey();
                    this.publicKey = (await call('/backups/settings/ssh-key', {})).public_key;
                    // the mask keeps the key that was just made when the page is saved
                    if (!this.values('ssh').SSH_IDENTITY) this.values('ssh').SSH_IDENTITY = MASK;
                } catch (e) { showToast(e.message, 'error'); }
                this.busy = false;
            },
            // without a key an SSH destination can only be saved turned off
            async keepForKey() {
                const on = this.wasOn && this.savedType === 'ssh' && !!this.values('ssh').SSH_IDENTITY;
                await call('/backups/settings', { ...this.body(), enabled: on });
                this.savedType = 'ssh';
                this.wasOn = on;
                this.changed();
            },
            async installKey() {
                if (!this.once || this.busy) return;
                const password = this.once, on = this.s.enabled;
                this.busy = true;
                try {
                    // the key goes to the server in the saved settings
                    if (!this.publicKey) await this.showKey();
                    if (!this.publicKey) return;
                    this.busy = true;
                    await this.keepForKey();
                    const r = await call('/backups/settings/ssh-install', { password });
                    this.fill(await call('/backups/settings?output=json'));
                    this.once = ''; this.installing = false;
                    opClearUnsaved();
                    if (on !== this.s.enabled) { this.s.enabled = on; this.changed(); }
                    showToast(r.message, 'success');
                } catch (e) { showToast(e.message, 'error'); }
                finally { this.busy = false; this.once = ''; }
            },
            async readKey() {
                const v = this.values('ssh');
                try {
                    const r = await call('/backups/settings/host-key', { host: v.SSH_HOST_NAME || '', port: String(v.SSH_PORT || '') });
                    v.SSH_HOST_PUBLIC_KEY = r.key;
                    this.changed();
                    showToast('Compare this key with the one on the backup server.', 'success');
                } catch (e) { showToast(e.message, 'error'); }
            },
            exportKeys: () => exportKeys(''),
        };
    }

    async function exportKeys(account) {
        if (!await opConfirm('Anyone with this file and access to the storage can read the backups. Keep it outside of this server.', { title: account ? 'Download the key of ' + account + '?' : 'Download all keys?', ok: 'Download', danger: false })) return;
        try { await save('/backups/keys/export', { account }); } catch (e) { showToast(e.message, 'error'); }
    }

    // ---- one account

    const KINDS = { files: 'website files', database: 'database', mailbox: 'mailbox', dns: 'DNS zone', vhost: 'web server settings', crons: 'cron jobs', all: 'the whole account' };
    const ACTIONS = { run: 'Backup', backup: 'Backup', check: 'Check', prune: 'Clean-up', restore: 'Restore', delete: 'Backup deleted', reindex: 'List read again', unlock: 'Unlocked', forget: 'Old backups removed', enable: 'Turned on', disable: 'Turned off', pause: 'Paused', resume: 'Resumed', cancel: 'Cancelled', download: 'Download' };
    const STATES = { failed: ['Failed', 'is-failed'], nowhere: ['No destination', 'is-warning'], running: ['Running', 'is-running'], waiting: ['No backup yet', 'is-warning'], ok: ['Backed up', 'is-done'], paused: ['Paused', ''], off: ['Off', ''] };
    const STEPS = { collect: 'getting ready', upload: 'uploading', cleanup: 'cleaning up', check: 'checking', list: 'reading the list' };
    const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : /x$/.test(w) ? 'es' : 's');

    function account(name) {
        const user = window.bkAccountData.username, base = '/backups/accounts/' + enc(user);
        return {
            a: window.bkAccountData, view: 'backups', list: null, loading: false, problem: '', open: null, kind: 'files', picked: [], mode: 'overwrite', busy: false, limit: 50,
            folder: { path: '/html', dirs: [], files: [], loading: false, error: '', limit: 500, count: 0 },
            log: null, logError: '', lines: 50, stats: [], statsError: '', soon: 0,
            size, when, lasted, suspended: user.startsWith('SUSPENDED_'),
            init() {
                this.view = document.getElementById('views').dataset.tab;
                addEventListener('op-view', e => { this.view = e.detail; this.fetchView(); });
                this.load();
                if (this.view !== 'backups') this.fetchView();
                setInterval(() => this.follow(), 4000);
            },
            fetchView() {
                if (this.view === 'history') this.loadLog();
                if (this.view === 'storage') this.loadStats();
            },
            dot() { return STATES[this.a.state]?.[1]; },
            label() {
                const p = this.a.running && this.a.progress;
                if (p) return (ACTIONS[p.action] || 'Running') + (p.step ? ', ' + (STEPS[p.step] || p.step) : '') + (p.percent ? ' ' + p.percent + '%' : '');
                return STATES[this.a.state]?.[0] || this.a.state;
            },
            action: k => ACTIONS[k] || k,
            async load() {
                this.loading = true;
                try { this.list = (await call(base + '/snapshots')).sort((x, y) => new Date(y.time) - new Date(x.time)); this.problem = ''; }
                catch (e) { this.problem = e.message; }
                this.loading = false;
            },
            shown() { return (this.list || []).slice(0, this.limit); },
            async loadLog() {
                try { this.log = await call(base + '/log?lines=' + this.lines); this.logError = ''; } catch (e) { this.logError = e.message; }
            },
            async loadStats() {
                try {
                    const s = await call(base + '/stats');
                    // the sizes are named the way restic names them
                    this.stats = [['Size in storage', size(s.total_size)], ['Before compression', s.total_uncompressed_size ? size(s.total_uncompressed_size) : ''], ['Backups', s.snapshots_count ?? ''],
                        ['Last check', when(s.last_check) || 'Never'], ['Last clean-up', when(s.last_prune) || 'Never'], ['Folder', s.folder || '']].filter(x => x[1] !== '');
                    this.statsError = '';
                } catch (e) { this.statsError = e.message; }
            },
            // after an action, and as long as something runs
            async follow() {
                if (document.hidden || (!this.a.running && this.soon <= 0)) return;
                const was = this.a.running;
                this.soon--;
                await this.refresh();
                if (was && !this.a.running) { this.load(); this.fetchView(); }
            },
            async refresh() { try { this.a = await call(base + '?output=json'); } catch (e) { /* the next round */ } },
            async act(action) {
                this.busy = true;
                if (await act(user, action)) { this.soon = 5; await this.refresh(); this.fetchView(); }
                this.busy = false;
            },
            contents(b) {
                const t = b.types || [], out = [];
                if (t.includes('files')) out.push('Files');
                if ((b.databases || []).length) out.push(plural(b.databases.length, 'database'));
                if ((b.mailboxes || []).length) out.push(plural(b.mailboxes.length, 'mailbox'));
                if ((b.domains || []).length) out.push(plural(b.domains.length, 'domain'));
                if (t.includes('crons')) out.push('cron jobs');
                return out.join(', ') || 'Empty';
            },
            async remove(b) {
                if (!await opConfirm('The backup from ' + when(b.time) + ' can\'t be brought back. Other backups are not affected.', { title: 'Delete this backup?', ok: 'Delete', danger: true })) return;
                try { showToast((await call(base + '/delete', { snapshot: b.id })).message, 'success'); this.load(); this.refresh(); }
                catch (e) { showToast(e.message, 'error'); }
            },
            show(b) {
                this.open = b;
                this.pick(this.tabs()[0][0]);
                scrollTo({ top: 0 });
            },
            tabs() {
                const b = this.open, t = b.types || [], out = [];
                if (t.includes('files')) out.push(['files', 'Files']);
                if ((b.databases || []).length) out.push(['database', 'Databases']);
                if ((b.mailboxes || []).length) out.push(['mailbox', 'Mailboxes']);
                if ((b.domains || []).length && t.includes('dns')) out.push(['dns', 'DNS zones']);
                if ((b.domains || []).length && (t.includes('vhosts') || t.includes('vhost'))) out.push(['vhost', 'Web server']);
                if (t.includes('crons')) out.push(['crons', 'Cron jobs']);
                return [...out, ['all', 'Whole account']];
            },
            pick(kind) {
                this.kind = kind;
                this.picked = [];
                this.mode = 'overwrite';
                if (kind === 'files') this.browse('/html');
            },
            crumbs() {
                const parts = this.folder.path.split('/').filter(Boolean);
                return parts.map((name, i) => ({ name: i ? name : 'Files', path: '/' + parts.slice(0, i + 1).join('/') }));
            },
            async browse(path) {
                const id = this.open.id;
                this.folder = { path, dirs: [], files: [], loading: true, error: '', limit: 500, count: 0 };
                const turn = this.folder;
                let got = { dirs: [], files: [] }, error = '';
                try { got = await call(base + '/files?' + new URLSearchParams({ snapshot: id, path })); } catch (e) { error = e.message; }
                // another folder was opened in the meantime
                if (!this.open || this.open.id !== id || this.folder.path !== path) return;
                this.folder = { ...turn, dirs: got.dirs || [], files: got.files || [], loading: false, error, count: (got.dirs || []).length + (got.files || []).length };
            },
            rows() {
                const b = this.open;
                switch (this.kind) {
                    case 'files': {
                        const key = n => this.folder.path.replace(/\/$/, '') + '/' + n;
                        return [...this.folder.dirs.map(d => ({ key: key(d.name), name: d.name, dir: true })), ...this.folder.files.map(f => ({ key: key(f.name), name: f.name, bytes: f.bytes, mtime: f.mtime }))].slice(0, this.folder.limit);
                    }
                    case 'database': return b.databases.map(d => ({ key: d.engine ? d.engine + ':' + d.name : d.name, name: d.name, note: [{ mysql: 'MySQL', postgres: 'PostgreSQL' }[d.engine] || d.engine, size(d.bytes)].filter(Boolean).join(', ') }));
                    case 'mailbox': return b.mailboxes.map(m => ({ key: m.name, name: m.name, note: plural(m.messages || 0, 'message') + ', ' + size(m.bytes) }));
                    case 'dns': case 'vhost': return b.domains.map(d => ({ key: d, name: d, note: '' }));
                }
                return [];
            },
            has(key) { return this.picked.includes(key); },
            toggle(key) { this.picked = this.has(key) ? this.picked.filter(k => k !== key) : [...this.picked, key]; },
            all(on) { this.picked = on ? this.rows().map(f => f.key) : []; },
            ready() { return this.kind === 'crons' || this.kind === 'all' || this.picked.length > 0; },
            download(item) {
                const q = new URLSearchParams({ snapshot: this.open.id, type: this.kind });
                if (item) q.append('item', item);
                return base + '/download?' + q;
            },
            restoreLabel() {
                if (this.kind === 'all') return 'Restore the whole account';
                return 'Restore ' + (this.kind === 'crons' ? 'cron jobs' : plural(this.picked.length, 'item'));
            },
            async restore() {
                const risky = this.kind === 'all' || this.mode === 'exact', n = this.picked.length;
                const what = this.kind === 'all' || this.kind === 'crons' ? KINDS[this.kind] : KINDS[this.kind] + ': ' + this.picked.slice(0, 3).map(k => k.replace(/^\/html\//, '')).join(', ') + (n > 3 ? ' and ' + (n - 3) + ' more' : '');
                const lose = this.mode === 'exact' ? ' Anything added after this backup is deleted.' : ' What is there now is replaced, files added later stay.';
                const text = 'From the backup of ' + when(this.open.time) + ': ' + what + '.' + (['files', 'mailbox', 'all'].includes(this.kind) ? lose : ' What is there now is replaced.');
                if (!await opConfirm(text, { title: 'Restore to ' + name + '?', ok: 'Restore', danger: true, confirmText: risky ? name : undefined })) return;
                this.busy = true;
                try {
                    const r = await call(base + '/restore', { snapshot: this.open.id, type: this.kind, items: this.picked, mode: this.mode, confirm: risky ? name : '' });
                    showToast(r.message, 'success');
                    this.picked = [];
                    this.soon = 5;
                    await this.refresh();
                } catch (e) { showToast(e.message, 'error'); }
                this.busy = false;
            },
            exportKey: () => exportKeys(name),
        };
    }

    // ---- accounts of a server that is gone

    function recover(server, name, running) {
        return {
            when, size, to: '', as: '', picked: [], busy: false,
            init() {
                setInterval(() => { if (!document.hidden && running) opRefresh('recoveries').then(() => { running = !!document.querySelector('[data-recovery=open]'); }); }, 5000);
            },
            all(on) { this.picked = on ? [...document.querySelectorAll('.bk-lost:not(:disabled)')].map(x => x.value) : []; },
            async start(select) {
                const where = select.options[select.selectedIndex].text, n = this.picked.length;
                const text = plural(n, 'account') + ' will be made on ' + where + ' from the newest backup. Only do this when ' + name + ' is gone for good. If it comes back, its backups of these accounts are stopped, but its websites and mail are not.';
                if (!await opConfirm(text, { title: 'Recover ' + plural(n, 'account') + '?', ok: 'Recover', danger: true, confirmText: name })) return;
                this.busy = true;
                try {
                    const r = await call('/backups/recover', { server, to: this.to, accounts: this.picked, as: n === 1 ? this.as.trim() : '', confirm: name });
                    showToast(r.message, 'success');
                    location.reload();
                } catch (e) { showToast(e.message, 'error'); this.busy = false; }
            },
        };
    }

    document.addEventListener('alpine:init', () => {
        Alpine.data('bkRecover', recover);
        Alpine.data('bkAccounts', accounts);
        Alpine.data('bkSettings', settings);
        Alpine.data('bkAccount', account);
    });
})();
