/* full screen setup: every step is a form, Continue saves it in one request and slow parts go on in the background */
(function () {
    'use strict';
    var $ = function (q, el) { return (el || document).querySelector(q); };
    var all = function (q, el) { return [].slice.call((el || document).querySelectorAll(q)); };
    var D = JSON.parse($('#setup-data').textContent), O = D.options, NOW = D.now, S = D.status;
    var steps = O.steps, names = all('.ob-steps button').map(function (b) { return b.firstElementChild.nextElementSibling.firstChild.textContent; });
    var last = steps.length - 1, first = steps.indexOf(O.first), ee = O.enterprise, i = 0;
    var csrf = $('meta[name=csrf-token]').content;
    var DAY = { daily: 'Every day', weekly: 'Every week', monthly: 'Every month' };
    var JOBS = { dns: ['DNS', 'services'], mail: ['Email', 'services'], ftp: ['FTP', 'services'], gavran: ['Gavran', 'services'], firewall: ['The firewall', 'security'], crowdsec: ['CrowdSec', 'security'], scanner: ['The malware scanner', 'security'], theme: ['The theme', 'look'], languages: ['Languages', 'languages'], account: ['The account', 'accounts'] };

    document.body.classList.add(ee ? 'ee' : 'ce');

    // --- requests ---
    function send(url, body, opt) {
        var h = { 'X-CSRFToken': csrf, Accept: 'application/json' };
        if (body && !(body instanceof FormData) && !(body instanceof URLSearchParams)) { body = JSON.stringify(body); h['Content-Type'] = 'application/json'; }
        return fetch(url, Object.assign({ method: body === undefined ? 'GET' : 'POST', headers: h, body: body, credentials: 'same-origin' }, opt)).then(function (r) {
            if (r.redirected && /\/login/.test(r.url)) { location.reload(); return new Promise(function () {}); }
            return r.json().catch(function () { return {}; }).then(function (j) {
                if (!r.ok || j.success === false) throw Object.assign(new Error(j.error || 'It did not work, try again.'), { field: j.field });
                return j;
            });
        }, function () { throw new Error('No answer from the server, check your connection and try again.'); });
    }
    function form(o) { return new URLSearchParams(o); }
    // one save at a time and in order, a draft never lands after the step it belongs to
    var queue = Promise.resolve();
    function save(step, action, next, left) {
        clearTimeout(draftT);
        var body = { step: step, action: action, next: next, left: left };
        if (action === 'draft' || action === 'done') body.values = read(step, action === 'draft');
        var run = queue.then(function () { return send('/onboarding/save', body); }).then(function (s) { paint(s); });
        queue = run.catch(function () {});
        return run;
    }

    // --- fields ---
    function F(step) { return $('[data-step="' + step + '"]'); }
    function el(step, name) { return all('[name="' + name + '"]', F(step)).filter(function (x) { return !out(x); })[0] || $('[name="' + name + '"]', F(step)); }
    // a field in a closed part of the form isn't sent
    function out(x) {
        if (x.disabled && x.name !== 'installed') return true;
        if (x.type === 'hidden') x = x.parentNode;
        for (; x && !x.matches('form'); x = x.parentNode) if (x.hidden) return true;
        return false;
    }
    function read(step, draft) {
        var v = {};
        all('[name]', F(step)).forEach(function (x) {
            if (out(x) || draft && /^(password|secret|token|twofa_code)$/.test(x.name)) return;
            if (x.name === 'installed') { if (x.checked) v.installed = (v.installed ? v.installed + ',' : '') + x.value; } else if (x.type === 'radio' || 'one' in (x.closest('label') || x).dataset) { if (x.checked) v[x.name] = x.value; else if (!(x.name in v)) v[x.name] = ''; } else if (x.type === 'checkbox') v[x.name] = x.checked ? '1' : ''; else v[x.name] = x.value.trim();
        });
        if (step === 'security' && NOW.security.ssh && v.ssh !== NOW.security.ssh) v.ssh_open = '1';
        return v;
    }
    function fill(step, v) {
        all('[name]', F(step)).forEach(function (x) {
            var y = v[x.name];
            if (y === undefined) return;
            if (x.name === 'installed') x.checked = x.disabled || y.split(',').indexOf(x.value) >= 0;
            else if (x.type === 'radio' || x.type === 'checkbox') x.checked = x.type === 'checkbox' && !('one' in x.closest('label').dataset) ? y === '1' : x.value === y && (y !== '' || x.type === 'radio');
            else if (x.type !== 'password') x.value = y;
        });
    }
    function on(step, name) { var x = el(step, name); return !!x && x.checked && !out(x); }
    function val(step, name) { return read(step)[name] || ''; }
    function msg(q, text, cls) { var e = $(q); e.textContent = text || ''; e.classList.remove('ok', 'no'); if (cls) e.classList.add(cls); }
    function hide(q, h) { all(q).forEach(function (e) { e.hidden = h; }); }
    function into(e) { setTimeout(function () { if (!e.hidden) e.scrollIntoView({ block: e.offsetHeight > $('#body').clientHeight ? 'start' : 'nearest', behavior: 'smooth' }); }); }
    function ico(n) { return '<i class="ri" aria-hidden="true"><svg><use href="#i-' + n + '"/></svg></i>'; }
    function esc(t) { var d = document.createElement('div'); d.textContent = t; return d.innerHTML.replace(/"/g, '&quot;'); }
    var RING = $('.op-pick-draw').outerHTML;
    function row(cls, icon, title, text, tag) { return '<div class="op-pick-card ' + cls + '"><span class="op-pick-ring">' + RING + ico(icon) + '</span><span class="op-pick-text"><strong>' + esc(title) + '</strong><small>' + esc(text) + '</small></span>' + (tag || '') + '</div>'; }
    function busy(b, text) { var was = b.dataset.was || b.textContent; b.dataset.was = was; b.disabled = !!text; b.textContent = text || was; }

    // --- errors of a step ---
    function clearErr(f) { all('.ad-err', f).forEach(function (e) { e.remove(); }); all('[aria-invalid]', f).forEach(function (e) { e.removeAttribute('aria-invalid'); }); }
    function showErr(step, err) {
        var f = F(step), x = err.field && el(step, err.field), p = document.createElement('p'), at = x && !out(x) && (x.closest('.ad-field,.op-pick,.ad-hook,.ad-logos,.ob-php') || x);
        clearErr(f);
        p.className = 'ad-err'; p.setAttribute('role', 'alert'); p.textContent = err.message;
        if (at) { at.after(p); if (!/radio|checkbox/.test(x.type)) { x.setAttribute('aria-invalid', 'true'); x.focus({ preventScroll: true }); } } else f.append(p);
        p.scrollIntoView({ block: 'center' });
    }

    // --- license ---
    $('#lick').textContent = O.license || 'saved';
    function license() { hide('#key', ee || !$('[name=edition][value=enterprise]').checked); }
    $('#keyi').oninput = function () { $('#act').disabled = this.value.trim().length < 8; msg('#keyr'); };
    $('#act').onclick = function () {
        var b = this;
        busy(b, 'Checking…');
        send('/onboarding/license', form({ key: $('#keyi').value.trim() })).then(function () {
            msg('#keyr', 'The key is right. Unlocking Enterprise…', 'ok');
            var n = 0;
            (function wait() {
                setTimeout(function () {
                    send('/onboarding/status').then(function (s) { return s.enterprise; }, function () { return false; }).then(function (ok) { if (ok || ++n > 40) location.reload(); else wait(); });
                }, 700);
            })();
        }, function (e) { busy(b); msg('#keyr', e.message, 'no'); });
    };

    // --- domain ---
    var dns = { name: '', state: '' }, dnsT, dnsN = 0;
    all('[data-ip]').forEach(function (e) { e.textContent = O.ip; });
    all('[data-pp]').forEach(function (e) { e.textContent = O.panel_port; });
    all('[data-ap]').forEach(function (e) { e.textContent = O.admin_port; });
    function domain() { return el('server', 'domain').value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''); }
    function dnsOK() { return dns.name === domain() && (dns.state === 'here' || dns.state === 'cloudflare'); }
    function checkDNS(now) {
        var d = domain(), n = ++dnsN, full = /^([a-z0-9-]+\.)+[a-z0-9-]{2,}$/.test(d);
        clearTimeout(dnsT);
        all('[data-dom]').forEach(function (e) { e.textContent = d || 'your-domain'; });
        if (d === dns.name && dns.state && !now) return drawDNS();
        dns = { name: d, state: full ? 'wait' : '' };
        drawDNS();
        if (full) dnsT = setTimeout(function () {
            send('/onboarding/dns', form({ domain: d })).then(function (r) { if (n === dnsN) { dns = { name: d, state: r.state, ips: r.ips }; drawDNS(); } }, function (e) { if (n === dnsN) { dns = { name: d, state: 'err', text: e.message }; drawDNS(); } });
        }, now ? 0 : 450);
    }
    function drawDNS() {
        var s = dns.state, d = dns.name, bad = /^(none|other|ipv6)$/.test(s);
        hide('#dns', !s);
        $('#dns').className = 'ad-dns ' + (s === 'here' ? 'ok' : s === 'wait' ? '' : 'no');
        $('#dns span').textContent = { wait: 'Checking where it points…', here: d + ' points to this server (' + O.ip + ')', cloudflare: d + ' goes through the Cloudflare proxy', none: d + ' has no DNS record yet', other: d + ' points to ' + (dns.ips || []).join(', ') + ', not to this server', ipv6: d + ' also has an AAAA record of another server', err: dns.text }[s] || '';
        hide('#cf', s !== 'cloudflare');
        hide('#rec', !bad);
        $('#recp').textContent = s === 'ipv6' ? 'The IPv6 address ' + (dns.ips || []).filter(function (x) { return x.indexOf(':') > 0; }).join(', ') + ' is not on this server, and the certificate is checked over IPv6 first. Delete the AAAA record and keep only this one:' : 'Add this record where the domain is registered, then check again. You can also go on, the server keeps its current address until the domain points here.';
        passkey();
    }
    $('#again').onclick = function () { checkDNS(true); };
    function stage() { return ['dns', 'ssl', 'panel', 'admin', 'ready'].indexOf(S.state.domain.stage || ''); }
    function liveText() { var d = S.state.domain, n = stage(); return !d.name ? '' : d.error ? (n < 1 ? 'Waiting for DNS' : n === 1 ? 'SSL needs attention' : 'The address needs attention') : n > 3 ? 'SSL works' : n > 1 ? 'Checking the address…' : 'Getting SSL…'; }
    function drawLive() {
        var d = S.state.domain, n = stage(), t = liveText();
        hide('#live', !d.name || n < 1 && !!d.error);
        $('#live').innerHTML = !d.name ? '' : [['SSL certificate', 'lock-2-line', 'Getting it from Let\'s Encrypt…', 'Issued, renews by itself'], ['OpenPanel', 'user-line', 'Opening it on the new address…', 'Opens over https'], ['OpenAdmin', 'server-line', 'Opening it on the new address…', 'Opens over https']].map(function (x, k) {
            var at = Math.max(1, n) - 1, ok = k < at, cur = k === at, bad = cur && !!d.error;
            return row(ok ? 'is-good' : bad ? 'is-bad' : cur ? 'is-busy' : '', ok ? 'check-line' : x[1], x[0], ok ? x[3] : bad ? d.error : cur ? x[2] : 'Waiting', bad ? '<button type="button" class="ad-try" data-retry>Try again</button>' : '<span class="op-pick-tag">' + (ok ? 'Works' : '') + '</span>');
        }).join('');
        $('#lm').textContent = t;
        $('#lm').className = d.error ? 'no' : n > 3 ? 'ok' : '';
    }

    // --- other servers ---
    var joined;
    function join() {
        var yes = ee && $('[name=cluster][value=join]').checked;
        hide('#join', !yes);
        if (!yes || joined || S.master) return drawJoin();
        joined = true;
        msg('#joinr', 'Making the code…');
        send('/onboarding/join', form({})).then(function (r) { msg('#joinr'); $('#joinu').textContent = r.url; $('#joink').textContent = r.code; hide('#joinc', false); poll(); }, function (e) { joined = false; msg('#joinr', e.message, 'no'); });
    }
    function drawJoin() {
        var m = S.master;
        if (m) { hide('#joinc', false); $('#joinw').className = 'ad-dns ok'; $('#joinw span').textContent = 'Connected to ' + m + ', its settings are here.'; hide('#joinc>.ob-text,#joinc>.ad-kv,#joinc>.ad-cmd', true); $('#syn span').textContent = 'Filled in from ' + m + '. Send a test email to check it.'; }
        hide('#syn', !m);
        F('notifications').classList.toggle('is-syn', !!m);
    }

    // --- services and background jobs ---
    function drawJobs() {
        all('[data-job]').forEach(function (l) {
            var x = $('input', l), tag = $('.op-pick-tag', l), j = S.jobs[l.dataset.job] || {}, was = NOW[l.closest('form').dataset.step][x.name];
            if (locked(l)) return;
            var good = x.checked && (j.state === 'ok' || !j.state && (was === '1' || was === x.value && was !== ''));
            l.classList.toggle('is-busy', x.checked && j.state === 'run');
            l.classList.toggle('is-bad', x.checked && j.state === 'bad');
            l.classList.toggle('is-good', good);
            tag.textContent = !x.checked || !j.state && !good ? '' : j.state === 'run' ? 'Starting…' : j.state === 'bad' ? 'Not started' : 'Running';
            tag.title = j.state === 'bad' ? j.text : '';
        });
    }
    function ptr() {
        var p = S.ptr || {};
        all('[data-ptr]').forEach(function (e) {
            e.hidden = !p.bad;
            if (!p.bad) return;
            e.innerHTML = '<b>Email from this server may end up in spam</b>' + esc(O.ip) + ' has no reverse DNS (PTR) that matches, and Gmail and Outlook refuse or filter such mail. The PTR record of this IP address has to be:<div><code>' + esc(O.ip) + '</code>' + ico('arrow-right-line') + '<code>' + esc(domain() || 'panel.example.com') + '</code><button type="button" data-recheck' + (p.checking ? ' disabled>Checking…' : '>Check again') + '</button></div>';
        });
    }
    function mailOn() { return on('services', 'mail'); }

    // --- security ---
    var SSHKEY = /^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) AAAA[A-Za-z0-9+/]{40,}={0,3}( .*)?$/;
    function ssh() {
        var mode = (all('[name=ssh]').filter(function (x) { return x.checked; })[0] || {}).value, v = $('[name=ssh_key]').value.trim(), has = NOW.security.ssh === 'key';
        hide('#sshk', mode !== 'key' || has);
        hide('#sshc', mode !== 'close');
        if (/PRIVATE KEY/.test(v)) msg('#sshr', 'This is the private key, never share it. Paste the one from the .pub file.', 'no');
        else if (!v) msg('#sshr', 'Passwords keep working until you add a key.');
        else if (SSHKEY.test(v)) msg('#sshr', 'Passwords are turned off after this key is added.', 'ok');
        else msg('#sshr', 'This is not a public SSH key.', 'no');
    }
    var qr;
    function twofa() {
        var x = el('security', 'twofa'), l = x.closest('label'), done = NOW.security.twofa === '1';
        if (done) { x.checked = x.disabled = true; l.classList.add('is-good'); $('.op-pick-tag', l).textContent = 'On'; }
        hide('#twofa', done || !x.checked);
        if (done || !x.checked || qr) return;
        qr = true;
        send('/onboarding/2fa', form({})).then(function (r) { if (r.on) { NOW.security.twofa = '1'; return twofa(); } $('#qr').src = r.qr; $('#qrs').textContent = r.secret; }, function (e) { qr = false; msg('#twofar', e.message, 'no'); });
    }
    $('[name=twofa_code]').oninput = function () {
        var x = this, c = x.value.replace(/\D/g, '');
        if (c.length !== 6 || x.dataset.busy) return;
        x.dataset.busy = 1;
        send('/onboarding/2fa', form({ code: c })).then(function () { NOW.security.twofa = '1'; clearErr(F('security')); twofa(); sum(); }, function (e) { msg('#twofar', e.message, 'no'); x.select(); }).then(function () { delete x.dataset.busy; });
    };
    function passkey() {
        var l = $('[name=passkey]').closest('label'), ok = location.protocol === 'https:' && location.hostname === domain() || !!S.state.domain.name && !(S.state.domain.error) || S.state.done.server === 'done' && dnsOK();
        l.hidden = !ok;
        hide('#pkt', !ok || !$('[name=passkey]').checked);
    }
    function security() {
        ssh(); twofa(); passkey();
        var sc = all('[name=scanner]').filter(function (x) { return x.checked; })[0], fx = $('[name=fixes]').checked, up = $('[name=features]').checked;
        hide('#rt', !sc);
        hide('#rtn', !(sc && sc.value === 'clamav' && $('[name=realtime]').checked));
        hide('#upn', fx);
        $('#upn').textContent = up ? 'Without the patches, update by hand at least once a quarter.' : 'Then update by hand at least once a month.';
    }

    // --- notifications ---
    function notifications() {
        var m = mailOn();
        $('#local').hidden = !m; $('#nmail').hidden = !m;
        if (!m && $('[name=via][value=local]').checked) $('[name=via][value=smtp]').checked = true;
        hide('#smtp', !$('[name=via][value=smtp]').checked);
        if (O.saved_smtp_password) $('#smtp [name=password]').placeholder = 'Saved';
    }
    function test(btn, out_, url, body, text) {
        $(btn).onclick = function () {
            var b = this, v = body();
            if (typeof v === 'string') return msg(out_, v, 'no');
            b.disabled = true; msg(out_, text);
            send(url, form(v)).then(function (r) { msg(out_, r.message || 'Sent, check the channel.', 'ok'); }, function (e) { msg(out_, e.message, 'no'); }).then(function () { b.disabled = false; });
        };
    }
    test('#mailt', '#mailr', '/onboarding/test-email', function () { var v = read('notifications'); return v.email ? v : 'Enter where to send the alerts first.'; }, 'Sending…');
    test('#hookt', '#hookr', '/settings/notifications/test-webhook', function () { var u = val('notifications', 'webhook'); return /^https?:\/\/[^ ]+/.test(u) ? { url: u } : 'Enter an address that starts with https://.'; }, 'Sending…');
    test('#bkt', '#bkr', '/onboarding/test-backup', function () { return read('backups'); }, 'Connecting…');

    // --- defaults ---
    var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    function month(d) { return MON[+d.slice(5, 7) - 1] + ' ' + d.slice(0, 4); }
    (function () {
        var sel = $('[name=php]'), groups = [['Supported', function (p) { return p.until; }], ['No longer supported by php.net', function (p) { return !p.until; }]];
        groups.forEach(function (g) {
            var list = O.php.filter(g[1]), o = document.createElement('optgroup');
            o.label = g[0];
            list.forEach(function (p) { o.append(new Option('PHP ' + p.version + (p.until ? ' (until ' + month(p.until) + ')' : ''), p.version)); });
            if (list.length) sel.append(o);
        });
        all('[name=webserver]').forEach(function (x) { x.closest('label').hidden = O.webservers.indexOf(x.value) < 0; });
    })();
    function php() {
        var v = $('[name=php]').value, p = O.php.filter(function (x) { return x.version === v; })[0] || {}, u = p.until, web = ($('[name=webserver]:checked') || {}).value || '', fixed = !u && p.patched && web.indexOf('litespeed') < 0, soon = u && new Date(u) - Date.now() < 730 * 864e5;
        $('#phpr>span').textContent = v;
        $('#phpr').classList.toggle('is-old', !u && !fixed);
        $('#phps').textContent = v === NOW.defaults.php ? 'Default now' : 'New accounts start with';
        $('#phpv').textContent = 'PHP ' + v;
        $('#phpb').className = 'ob-bars is-' + (fixed ? 'patched' : !u ? 'unsupported' : soon ? 'secure' : 'good');
        $('#phpu').textContent = u ? 'Security fixes until ' + month(u) : fixed ? 'Security fixes by OpenPanel' : 'No security fixes';
        hide('#phpo', !!u || !v || fixed);
    }

    // --- look ---
    var pics = {};
    function look() {
        var yes = $('[name=brand]').checked, dark = $('[name=dark]').checked, n = $('#brand [name=name]').value.trim() || 'OpenPanel';
        hide('#brand', !yes); hide('#dkf', !dark);
        var u = function (k) { return pics[k] || $('[name=' + k + ']').value; }, img = function (q, src, alt) { var b = $(q); b.textContent = ''; if (src) { var m = new Image(); m.src = src; m.alt = alt; b.append(m); } return !!src; };
        if (!img('#pvl', u('logo'), n)) $('#pvl').textContent = n;
        if (!img('#pvd', dark && u('logo_dark') || u('logo'), n)) $('#pvd').textContent = n;
        if (!img('#pvi', u('favicon'), '')) $('#pvi').innerHTML = ico('global-line');
        $('#pvt').textContent = n;
    }
    all('[data-logo]').forEach(function (q) {
        q.onchange = function () {
            var f = q.files[0], k = q.dataset.logo, t = $('span', q.parentNode), was = t.textContent, fd = new FormData();
            q.value = '';
            if (!f) return;
            if (f.size > 1048576) { t.textContent = 'Over 1 MB, pick a smaller one'; return; }
            t.textContent = 'Uploading…';
            fd.append(k + '_file', f);
            send('/onboarding/brand', fd).then(function (r) { $('[name=' + k + ']').value = r.url; pics[k] = URL.createObjectURL(f); t.textContent = f.name; look(); draft(); }, function (e) { t.textContent = e.message || was; });
        };
    });
    var BIG = $('#big'), th = all('[data-big]'), bi = 0;
    function big(k) { bi = (k + th.length) % th.length; var n = $('span', th[bi].parentNode).textContent; $('img', BIG).src = th[bi].dataset.src; $('img', BIG).alt = n + ' theme'; $('strong', BIG).textContent = n; }
    th.forEach(function (b, k) { b.onclick = function () { big(k); BIG.showModal(); }; });
    all('[data-mv]').forEach(function (b) { b.onclick = function () { big(bi + +b.dataset.mv); }; });
    $('#bigx').onclick = function () { BIG.close(); };
    $('#bigu').onclick = function () { $('[name=theme][value="' + th[bi].dataset.big + '"]').checked = true; BIG.close(); changed(); };
    BIG.onclick = function (e) { if (e.target === BIG) BIG.close(); };
    BIG.onkeydown = function (e) { if (e.key === 'ArrowLeft') big(bi - 1); if (e.key === 'ArrowRight') big(bi + 1); e.stopPropagation(); };

    // --- languages ---
    $('#lang').innerHTML = O.languages.map(function (l) { return '<label data-l="' + l.code.slice(0, 2) + '"><input type="checkbox" name="installed" value="' + l.code + '"' + (l.code === 'en-us' ? ' checked disabled' : '') + '><img src="/static/dist/img/flags/' + l.flag + '.svg" alt="" loading="lazy" width="20" height="15"><span lang="' + l.code + '">' + esc(l.name) + '</span></label>'; }).join('');
    function langs() { return all('[name=installed]').filter(function (x) { return x.checked; }); }
    function languages(def) {
        var sel = $('[name=default]'), v = def || sel.value, list = langs();
        sel.innerHTML = '';
        list.forEach(function (x) { sel.append(new Option($('span', x.parentNode).textContent, x.value, false, x.value.slice(0, 2) === v.slice(0, 2))); });
        hide('#langd', list.length < 2);
        $('#langall').textContent = list.length === O.languages.length ? 'Clear' : 'Select all';
    }
    $('#langall').onclick = function () { var yes = this.textContent === 'Select all'; all('[name=installed]:not(:disabled)').forEach(function (x) { x.checked = yes; }); changed(); };

    // --- backups ---
    function backups() {
        var to = ($('[name=to]:checked') || {}).value, m = ($('[data-step=backups] [name=mode]:checked') || {}).value;
        hide('#bk', m !== 'admin'); hide('#bku', m !== 'users'); hide('#bkl', to !== 'later'); hide('#bkw', to === 'later');
        all('[data-to]', F('backups')).forEach(function (x) { x.hidden = x.disabled = x.dataset.to !== to; });
        if (NOW.backups.mode === 'admin') all('#bk [type=password]').forEach(function (x) { x.placeholder = NOW.backups.to === x.closest('fieldset').dataset.to ? 'Saved' : ''; });
    }

    // --- accounts ---
    var BILL = { WHMCS: ['https://github.com/stefanpejcic/openpanel-whmcs-module', 'whmcs'], FOSSBilling: ['https://github.com/stefanpejcic/FOSSBilling-OpenPanel', 'fossbilling'], Blesta: ['https://github.com/Equitia/blesta-module-openpanel', 'blesta'], Clientexec: ['https://github.com/stefanpejcic/openpanel-clientexec', 'clientexec'], WISECP: ['https://github.com/stefanpejcic/openpanel-wisecp-module', 'wisecp'] };
    all('[data-plans]').forEach(function (s) { O.plans.forEach(function (p) { s.append(new Option(p.name + ' (' + [(p.disk || '').replace(/^0( GB)?$/, 'unlimited disk'), p.cpu === '0' ? 'all' : p.cpu].filter(Boolean).join(', ') + ' CPU, ' + (/^0/.test(p.ram) ? 'all' : String(p.ram).replace(/g$/i, ' GB')) + ' RAM)', p.name)); }); });
    function pass() { var a = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789', r = crypto.getRandomValues(new Uint32Array(14)); return [].map.call(r, function (x, k) { return (k === 5 || k === 10 ? '-' : '') + a[x % a.length]; }).join(''); }
    var filesFor = '', files = {};
    function accounts() {
        var m = ($('[data-step=accounts] [name=mode]:checked') || {}).value, p = ($('[name=panel]:checked') || {}).value, b = ($('[name=billing]:checked') || {}).value || '', B = BILL[b], run = S.import;
        hide('#new', m !== 'create'); hide('#bill', m !== 'billing'); hide('#imp', m !== 'import' || !!run && run.status === 'running'); hide('#impj', m !== 'import' || !run);
        if (m === 'create' && !$('#new [name=password]').value) $('#new [name=password]').value = pass();
        hide('#impda', p !== 'directadmin'); hide('#impp', p === 'openpanel'); hide('#impn', p !== 'openpanel');
        if (m === 'import' && !$('#imp').hidden && p !== filesFor) { filesFor = p; list(p); }
        all('[data-bill]').forEach(function (e) { e.textContent = B ? b : 'your system'; });
        if (!B) $('#bill0 [data-bill]').textContent = 'Your system';
        $('#billd span').textContent = B && B[0] ? 'Download the ' + b + ' module' : 'Open the API reference';
        $('#billd').href = B && B[0] || 'https://dev.openpanel.com/openadmin-api/';
        $('#billg').href = B ? 'https://openpanel.com/docs/articles/extensions/openpanel-and-' + B[1] + '/' : 'https://openpanel.com/docs/admin/api/';
        if (S.state.billing && $('#bill1').hidden) { hide('#bill0', true); hide('#bill1', false); fillBill({ username: S.state.billing, host: O.ip, port: O.admin_port, password: 'Shown once, change it under Administrators' }); $('#billn').hidden = true; }
        if (run) $('#impj').innerHTML = run.status === 'running' ? row('is-busy', 'download-2-line', run.file, (run.line || 'Reading the backup') + '. You can go on, it continues in the background.', '<span class="op-pick-tag">Running</span>') : /complete|success|done/i.test(run.status) ? row('is-good', 'check-line', run.file, 'The account is on this server.', '<span class="op-pick-tag">Done</span>') : row('is-bad', 'close-line', run.file, run.line || 'The import stopped.', '<a class="ad-try" href="/import/account/log/' + encodeURIComponent(run.log) + '" target="_blank">See the log</a>');
    }
    function size(n) { return n > 1e9 ? (n / 1073741824).toFixed(1) + ' GB' : Math.max(1, Math.round(n / 1048576)) + ' MB'; }
    function drawFiles(p, pick) {
        var f = files[p] || [];
        $('#files').innerHTML = f.length ? '<p class="ob-text">Found on this server, in /, /home and /root</p>' + f.map(function (x, k) { return '<label class="ad-file"><input type="radio" name="file" value="' + esc(x.path) + '"' + ((pick ? x.path === pick : !k) ? ' checked' : '') + '><span title="' + esc(x.path) + '">' + esc(x.name) + '</span><small>' + size(x.size) + ' · ' + x.date + '</small></label>'; }).join('') : '<p class="ob-text">No backups of this panel found in /, /home and /root.</p>';
        $('#impgo').disabled = !f.length;
    }
    function list(p, pick) {
        if (!files[p]) { $('#files').innerHTML = '<p class="ob-text">Looking for backups…</p>'; $('#impgo').disabled = true; }
        send('/onboarding/backups?panel=' + p).then(function (f) { files[p] = f; if (p === filesFor) drawFiles(p, pick); }, function (e) { if (p === filesFor) $('#files').innerHTML = '<p class="ob-text">' + esc(e.message) + '</p>'; });
    }
    $('#upl').onchange = function () {
        var f = this.files[0], t = $('span', this.parentNode), x = new XMLHttpRequest(), fd = new FormData(), was = 'Upload one from your computer', p = filesFor, q = this;
        if (!f) return;
        q.disabled = true;
        fd.append('file', f);
        x.open('POST', '/import/upload'); x.setRequestHeader('X-CSRFToken', csrf);
        x.upload.onprogress = function (e) { if (e.lengthComputable) t.textContent = 'Uploading ' + f.name + ', ' + Math.round(e.loaded / e.total * 100) + '%'; };
        x.onloadend = function () { var r = {}; try { r = JSON.parse(x.responseText); } catch (e) { /* not JSON, the text below is enough */ } q.disabled = false; q.value = ''; t.textContent = r.path ? was : r.error || 'The upload stopped, try again.'; if (r.path) list(p, r.path); };
        x.send(fd);
    };
    $('#impgo').onclick = function () {
        var b = this, v = read('accounts');
        busy(b, 'Starting…'); msg('#impr');
        send('/onboarding/import', form(v)).then(function (s) { paint(s); accounts(); into($('#impj')); poll(); }, function (e) { msg('#impr', e.message, 'no'); }).then(function () { busy(b); });
    };
    function fillBill(r) { [['bu', 'username'], ['bh', 'host'], ['bp', 'port'], ['bw', 'password']].forEach(function (x) { all('[data-' + x[0] + ']').forEach(function (e) { e.textContent = r[x[1]]; }); }); }
    $('#billgo').onclick = function () {
        var b = this;
        busy(b, 'Creating…'); msg('#billr');
        send('/onboarding/billing', form({})).then(function (r) { S.state.billing = r.username; fillBill(r); hide('#bill0', true); hide('#bill1', false); into($('#bill1')); sum(); }, function (e) { msg('#billr', e.message, 'no'); }).then(function () { busy(b); });
    };

    // --- finish ---
    function finish() {
        var st = S.state, d = st.domain, left = [], done = 0, bad = [], n = stage(), pk = on('security', 'passkey');
        steps.slice(0, last).forEach(function (s, k) { if (isDone(s)) done++; else left.push(k); });
        $('#fint').textContent = left.length ? done + ' of ' + last + ' steps are done. You can come back to the rest from the dashboard.' : 'Everything is set up. You can change it later in OpenAdmin.';
        hide('#finh', !left.length);
        $('#fins').innerHTML = left.map(function (k) { return '<button type="button" data-go="' + k + '">' + names[k] + ico('arrow-right-line') + '</button>'; }).join('');
        hide('#fina', !d.name);
        $('#fina').className = 'ad-dns ' + (d.error ? 'no' : n > 3 ? 'ok' : '');
        $('#fina span').textContent = !d.name ? '' : d.error ? d.error + ' The dashboard opens on the current address.' : n > 3 ? d.name + ' works with SSL. The dashboard opens there and you stay signed in' + (pk ? ', then you add your passkey.' : '.') : liveText() + ' You can wait or go on, the dashboard then opens on the current address.';
        Object.keys(S.jobs).forEach(function (k) { if (S.jobs[k].state === 'bad' && JOBS[k]) bad.push('<div><span><b>' + JOBS[k][0] + ' did not start</b>' + esc(S.jobs[k].text) + '</span><button type="button" data-again="' + JOBS[k][1] + '">Try again</button></div>'); });
        hide('#finb', !bad.length);
        $('#finb').innerHTML = bad.join('');
        var acc = st.account && (S.jobs.account || {}).state !== 'run' ? st.account : '';
        hide('#finl', !acc);
        // three at most, the login to a new account is worth more than another server
        hide('.ad-next [data-to=servers]', !!acc);
        $('#finl').href = '/login/token/' + encodeURIComponent(acc);
        $('#finl span').textContent = 'Log in to ' + acc;
    }
    function leave(to) {
        var b = $('#next'), path = { tour: '/dashboard?tour=1', plans: '/plans', servers: '/server/cluster', passkey: '/security/passkeys' }[to] || D.next || '/dashboard';
        busy(b, 'Saving…');
        clearErr(F('finish'));
        save('finish', 'done', 'finish').then(function () { return send('/onboarding/finish', form({ switch: 1 })); }).then(function (r) {
            if (!r.url) { location.href = path; return; }
            b.textContent = 'Switching the address…';
            move(r.url + (to ? '?to=' + to : ''), path);
        }).catch(function (e) { busy(b); showErr('finish', e); });
    }
    // waits for OpenAdmin on the new address before going there
    function move(url, path) {
        var origin = new URL(url).origin, end = Date.now() + 60000;
        (function wait() {
            setTimeout(function () {
                fetch(origin + '/static/images/favicon.svg', { mode: 'no-cors', cache: 'no-store' }).then(function () { location.href = url; }, function () {
                    if (Date.now() < end) return wait();
                    busy($('#next'));
                    showErr('finish', new Error('OpenAdmin does not open on ' + origin + ' yet. Try again, or open it on this address.'));
                    $('#fina').hidden = false; $('#fina').className = 'ad-dns no';
                    $('#fina span').innerHTML = '<a href="' + esc(path) + '">Open the dashboard on this address</a>';
                });
            }, 1500);
        })();
    }
    // once, only when something was set up and never for people who turned animations off
    function confetti() {
        if (S.state.celebrated || localStorage.opSetupConfetti || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        localStorage.opSetupConfetti = 1;
        var c = document.createElement('canvas'), x = c.getContext('2d'), W = c.width = innerWidth, H = c.height = innerHeight, C = ['#34d399', '#60a5fa', '#fbbf24', '#f472b6', '#a78bfa', '#fafafa'], P = [], t0;
        c.id = 'confetti'; c.setAttribute('aria-hidden', 'true'); document.body.append(c);
        for (var k = 0; k < (W < 700 ? 70 : 140); k++) { var l = k % 2; P.push({ x: l ? 0 : W, y: H * .75, vx: (l ? 1 : -1) * (.25 + Math.random() * .75) * W * .75, vy: -(.6 + Math.random() * .6) * H * 1.05, s: 5 + Math.random() * 5, r: Math.random() * 6, vr: (Math.random() - .5) * 14, c: C[k % C.length] }); }
        requestAnimationFrame(function f(t) {
            t0 = t0 || t;
            var d = (t - t0) / 1000;
            x.clearRect(0, 0, W, H);
            if (d > 2.4) return c.remove();
            x.globalAlpha = Math.min(1, (2.4 - d) / .6);
            P.forEach(function (q) { var g = (1 - Math.exp(-1.6 * d)) / 1.6; x.save(); x.translate(q.x + q.vx * g, q.y + q.vy * g + H * .55 * d * d); x.rotate(q.r + q.vr * d); x.scale(1, Math.cos(q.vr * d)); x.fillStyle = q.c; x.fillRect(-q.s / 2, -q.s / 4, q.s, q.s / 2); x.restore(); });
            requestAnimationFrame(f);
        });
    }

    // --- Enterprise only cards on Community ---
    function locked(l) { return !ee && 'ent' in l.dataset; }
    all('[data-ent]').forEach(function (l) {
        if (!locked(l)) return;
        $('input', l).setAttribute('aria-disabled', 'true');
        $('.op-pick-tag', l).innerHTML = ico('lock-2-line') + 'Enterprise';
        l.addEventListener('click', function (e) {
            e.preventDefault();
            var x = $('input', l), up = $('.ad-up', l.closest('form'));
            // after the browser put the old choice back, it's cleared so no form of another card stays open
            setTimeout(function () { if (x.type === 'radio') all('[name="' + x.name + '"]', x.form).forEach(function (y) { y.checked = false; }); x.checked = false; changed(x.form.dataset.step, true); });
            $('[data-what]', up).textContent = $('strong', l).textContent;
            up.classList.add('is-on');
            up.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        });
    });

    // --- menu ---
    function isDone(s) { return S.state.done[s] === 'done' || s === 'license' && ee; }
    function sum() {
        var card = function (s, n) { return all('.op-pick-card input:checked', F(s)).filter(function (x) { return !out(x) && (!n || n.indexOf(x.name) >= 0); }).map(function (x) { return $('strong', x.closest('label')).textContent; }); };
        var lg = langs().map(function (x) { return $('span', x.parentNode).textContent; }), b = read('backups'), a = read('accounts'), jobs = function (s) { return Object.keys(S.jobs).some(function (k) { return JOBS[k] && JOBS[k][1] === s && S.jobs[k].state === 'bad'; }) ? ' · needs attention' : ''; };
        var v = {
            license: ee ? 'Enterprise' : $('[name=edition][value=enterprise]').checked ? 'Community, no key yet' : 'Community',
            server: S.state.domain.name ? stage() > 3 ? S.state.domain.name : liveText() : S.master ? 'With ' + S.master : 'IP address',
            services: card('services').join(', ') + (S.ptr && S.ptr.bad ? ' · check PTR' : ''),
            security: card('security', ['firewall', 'crowdsec', 'ssh', 'scanner', 'twofa']).join(', '),
            notifications: val('notifications', 'email'),
            defaults: card('defaults').concat('PHP ' + val('defaults', 'php')).join(', '),
            look: (on('look', 'brand') ? (val('look', 'name') || 'Your brand') + ', ' : '') + ($('[name=theme]:checked') ? $('span', $('[name=theme]:checked').parentNode).textContent : ''),
            languages: lg.slice(0, 2).join(', ') + (lg.length > 2 ? ' +' + (lg.length - 2) : ''),
            backups: b.mode === 'users' ? 'Users, on their own' : b.mode === 'admin' && b.to !== 'later' ? DAY[b.often] + ', ' + $('[name=to]:checked').parentNode.textContent : '',
            accounts: a.mode === 'import' ? S.import && S.import.status === 'running' ? 'Importing…' : 'Imported' : a.mode === 'billing' ? 'Billing: ' + a.billing : a.username
        };
        all('.ob-steps button').forEach(function (e, k) { var s = steps[k]; $('small', e).textContent = isDone(s) && v[s] ? v[s] + jobs(s) : ''; });
    }

    // --- showing it all ---
    var DRAW = { license: license, server: join, services: function () {}, security: security, notifications: notifications, defaults: php, look: look, languages: languages, backups: backups, accounts: accounts, finish: finish };
    // paint takes what the server says now, fields are never touched
    function paint(s) {
        if (s) S = s;
        drawLive(); drawJoin(); drawJobs(); ptr(); passkey(); menu(); sum();
        if (steps[i] === 'finish') finish();
        if (steps[i] === 'accounts') accounts();
        poll();
    }
    function menu() {
        all('.ob-steps button').forEach(function (b, k) { b.classList.toggle('is-done', isDone(steps[k]) && (k !== i || !k && ee)); if (k === i) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current'); });
        $('.ob-steps').style.setProperty('--p', i / last);
        $('#c').textContent = 'Step ' + (i + 1) + ' of ' + steps.length;
        $('#cn').textContent = ' · ' + names[i];
    }
    function show(k, focus) {
        all('.ad-up').forEach(function (u) { u.classList.remove('is-on'); });
        i = Math.max(0, Math.min(last, k));
        all('form[data-step]').forEach(function (f) { f.hidden = f.dataset.step !== steps[i]; });
        $('#body').scrollTop = 0;
        busy($('#next')); $('#next').dataset.was = $('#next').textContent = i === last ? 'Open the dashboard' : 'Continue';
        $('#skip').hidden = i === last;
        DRAW[steps[i]]();
        if (steps[i] === 'server') checkDNS();
        paint();
        if (i === last && steps.slice(1, last).some(isDone)) confetti();
        if (focus) { var x = $('.ob-title', F(steps[i])); x.tabIndex = -1; x.focus({ preventScroll: true }); }
    }
    function go(k) { var s = steps[i]; if (k === i) return; show(k, true); save(dirty ? s : steps[i], dirty ? 'draft' : 'go', steps[i], s).catch(function () {}); dirty = false; }

    // --- drafts ---
    var draftT, dirty = false;
    function draft() { dirty = true; clearTimeout(draftT); draftT = setTimeout(function () { if (dirty) { dirty = false; save(steps[i], 'draft', steps[i]).catch(function () {}); } }, 900); }
    function changed(step, quiet) { DRAW[step || steps[i]](); if (steps[i] === 'services') notifications(); drawJobs(); sum(); if (!quiet) draft(); }
    addEventListener('pagehide', function () { if (dirty) { dirty = false; send('/onboarding/save', { step: steps[i], action: 'draft', next: steps[i], values: read(steps[i], true) }, { keepalive: true }).catch(function () {}); } });

    document.addEventListener('input', function (e) {
        var f = e.target.closest('form[data-step]');
        if (!f || !e.target.name || e.target.name === 'twofa_code') return;
        clearErr(f);
        if (e.target.name === 'domain') checkDNS();
        if (/^(INPUT|TEXTAREA)$/.test(e.target.tagName) && !/radio|checkbox/.test(e.target.type)) changed();
    });
    document.addEventListener('change', function (e) {
        var x = e.target, f = x.closest('form[data-step]'), l = x.closest('label');
        if (!f || !x.name || !/radio|checkbox|select-one/.test(x.type)) return;
        if (l && 'one' in l.dataset && x.checked) all('[name="' + x.name + '"]', f).forEach(function (y) { if (y !== x) y.checked = false; });
        clearErr(f);
        all('.ad-up', f).forEach(function (u) { u.classList.remove('is-on'); });
        if (x.name === 'to') msg('#bkr');
        changed();
        if (x.name === 'mode') all('#bk,#new,#imp,#bill').forEach(function (p) { if (p.closest('form') === f) into(p); });
    });
    document.addEventListener('submit', function (e) { e.preventDefault(); next(); });
    document.addEventListener('click', function (e) {
        var t = e.target.closest('[data-go],[data-copy],[data-lic],[data-recheck],[data-retry],[data-again],[data-to]');
        if (!t || t.tagName === 'FIELDSET') return;
        var d = t.dataset;
        if (d.go) go(+d.go);
        else if (d.copy) { var c = d.copy === 'ip' ? O.ip : $('#' + d.copy).textContent; if (navigator.clipboard) navigator.clipboard.writeText(c); else { var r = document.createRange(); r.selectNodeContents(t.previousElementSibling); getSelection().removeAllRanges(); getSelection().addRange(r); document.execCommand('copy'); } t.textContent = 'Copied'; setTimeout(function () { t.textContent = 'Copy'; }, 2000); } else if (d.lic) { $('[name=edition][value=enterprise]').checked = true; go(0); $('#keyi').focus(); } else if ('recheck' in d) { t.disabled = true; t.textContent = 'Checking…'; send('/onboarding/ptr', form({})).then(paint, function () {}); } else if ('retry' in d) { t.disabled = true; send('/onboarding/domain/retry', form({})).then(paint, function () {}); } else if (d.again) { t.disabled = true; save(d.again, 'done', 'finish').catch(function (err) { show(steps.indexOf(d.again)); showErr(d.again, err); }); } else if (d.to) { e.preventDefault(); leave(d.to); }
    });

    // --- moving ---
    var going = false;
    function next() {
        if (going) return;
        var k = i, s = steps[k], b = $('#next'), over = false;
        if (k === last) return leave(on('security', 'passkey') ? 'passkey' : '');
        clearErr(F(s));
        going = true; dirty = false;
        busy(b, 'Saving…');
        var forward = function () { if (over) return; over = true; going = false; S.state.done[s] = S.state.done[s] || 'done'; show(k + 1, true); };
        // most answers are here before anyone notices, a slower one doesn't keep the next step waiting
        var t = setTimeout(forward, 400);
        save(s, 'done', steps[k + 1]).then(forward, function (err) {
            clearTimeout(t); over = true; going = false;
            if (S.state.done[s] === 'done') delete S.state.done[s];
            show(k); showErr(s, err);
        });
    }
    $('#next').onclick = next;
    $('#skip').onclick = function () { var s = steps[i]; dirty = false; save(s, 'skip', steps[i + 1]).catch(function () {}); show(i + 1, true); };

    // --- leaving, the first Esc asks and the second one leaves ---
    var ESC = $('#esc');
    function close() { var b = $('#escl'); b.disabled = true; if (dirty) { dirty = false; save(steps[i], 'draft', steps[i]).catch(function () {}); } queue.then(function () { return send('/onboarding/close', form({})); }).catch(function () {}).then(function () { location.href = D.next || '/dashboard'; }); }
    $('#close').onclick = close;
    $('#escs').onclick = function () { ESC.close(); };
    $('#escl').onclick = close;
    ESC.onclick = function (e) { if (e.target === ESC) ESC.close(); };
    ESC.onkeydown = function (e) { e.stopPropagation(); if (e.key === 'Escape') { e.preventDefault(); if (!e.repeat) close(); } };
    document.addEventListener('keydown', function (e) {
        if (ESC.open || BIG.open || !$('#hi').hidden || e.repeat || e.defaultPrevented) return;
        if (e.key === 'Escape') { e.preventDefault(); ESC.showModal(); return; }
        // left and right change the step, up and down stay for the cards
        if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || e.target.matches('select,textarea,input:not([type=radio]):not([type=checkbox])')) return;
        if (e.key === 'ArrowRight' && i < last) { e.preventDefault(); next(); }
        if (e.key === 'ArrowLeft' && i > 0) { e.preventDefault(); go(i - 1); }
    });

    // --- polling, only while something is going on ---
    var pollT, polls = 0;
    function running() { return Object.keys(S.jobs).some(function (k) { return S.jobs[k].state === 'run'; }) || S.import && S.import.status === 'running' || S.ptr && S.ptr.checking || joined && !S.master; }
    function poll() {
        clearTimeout(pollT);
        if (!running()) { polls = 0; return; }
        pollT = setTimeout(function () {
            if (document.hidden) return poll();
            queue.then(function () { return send('/onboarding/status'); }).then(paint, poll);
        }, polls++ < 15 ? 1500 : 4000);
    }

    // --- start ---
    steps.forEach(function (s) { fill(s, D.form[s] || {}); });
    if (!$('[name=edition]:checked')) $('[name=edition][value=community]').checked = true;
    if (!$('[name=panel]:checked')) $('[name=panel][value=cpanel]').checked = true;
    if (!$('[name=to]:checked')) $('[name=to][value=ssh]').checked = true;
    if (!$('[name=cluster]:checked')) $('[name=cluster][value=""]').checked = true;
    if (!$('[name=theme]:checked')) $('[name=theme][value=default]').checked = true;
    var mine = $('#lang [data-l="' + navigator.language.slice(0, 2).toLowerCase() + '"]');
    if (mine && mine.dataset.l !== 'en') { $('#lang').insertBefore(mine, $('#lang').children[1]); if (!S.state.done.languages && !(S.state.draft || {}).languages) $('input', mine).checked = true; }
    languages(D.form.languages.default || 'en');
    steps.forEach(function (s) { if (s !== 'server' && s !== 'finish' && s !== 'accounts') DRAW[s](); });
    i = Math.max(0, steps.indexOf(S.state.step));
    if (/[?&]resume/.test(location.search)) { var r = steps.findIndex(function (s, k) { return k >= first && k < last && !isDone(s); }); i = r < 0 ? last : r; history.replaceState(null, '', '/onboarding'); }
    show(i);

    // the welcome is for the very first visit, later ones go straight to the step
    var HI = $('#hi'), BOX = $('.ob');
    function hello() {
        HI.classList.add('is-off'); BOX.inert = false;
        HI.onkeydown = $('button', HI).onclick = null;
        setTimeout(function () { show(i, true); }, 160);
        setTimeout(function () { HI.hidden = true; }, 680);
    }
    if (i <= first && !localStorage.opSetupHi) {
        localStorage.opSetupHi = 1;
        HI.hidden = false; BOX.inert = true;
        $('button', HI).onclick = hello;
        HI.tabIndex = -1; HI.focus({ preventScroll: true });
        HI.onkeydown = function (e) { if (e.key === 'Enter' && e.target === HI) hello(); };
    }
})();
