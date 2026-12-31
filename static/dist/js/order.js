/* a trial or a license ordered in a window, for the setup and the License page. Anything with data-order="trial|annually|monthly" opens it. */
(function () {
    'use strict';
    var pay, csrf = document.querySelector('meta[name=csrf-token]').content, done = '/license', box, st = {}, timer, checking;
    var CC = 'AFAXALDZASADAOAIAQAGARAMAWAUATAZBSBHBDBBBYBEBZBJBMBTBOBABWBVBRIOBNBGBFBIKHCMCACVKYCFTDCLCNCXCCCOKMCGCDCKCRCIHRCUCWCYCZDKDJDMDOECEGSVGQEREEETFKFOFJFIFRGFPFTFGAGMGEDEGHGIGRGLGDGPGUGTGGGNGWGYHTHMVAHNHKHUISINIDIRIQIEIMILITJMJPJEJOKZKEKIKWKGLALVLBLSLRLYLILTLUMOMKMGMWMYMVMLMTMHMQMRMUYTMXFMMDMCMNMEMSMAMZMMNANRNPNLNCNZNINENGNUNFMPNOOMPKPWPSPAPGPYPEPHPNPLPTPRQARERORURWBLSHKNLCMFPMVCWSSMSTSASNRSSCSLSGSKSISBSOZAGSESLKSDSRSJSZSECHSYTWTJTZTHTLTGTKTOTTTNTRTMTCTVUGUAAEGBUSUMUYUZVUVEVNVGVIWFEHYEZMZW'.match(/../g);

    function send(path, body) {
        return fetch('/license/order' + path, body === undefined ? { headers: { Accept: 'application/json' } } : { method: 'POST', headers: { 'X-CSRFToken': csrf, Accept: 'application/json' }, body: new URLSearchParams(body) }).then(function (r) {
            return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw Object.assign(new Error(j.error || 'It did not work, try again.'), { field: j.field }); return j; });
        }, function () { throw new Error('No answer from the server, check your connection and try again.'); });
    }
    function $(q) { return box.querySelector(q); }
    function esc(t) { var d = document.createElement('i'); d.textContent = t; return d.innerHTML; }
    function money(n) { return '€' + n.toFixed(2); }

    function build() {
        box = document.createElement('dialog');
        box.id = 'order'; box.setAttribute('aria-labelledby', 'order-t');
        var names = new Intl.DisplayNames(['en'], { type: 'region' }), here = (navigator.languages || []).map(function (l) { return (l.split('-')[1] || '').toUpperCase(); }).filter(function (c) { return CC.indexOf(c) >= 0; })[0] || '';
        var opts = CC.map(function (c) { return [c, names.of(c)]; }).sort(function (a, b) { return a[1].localeCompare(b[1]); }).map(function (c) { return '<option value="' + c[0] + '"' + (c[0] === here ? ' selected' : '') + '>' + esc(c[1]) + '</option>'; }).join('');
        function field(l, n, a) { return '<label class="or-f"><span>' + l + '</span><input name="' + n + '" ' + a + '></label>'; }
        box.innerHTML = '<button type="button" class="or-x" aria-label="Close"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg></button>'
            + '<section data-s="form"><h2 id="order-t">Get OpenPanel Enterprise</h2><p>It turns on right here. Accounts and settings stay as they are.</p><form novalidate>'
            + '<fieldset class="or-plans" aria-label="Plan"><label><input type="radio" name="plan" value="trial"><i></i><span>Free trial<small>For new customers, no credit card</small></span><b>30 days</b></label>'
            + '<label><input type="radio" name="plan" value="annually"><i></i><span>Yearly<em>2 months free</em></span><b data-p="annually">€149.50</b></label>'
            + '<label><input type="radio" name="plan" value="monthly"><i></i><span>Monthly</span><b data-p="monthly">€14.95</b></label></fieldset>'
            + '<div class="or-two">' + field('First name', 'first', 'autocomplete="given-name" maxlength="60"') + field('Last name', 'last', 'autocomplete="family-name" maxlength="60"') + '</div>'
            + field('Email', 'email', 'type="email" autocomplete="email" maxlength="150"')
            + '<label class="or-f"><span>Country</span><select name="country" autocomplete="country"><option value="">Pick your country</option>' + opts + '</select></label>'
            + '<button class="or-go"></button><div class="or-l">By continuing you accept the <a href="https://openpanel.com/LICENSE" target="_blank" rel="noopener">License</a> and the <a href="https://openpanel.com/privacy-policy" target="_blank" rel="noopener">Privacy Policy</a>.</div></form></section>'
            + '<section data-s="code" hidden><h2>Check your email</h2><p>We sent a 6 digit code to <b data-mail></b>.</p><form novalidate><label class="or-f"><input class="or-code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" aria-label="Code from the email"></label><button class="or-go">Confirm</button></form><div class="or-b"><button type="button" data-a="again">Send a new code</button><button type="button" data-a="back">Change email</button></div></section>'
            + '<section data-s="pay" hidden><h2>One last step</h2><p>Pay on the secure page of my.openpanel.com. This server turns on the license by itself once the payment is through, even if you close this page.</p><button type="button" class="or-go" data-a="pay">Open the payment</button><div class="or-l" role="status" data-wait hidden>Waiting for the payment…</div><div class="or-b"><button type="button" data-a="later">Pay later</button><button type="button" data-a="forget">Start over</button></div></section>'
            + '<section data-s="done" class="or-c" hidden><svg class="or-ok" viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="29" pathLength="1"/><path d="M21 33l8 8 15-17" pathLength="1"/></svg><h2>Welcome to Enterprise</h2><p role="status" data-end>Unlocking everything…</p></section>';
        document.body.append(box);
        box.addEventListener('close', function () { clearTimeout(timer); });
        // a click beside the window closes it only when nothing would be lost
        box.addEventListener('mousedown', function (e) { if (e.target === box && st.s === 'pay') box.close(); });
        box.addEventListener('cancel', function (e) { if (st.s === 'done') e.preventDefault(); });
        // the setup behind it listens to the whole page
        ['keydown', 'submit', 'input', 'change', 'click'].forEach(function (n) { box.addEventListener(n, function (e) { e.stopPropagation(); }); });
        box.addEventListener('change', label);
        box.addEventListener('input', function (e) { clear(); if (e.target.name === 'code' && e.target.value.replace(/\D/g, '').length === 6) $('[data-s=code] form').requestSubmit(); });
        $('.or-x').onclick = function () { box.close(); };
        $('[data-s=form] form').onsubmit = function (e) { e.preventDefault(); start(this.querySelector('.or-go')); };
        $('[data-s=code] form').onsubmit = function (e) { e.preventDefault(); if (checking) return; checking = true; act(this.querySelector('.or-go'), 'Checking…', send('/confirm', { code: $('[name=code]').value.replace(/\D/g, '') })).then(took, function (x) { if (x.field === 'known') { $('[value=annually]').checked = true; show('form'); label(); } else $('[name=code]').select(); err(x, x.field === 'known' ? 'email' : 'code'); }).then(function () { checking = false; }); };
        box.addEventListener('click', function (e) {
            var b = e.target.closest('[data-a]'), a = b && b.dataset.a;
            if (a === 'again') start(b);
            if (a === 'back') { show('form'); $('[name=email]').focus(); }
            if (a === 'later') box.close();
            if (a === 'forget') send('/forget', {}).then(function () { show('form'); }, function (x) { err(x); });
            if (a === 'pay') {
                // opened before the answer, a browser blocks a window that comes later
                var w = pay = open('', 'oppay', 'width=1040,height=820');
                act(b, 'Opening…', send('/pay', {})).then(function (r) { if (w) w.location = r.url; else location.href = r.url; $('[data-wait]').hidden = false; wait(); }, function (x) { if (w) w.close(); err(x); });
            }
        });
    }
    function label() { var p = $('[name=plan]:checked').value; $('[data-s=form] .or-go').textContent = p === 'trial' ? 'Start the free trial' : 'Continue to payment'; }
    function clear() { box.querySelectorAll('.or-e').forEach(function (e) { e.remove(); }); box.querySelectorAll('[aria-invalid]').forEach(function (e) { e.removeAttribute('aria-invalid'); }); }
    function err(x, field) {
        clear();
        var s = $('[data-s=' + st.s + ']'), f = s.querySelector('[name="' + (field || x.field || '-') + '"]'), p = document.createElement('div');
        p.className = 'or-e'; p.setAttribute('role', 'alert'); p.textContent = x.message;
        if (f && f.type !== 'radio') { f.setAttribute('aria-invalid', 'true'); f.after(p); f.focus(); } else s.querySelector('.or-go').after(p);
    }
    function act(b, text, job) {
        var was = b.innerHTML;
        clear(); b.disabled = true; b.innerHTML = (b.classList.contains('or-go') ? '<span class="or-s"></span>' : '') + text;
        function end() { b.disabled = false; b.innerHTML = was; }
        return job.then(function (r) { end(); return r; }, function (e) { end(); throw e; });
    }
    function show(s) {
        st.s = s; clear();
        box.querySelectorAll('section').forEach(function (e) { e.hidden = e.dataset.s !== s; });
        $('.or-x').hidden = s === 'done';
        box.setAttribute('aria-label', $('[data-s=' + s + '] h2').textContent);
        if (s === 'code') { $('[data-mail]').textContent = st.email; $('[name=code]').value = ''; $('[name=code]').focus(); }
        if (s === 'pay') { $('[data-wait]').hidden = true; wait(); }
    }
    function start(b) {
        var v = { terms: 1 };
        ['first', 'last', 'email', 'country'].forEach(function (n) { v[n] = $('[name=' + n + ']').value.trim(); });
        v.plan = $('[name=plan]:checked').value;
        // a new code after a reload has nothing to send again, the form asks for it
        if (st.s === 'code' && !v.first) { show('form'); return; }
        act(b, b.dataset.a ? 'Sending…' : 'Sending a code…', send('/start', v)).then(took, function (x) { err(x); });
    }
    // took goes where the order is now
    function took(r) {
        if (r.active || r.enterprise) return finish();
        if (!r.order) return show('form');
        st.email = r.order.email;
        if (st.s !== r.order.stage || r.order.stage === 'code') show(r.order.stage);
        return r;
    }
    function wait() {
        clearTimeout(timer);
        timer = setTimeout(function () {
            if (!box.open || st.s !== 'pay') return;
            send('/check', {}).then(function (r) { if (r.active) finish(); else wait(); }, function (x) { if (/could not be turned on/.test(x.message)) err(x); wait(); });
        }, 4000);
    }
    function finish() {
        // back from the payment to here
        if (pay && !pay.closed) { pay.close(); window.focus(); }
        show('done');
        var n = 0;
        (function ask() {
            setTimeout(function () {
                send('').then(function (r) { return r.enterprise; }, function () { return false; }).then(function (ok) {
                    if (ok) { $('[data-end]').textContent = 'Everything is unlocked.'; setTimeout(function () { location.href = done; }, 1400); } else if (++n > 45) location.href = done; else ask();
                });
            }, 1000);
        })();
    }
    function openOrder(plan) {
        if (!box) build();
        $('[value=' + (plan || 'trial') + ']').checked = true;
        label(); st.s = ''; show('form'); box.showModal();
        send('?prices=1').then(function (r) {
            if (r.prices) ['annually', 'monthly'].forEach(function (p) { $('[data-p=' + p + ']').textContent = money(r.prices[p]); });
            if ((r.order || r.enterprise) && !$('[name=first]').value) took(r);
        }, function () {});
    }
    document.addEventListener('click', function (e) {
        var b = e.target.closest('[data-order]');
        if (!b || typeof HTMLDialogElement === 'undefined') return;
        e.preventDefault();
        done = b.dataset.orderDone || done;
        openOrder(b.dataset.order);
    });
    window.opOrder = openOrder;
})();
