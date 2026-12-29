// a button shows a spinner and takes no second click while its form is being sent or its ajax save is running
(function () {
    const SPINNER = '<svg data-op-spin aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" class="size-4 shrink-0 animate-spin"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-opacity=".25" stroke-width="3"/><path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" stroke-width="3" stroke-linecap="round"/></svg>';
    const BUTTON = 'button, input[type="submit"], [role="button"], [role="menuitem"]';
    const SMALL = 'select, input[type="checkbox"], input[type="radio"]';
    const AJAX_DELAY = 150; // a quick save doesn't blink
    const busy = new Map(); // element: { count, sent }
    let last = null, leaving = false;

    function show(el) {
        if (busy.has(el) && el.matches('button, [role="button"], [role="menuitem"]') && !el.querySelector('[data-op-spin]')) el.insertAdjacentHTML('afterbegin', SPINNER);
    }
    // Recent messages notes which button it was, before the spinner goes in
    function sent(el) { window.dispatchEvent(new CustomEvent('op-sent', { detail: el })); }
    function start(el, sent) {
        const state = busy.get(el) || { count: 0, sent: false };
        state.count++;
        if (sent) state.sent = true;
        busy.set(el, state);
        el.setAttribute('data-op-busy', '');
        el.setAttribute('aria-busy', 'true');
        if (sent) show(el); else setTimeout(show, AJAX_DELAY, el);
    }
    function clear(el) {
        busy.delete(el);
        el.removeAttribute('data-op-busy');
        el.removeAttribute('aria-busy');
        el.querySelector('[data-op-spin]')?.remove();
    }
    function finish(el) {
        const state = busy.get(el);
        if (!state) return;
        state.count = Math.max(0, state.count - 1);
        // the page often reloads right after a save, the button stays busy until then
        setTimeout(function () { if (busy.get(el) === state && !state.count && !state.sent && !leaving) clear(el); }, 60);
    }
    function clearAll() { leaving = false; [...busy.keys()].forEach(clear); }

    function remember(e) {
        const t = e.target;
        if (!t.closest) return;
        // the answer in the confirm dialog counts as the click on the button that opened it
        if (t.closest('[data-op-confirm]')) { if (last) last.at = Date.now(); return; }
        const el = e.type === 'change' ? (t.matches(SMALL) ? t : null) : t.closest(BUTTON);
        if (el) last = { el: el, at: Date.now() };
    }
    window.addEventListener('click', function (e) {
        if (e.target.closest?.('[data-op-busy]')) { e.preventDefault(); e.stopImmediatePropagation(); return; }
        remember(e);
    }, true);
    window.addEventListener('change', remember, true);

    // forms
    function buttonOf(form, submitter) {
        if (submitter) return submitter;
        if (last && last.el.form === form && Date.now() - last.at < 1000) return last.el;
        return [...form.elements].find(function (el) { return el.type === 'submit'; });
    }
    function skips(form, submitter) {
        const method = submitter?.getAttribute('formmethod') || form.getAttribute('method') || 'get';
        const target = submitter?.getAttribute('formtarget') || form.getAttribute('target') || '_self';
        // data-stays: the answer is a download, the page is not left
        return method.toLowerCase() !== 'post' || target !== '_self' || form.hasAttribute('data-stays');
    }
    function sending(form, submitter) {
        if (skips(form, submitter)) return;
        form._opSent = true;
        const el = buttonOf(form, submitter);
        if (el) { sent(el); start(el, true); }
    }
    window.addEventListener('submit', function (e) {
        if (e.target._opSent) { e.preventDefault(); e.stopImmediatePropagation(); }
    }, true);
    // last in line, a handler before it may have stopped the form
    window.addEventListener('submit', function (e) { if (!e.defaultPrevented) sending(e.target, e.submitter); });
    const submit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function () {
        window.opClearUnsaved?.(); // submit() sends no submit event
        sending(this);
        return submit.call(this);
    };

    // ajax, only requests that change something and only when a click or a choice started them
    function track(method) {
        if (/^(GET|HEAD|OPTIONS)$/i.test(method || 'GET') || !last || Date.now() - last.at > 500 || !last.el.isConnected) return null;
        const by = last;
        sent(by.el);
        start(by.el, false);
        return function () { if (last === by) by.at = Date.now(); finish(by.el); };
    }
    const fetch = window.fetch;
    window.fetch = function (input, options) {
        const done = track(options?.method || input?.method);
        const answer = fetch.apply(this, arguments);
        if (done) answer.then(done, done);
        return answer;
    };
    // _layout.html wraps XMLHttpRequest, the methods are on the real prototype
    const xhr = Object.getPrototypeOf(new XMLHttpRequest()), open = xhr.open, send = xhr.send;
    xhr.open = function (method) { this._opMethod = method; return open.apply(this, arguments); };
    xhr.send = function () {
        const done = track(this._opMethod);
        if (done) this.addEventListener('loadend', done);
        return send.apply(this, arguments);
    };

    window.addEventListener('beforeunload', function () {
        leaving = true;
        // still here after a while: it was a download or the admin stayed on the page
        setTimeout(function () {
            leaving = false;
            busy.forEach(function (state, el) { if (!state.count && !state.sent) clear(el); });
        }, 8000);
    });
    window.addEventListener('pageshow', function (e) {
        if (!e.persisted) return;
        document.querySelectorAll('form').forEach(function (f) { f._opSent = false; });
        clearAll();
    });
})();
