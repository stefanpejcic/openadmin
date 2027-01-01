// the file editor of _file_editor.html, the text stays in a plain textarea
(() => {
    const KEY = 'op-fe-wrap', editors = [];
    const own = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    const wrapped = () => { try { return localStorage.getItem(KEY) === '1'; } catch (_) { return false; } };

    // parts of a line that get a colour: c comment, s text in quotes, k word that matters, t number or address
    const LANGS = {
        html: /(<!--.*?(?:-->|$))|("[^"]*"|'[^']*')|(<\/?[a-zA-Z][\w-]*|\/?>)|(&#?\w+;)/g,
        zone: /(;.*$)|("[^"]*")|((?<=\s)(?:SOA|NS|AAAA|A|CNAME|MX|TXT|SRV|CAA|PTR)(?=\s)|^\$[A-Z]+)|(\b\d[\w.:]*)/g,
        conf: /(^\s*(?:#|;|\/\/).*$|\s#\s.*$)|("[^"]*"|'[^']*')|(^\s*<?\/?[A-Za-z_][\w.-]*)|(\b\d[\w.:]*)/g,
    };
    const langOf = name => /\.(html?|xml)$/i.test(name) || /^New page$/.test(name) ? 'html' : /zone/i.test(name) ? 'zone' : /\.(txt|log)$/i.test(name) ? '' : 'conf';

    function setup(root) {
        // the browser styles every line of the field again with each change around it, seconds for a file of a megabyte, so a big one is shown when the page is done
        if (root.classList.contains('fe-wait')) {
            if (document.readyState !== 'complete') return addEventListener('load', () => setTimeout(setup, 50, root), { once: true });
            root.classList.remove('fe-wait');
        }
        // the editor takes the whole width, as a class because :has() over thousands of coloured words froze the page
        const col = root.classList.contains('fe-wide') && root.closest('[class~="lg:col-span-2"]'), grid = col && col.parentElement;
        if (grid && grid.classList.contains('grid') && !grid.querySelector(':scope > div > #dashboard')) { grid.classList.add('fe-grid'); col.classList.add('fe-col'); }
        const $ = s => root.querySelector(s), ta = $('textarea'), body = $('.fe-body'), nums = $('[data-fe-nums]'), under = $('[data-fe-under]');
        const findBar = $('[data-fe-findbar]'), findIn = findBar.querySelector('input'), dirty = $('[data-fe-dirty]'), hint = $('[data-fe-hint]');
        const mirror = document.createElement('div');
        mirror.className = 'fe-mirror';
        $('.fe-area').append(mirror);
        const lang = LANGS[langOf($('.fe-file b').textContent.trim())];
        root.classList.toggle('fe-lang', !!lang);
        // starts[i] is where line i begins in the text, tops[i] the row it is drawn on (only when wrapped)
        let text = '', starts = [0], tops = null, rows = new Map(), lh = 20, cw = 8, width = 0, wrap = false, leaving = false, hits = [], hit = -1, drawn = '';

        const line = i => text.slice(starts[i], i + 1 < starts.length ? starts[i + 1] - 1 : text.length);
        const lineAt = pos => { let a = 0, b = starts.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (starts[m] <= pos) a = m; else b = m - 1; } return a; };
        const rowAt = row => { if (!tops) return Math.min(Math.floor(row), starts.length - 1); let a = 0, b = starts.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (tops[m] <= row) a = m; else b = m - 1; } return a; };
        const top = i => (tops ? tops[i] : i) * lh;
        const height = i => (tops ? tops[i + 1] - tops[i] : 1) * lh;

        function metrics() {
            const s = getComputedStyle(ta);
            lh = parseFloat(s.lineHeight) || 20;
            mirror.style.width = 'auto';
            mirror.textContent = 'x'.repeat(100);
            const r = document.createRange();
            r.selectNodeContents(mirror);
            cw = r.getBoundingClientRect().width / 100 || 8;
            width = ta.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight);
            mirror.style.width = wrap ? width + 'px' : 'max-content';
            mirror.textContent = '';
            rows = new Map();
        }
        // rows of a wrapped line: short plain text is one, the rest is measured once and remembered
        function layout() {
            if (!wrap || width <= 0) { tops = null; return; }
            const cols = Math.floor(width / cw), todo = [], n = starts.length;
            for (let i = 0; i < n; i++) {
                const len = (i + 1 < n ? starts[i + 1] - 1 : text.length) - starts[i];
                if (len * 4 <= cols) continue;
                const l = line(i);
                if ((len <= cols && /^[ -~]*$/.test(l)) || rows.has(l)) continue;
                rows.set(l, 1);
                todo.push(l);
            }
            if (todo.length) {
                const f = document.createDocumentFragment();
                todo.forEach(l => { const d = document.createElement('div'); d.textContent = l; f.append(d); });
                mirror.replaceChildren(f);
                [...mirror.children].forEach((d, i) => rows.set(todo[i], Math.max(1, Math.round(d.getBoundingClientRect().height / lh))));
                mirror.textContent = '';
            }
            tops = new Array(n + 1);
            tops[0] = 0;
            for (let i = 0; i < n; i++) {
                const len = (i + 1 < n ? starts[i + 1] - 1 : text.length) - starts[i];
                tops[i + 1] = tops[i] + (len * 4 <= cols ? 1 : rows.get(line(i)) || 1);
            }
            // while typing in a long line every version of it is remembered
            if (rows.size > 20000) rows = new Map();
        }
        function read() {
            text = own.get.call(ta);
            starts = [0];
            for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
            nums.style.width = 'calc(' + Math.max(3, String(starts.length).length) + 'ch + 1.75rem)';
            layout();
            const changed = text !== ta.defaultValue;
            dirty.hidden = !changed;
            root.classList.toggle('fe-is-dirty', changed);
            if (!findBar.hidden) search();
            drawn = '';
            draw();
        }
        function draw() {
            const y = ta.scrollTop, first = rowAt(y / lh), last = rowAt((y + ta.clientHeight) / lh);
            const focused = document.activeElement === ta, at = lineAt(ta.selectionStart), one = ta.selectionStart === ta.selectionEnd;
            const state = [first, last, at, focused, one, hit, hits.length].join();
            nums.style.setProperty('--y', -y + 'px');
            under.style.transform = 'translate(' + -ta.scrollLeft + 'px,' + -y + 'px)';
            if (state === drawn) return;
            drawn = state;
            const f = document.createDocumentFragment(), g = document.createDocumentFragment();
            for (let i = first; i <= last; i++) {
                const n = document.createElement('span');
                n.textContent = i + 1;
                n.style.top = top(i) + 'px';
                if (i === at && focused) n.className = 'fe-now';
                f.append(n);
            }
            nums.replaceChildren(f);
            if (focused && one && at >= first && at <= last) {
                const c = document.createElement('i');
                c.className = 'fe-current';
                c.style.cssText = 'top:' + top(at) + 'px;height:' + height(at) + 'px;left:' + ta.scrollLeft + 'px';
                g.append(c);
            }
            if (lang) for (let i = first; i <= last; i++) g.append(paint(i));
            under.replaceChildren(g);
            if (!findBar.hidden && hits.length) marks(first, last);
            const col = ta.selectionStart - starts[at] + 1, count = starts.length;
            $('[data-fe-pos]').textContent = (focused ? 'Line ' + (at + 1) + ', column ' + col + ' · ' : '') + count.toLocaleString('en') + (count === 1 ? ' line' : ' lines');
        }
        // the letters of the field are see-through, these are drawn under them
        function paint(i) {
            const row = document.createElement('div'), l = line(i);
            row.className = 'fe-ln';
            row.style.top = top(i) + 'px';
            if (tops) row.style.width = width + 'px';
            let from = 0;
            if (l.length < 4000) for (const m of l.matchAll(lang)) {
                if (!m[0]) continue;
                const b = document.createElement('b');
                b.className = m[1] ? 'c' : m[2] ? 's' : m[3] ? 'k' : 't';
                b.textContent = m[0];
                row.append(l.slice(from, m.index), b);
                from = m.index + m[0].length;
            }
            row.append(l.slice(from));
            return row;
        }
        // boxes behind the matches on screen, their place is measured on a copy of the line
        function marks(first, last) {
            const size = findIn.value.length, end = last + 1 < starts.length ? starts[last + 1] : text.length + 1, copies = new Map(), f = document.createDocumentFragment();
            const seen = [];
            for (let k = 0; k < hits.length && hits[k] < end && seen.length < 500; k++) if (hits[k] >= starts[first]) seen.push(k);
            for (const k of seen) { const l = lineAt(hits[k]); if (!copies.has(l)) { const d = document.createElement('div'); d.textContent = line(l); copies.set(l, d); } }
            mirror.replaceChildren(...copies.values());
            const base = mirror.getBoundingClientRect();
            const boxes = seen.map(k => {
                const l = lineAt(hits[k]), d = copies.get(l), r = document.createRange(), from = hits[k] - starts[l];
                r.setStart(d.firstChild, from);
                r.setEnd(d.firstChild, Math.min(from + size, d.firstChild.length));
                return [k, l, d.getBoundingClientRect().top, [...r.getClientRects()]];
            });
            const s = getComputedStyle(ta), x = parseFloat(s.paddingLeft);
            for (const [k, l, dTop, rects] of boxes) for (const r of rects) {
                const m = document.createElement('i');
                m.className = 'fe-hit' + (k === hit ? ' fe-hit-now' : '');
                m.style.cssText = 'left:' + (r.left - base.left + x) + 'px;width:' + r.width + 'px;top:' + (top(l) + Math.floor((r.top - dTop) / lh) * lh) + 'px;height:' + lh + 'px';
                f.append(m);
            }
            mirror.textContent = '';
            under.append(f);
        }
        function search() {
            const q = findIn.value.toLowerCase(), keep = hits[hit];
            hits = [];
            // lowercase can change the length of a few letters, then case counts
            let hay = text.toLowerCase(), want = q;
            if (hay.length !== text.length || q.length !== findIn.value.length) { hay = text; want = findIn.value; }
            if (want) for (let i = hay.indexOf(want); i >= 0; i = hay.indexOf(want, i + want.length)) hits.push(i);
            hit = hits.length ? Math.max(0, hits.findIndex(h => h >= (keep ?? ta.selectionStart))) : -1;
            count();
        }
        const count = () => { $('[data-fe-count]').textContent = !findIn.value ? '' : hits.length ? (hit + 1) + ' of ' + hits.length : 'No matches'; };
        function show(step) {
            if (!hits.length) { drawn = ''; draw(); return; }
            hit = (hit + step + hits.length) % hits.length;
            const pos = hits[hit], l = lineAt(pos), y = top(l);
            ta.setSelectionRange(pos, pos + findIn.value.length);
            if (y < ta.scrollTop + lh || y + height(l) > ta.scrollTop + ta.clientHeight - lh) ta.scrollTop = y - ta.clientHeight / 2;
            const x = (pos - starts[l]) * cw;
            if (!wrap && (x < ta.scrollLeft || x > ta.scrollLeft + ta.clientWidth - 80)) ta.scrollLeft = Math.max(0, x - ta.clientWidth / 2);
            count();
            drawn = '';
            draw();
        }
        function openFind() {
            const picked = text.slice(ta.selectionStart, ta.selectionEnd);
            findBar.hidden = false;
            if (picked && !picked.includes('\n')) findIn.value = picked;
            hit = -1;
            search();
            findIn.focus();
            findIn.select();
            show(0);
            $('[data-fe-find]').setAttribute('aria-expanded', 'true');
        }
        function closeFind() {
            findBar.hidden = true;
            hits = []; hit = -1;
            $('[data-fe-find]').setAttribute('aria-expanded', 'false');
            ta.focus({ preventScroll: true });
            drawn = '';
            draw();
        }
        function setWrap(on) {
            const keep = rowAt(ta.scrollTop / lh);
            wrap = on;
            ta.wrap = on ? 'soft' : 'off';
            root.classList.toggle('fe-wrapped', on);
            $('[data-fe-wrap]').setAttribute('aria-pressed', String(on));
            resize();
            ta.scrollTop = top(keep);
            draw();
        }
        function setFull(on) {
            root.classList.toggle('fe-is-full', on);
            // the page and its code share one place, both fill the screen
            root.closest('.pv')?.classList.toggle('pv-full', on);
            document.documentElement.classList.toggle('fe-lock', on);
            const b = $('[data-fe-full]');
            b.setAttribute('aria-pressed', String(on));
            b.title = on ? 'Leave full screen (Escape)' : 'Full screen';
        }
        function resize() {
            if (!ta.clientWidth) return;
            metrics();
            layout();
            drawn = '';
            draw();
        }
        // execCommand keeps the browser's undo history, setRangeText doesn't
        function put(s) {
            const ok = s ? document.execCommand('insertText', false, s) : document.execCommand('delete');
            if (!ok) { ta.setRangeText(s, ta.selectionStart, ta.selectionEnd, 'end'); ta.dispatchEvent(new Event('input', { bubbles: true })); }
        }
        const unit = () => { const m = text.match(/^(\t|  +)\S/m); return !m ? '    ' : m[1] === '\t' ? '\t' : ' '.repeat(m[1].length >= 4 ? 4 : m[1].length); };
        function indent(back) {
            const a = ta.selectionStart, b = ta.selectionEnd, u = unit();
            if (!back && (a === b || lineAt(a) === lineAt(b))) return put(u);
            const from = starts[lineAt(a)], lastLine = lineAt(b > a && text[b - 1] === '\n' ? b - 1 : b);
            const to = lastLine + 1 < starts.length ? starts[lastLine + 1] - 1 : text.length, old = text.slice(from, to);
            const now = back ? old.replace(new RegExp('^(\\t| {1,' + Math.max(u.length, 2) + '})', 'gm'), '') : old.replace(/^(?=.)/gm, u);
            if (now === old) return;
            ta.setSelectionRange(from, to);
            put(now);
            if (a === b) { const p = Math.max(from, a - (old.length - now.length)); ta.setSelectionRange(p, p); } else ta.setSelectionRange(from, from + now.length);
        }

        ta.addEventListener('keydown', e => {
            if (e.isComposing) return;
            const mod = (e.ctrlKey || e.metaKey) && !e.altKey;
            if (mod && !e.shiftKey && e.key.toLowerCase() === 'f') { e.preventDefault(); e.stopPropagation(); openFind(); return; }
            if (e.key === 'Escape') {
                if (root.classList.contains('fe-is-full')) { setFull(false); return; }
                if (!ta.readOnly) { leaving = true; hint.textContent = 'Tab now leaves the editor'; }
                return;
            }
            if (e.key === 'Tab' && !mod && !e.altKey) {
                if (leaving || ta.readOnly) return;
                e.preventDefault();
                indent(e.shiftKey);
                return;
            }
            if (e.key !== 'Shift') { leaving = false; hint.textContent = ''; }
            if (e.key === 'Enter' && !mod && !e.shiftKey && !ta.readOnly) {
                const before = line(lineAt(ta.selectionStart)).slice(0, ta.selectionStart - starts[lineAt(ta.selectionStart)]).match(/^[ \t]+/);
                if (before) { e.preventDefault(); put('\n' + before[0]); }
            }
        });
        ta.addEventListener('blur', () => { leaving = false; hint.textContent = ''; draw(); });
        ta.addEventListener('focus', draw);
        ta.addEventListener('scroll', draw, { passive: true });
        ta.addEventListener('input', () => { read(); setTimeout(tidy); });
        document.addEventListener('selectionchange', () => { if (document.activeElement === ta) draw(); });
        // back to what was opened, so there is nothing to warn about
        function tidy() {
            const f = ta.form;
            if (!f || text !== ta.defaultValue || 'edited' in f.dataset || !window.opClearUnsaved) return;
            const same = el => el.type === 'checkbox' || el.type === 'radio' ? el.checked === el.defaultChecked
                : el.tagName === 'SELECT' ? [...el.options].every((o, i, all) => o.selected === o.defaultSelected || !all.some(x => x.defaultSelected))
                : el.defaultValue === undefined || el.value === el.defaultValue;
            if ([...f.elements].every(same)) window.opClearUnsaved();
        }
        // scripts of the pages set the text too
        Object.defineProperty(ta, 'value', { configurable: true, get() { return own.get.call(ta); }, set(v) { own.set.call(ta, v); read(); } });

        findIn.addEventListener('input', () => { hit = -1; search(); show(0); });
        findBar.addEventListener('keydown', e => {
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeFind(); }
            if (e.key === 'Enter' && e.target === findIn) { e.preventDefault(); show(e.shiftKey ? -1 : 1); }
        });
        $('[data-fe-next]').onclick = () => show(1);
        $('[data-fe-prev]').onclick = () => show(-1);
        $('[data-fe-close]').onclick = closeFind;
        $('[data-fe-find]').onclick = () => findBar.hidden ? openFind() : closeFind();
        $('[data-fe-wrap]').onclick = () => { const on = !wrap; try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (_) {} editors.forEach(x => x.setWrap(on)); };
        $('[data-fe-full]').onclick = () => { setFull(!root.classList.contains('fe-is-full')); (ta.offsetParent ? ta : $('[data-fe-full]')).focus({ preventScroll: true }); };
        root.addEventListener('keydown', e => { if (e.key === 'Escape' && e.target !== ta && root.classList.contains('fe-is-full')) setFull(false); });

        // the bar, the text and the footer fit the window together
        if ('feFill' in root.dataset) {
            const fit = () => {
                const rest = root.offsetHeight - body.offsetHeight + 32, left = innerHeight - root.getBoundingClientRect().top - scrollY - rest;
                body.style.height = Math.max(256, left > innerHeight * .45 ? left : innerHeight - rest - 80) + 'px';
            };
            fit();
        }
        read();
        // a short file gets a short box
        if (!('feFill' in root.dataset) && starts.length < 24) body.style.height = Math.max(12, starts.length + 3) * 20 + 'px';
        setWrap(wrapped());
        root.classList.add('fe-on');
        new ResizeObserver(resize).observe(ta);
        if (document.fonts) document.fonts.ready.then(resize);
        editors.push({ root, ta, setWrap });
    }

    document.querySelectorAll('[data-file-editor]').forEach(setup);

    document.addEventListener('keydown', e => {
        if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 's') return;
        const near = e.target.closest && e.target.closest('[data-file-editor]');
        const forms = new Set(editors.filter(x => !x.ta.readOnly && x.ta.form).map(x => x.ta.form));
        const ed = editors.find(x => x.root === near), form = ed ? ed.ta.form : (e.target.form && forms.has(e.target.form)) ? e.target.form : forms.size === 1 ? [...forms][0] : null;
        if (!form && !ed) return;
        e.preventDefault();
        if (!form || (ed && ed.ta.readOnly)) return;
        // saving can restart a service, so not for a file nobody touched
        const touched = 'edited' in form.dataset || [...form.elements].some(el => /^(checkbox|radio)$/.test(el.type) ? el.checked !== el.defaultChecked : el.tagName === 'SELECT' ? [...el.options].some(o => o.defaultSelected && !o.selected) : /^(TEXTAREA|INPUT)$/.test(el.tagName) && el.type !== 'hidden' && el.type !== 'search' && el.value !== el.defaultValue);
        if (!touched) { if (window.showToast) showToast('No changes to save.', 'info'); return; }
        const own = form.querySelector('[data-save]');
        if (own) own.click(); else form.requestSubmit();
    });

    // fills an editor from the file it came with, x-data of the sections with a Restore default button
    window.restoreComponentFor = (id, url) => ({
        loading: false,
        modified: false,
        async init() {
            // only these say when they differ from the default
            if (!id.startsWith('docker_')) return;
            const ta = document.getElementById(id), res = await fetch(url).catch(() => null);
            if (!ta || !res || !res.ok) return;
            const norm = t => t.replace(/\r\n/g, '\n').replace(/[ \t]+$/gm, '').trim(), def = norm(await res.text());
            const check = () => { this.modified = norm(ta.value) !== def; };
            ta.addEventListener('input', check);
            check();
        },
        async restoreDefault() {
            this.loading = true;
            try {
                const res = await fetch(url);
                if (!res.ok) throw new Error('Failed to fetch default configuration from GitHub');
                const ta = document.getElementById(id);
                if (ta) { ta.value = await res.text(); ta.dispatchEvent(new Event('input', { bubbles: true })); }
            } catch (e) {
                showToast(e.message, 'error');
            } finally {
                this.loading = false;
            }
        }
    });
})();
