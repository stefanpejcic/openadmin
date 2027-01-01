// the records of a DNS zone as a table over the file editor. The file is what is saved, a change here rewrites only the line of that record
(function () {
    const ta = document.getElementById('bind_content'), fe = ta?.closest('.fe');
    if (!fe) return;
    const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS'];
    // name, TTL, class, type and value, each with the spaces after it
    const LINE = /^(\S*)(\s+)(?:(\d+[smhdwSMHDW]?)(\s+))?(?:(IN)(\s+))?(A|AAAA|CNAME|MX|TXT|SRV|CAA|NS|PTR)(\s+)(\S.*)$/;
    const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; };
    let mine = false, list = [];

    // the part after a ; that isn't in quotes is a comment
    function cut(s) {
        let quoted = false;
        for (let i = 0; i < s.length; i++) {
            if (s[i] === '"' && s[i - 1] !== '\\') quoted = !quoted;
            else if (s[i] === ';' && !quoted) { const v = s.slice(0, i).trimEnd(); return [v, s.slice(v.length)]; }
        }
        const v = s.trimEnd();
        return [v, s.slice(v.length)];
    }
    function parse() {
        const lines = ta.value.split('\n'), out = [];
        let last = '';
        for (let i = 0; i < lines.length; i++) {
            const start = i, open = s => { const v = cut(s)[0].replace(/"[^"]*"/g, ''); return (v.match(/\(/g) || []).length - (v.match(/\)/g) || []).length; };
            let depth = open(lines[i]);
            while (depth > 0 && i + 1 < lines.length) depth += open(lines[++i]);
            const m = LINE.exec(lines[start]);
            if (/^[^\s;$]/.test(lines[start])) last = lines[start].split(/\s/)[0];
            if (!m) continue;
            const many = i > start, [value, rest] = many ? [lines.slice(start, i + 1).join(' ').slice(lines[start].length - m[9].length).replace(/[()]/g, '').replace(/"\s+"/g, '').replace(/\s+/g, ' ').trim(), ''] : cut(m[9]);
            out.push({ start, end: i, many, own: m[1] !== '', name: m[1] || last, a: m[2], ttl: m[3] || '', b: m[4] || ' ', cls: m[5] || '', c: m[6] || ' ', type: m[7], d: m[8], value, rest });
        }
        return out;
    }
    const text = r => (r.own ? r.name : '') + r.a + (r.ttl ? r.ttl + r.b : '') + (r.cls ? r.cls + r.c : '') + r.type + r.d + r.value + r.rest;
    function put(change) {
        const lines = ta.value.split('\n');
        change(lines);
        mine = true;
        ta.value = lines.join('\n');
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        mine = false;
    }

    const box = el('div', 'zr'), table = el('table'), head = el('thead'), body = el('tbody'), tr = el('tr');
    [['Name', '28%'], ['Type', '6rem'], ['TTL', '7rem'], ['Value', ''], ['', '5rem']].forEach(([t, w]) => { const th = el('th', '', t); th.scope = 'col'; th.style.width = w; if (!t) th.append(Object.assign(el('span', 'sr-only', 'Actions'))); tr.append(th); });
    head.append(tr);
    table.append(head, body);
    box.append(table);
    const add = el('div', 'zr-add', 'Add');
    TYPES.forEach(t => { const b = el('button', '', t); b.type = 'button'; b.setAttribute('aria-label', 'Add ' + t + ' record'); b.onclick = () => draft(t); add.append(b); });

    function field(row, r, key, label, readonly) {
        const td = el('td'), i = el('input');
        i.value = r[key];
        i.setAttribute('aria-label', label + ' of ' + (r.name || 'the new record') + ' ' + r.type);
        i.spellcheck = false;
        i.autocomplete = 'off';
        if (key === 'ttl') i.placeholder = 'default';
        if (readonly) { i.readOnly = true; i.title = 'Written over several lines, change it in File'; }
        i.addEventListener('input', () => { r[key] = key === 'value' ? i.value : i.value.replace(/\s/g, ''); save(r); row.classList.add('is-new'); });
        // text of a TXT record goes in quotes
        i.addEventListener('change', () => { if (key === 'value' && r.type === 'TXT' && r.value.trim() && !/^"/.test(r.value.trim())) { r.value = i.value = '"' + r.value.trim().replace(/"/g, '\\"') + '"'; save(r); } });
        // Enter goes on and doesn't send the page
        i.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); [...body.querySelectorAll('input')][[...body.querySelectorAll('input')].indexOf(i) + 1]?.focus(); } });
        td.append(i);
        row.append(td);
        return i;
    }
    // a record without a name or a value isn't in the file, the whole zone would fail
    function save(r) {
        const whole = r.name && r.value.trim();
        if (r.start === undefined) {
            if (!whole) return;
            put(lines => { while (lines.length && !lines[lines.length - 1].trim()) lines.pop(); r.start = r.end = lines.length; lines.push(text(r), ''); });
            return;
        }
        if (!whole) return drop(r);
        put(lines => { lines[r.start] = text(r); });
    }
    function drop(r) {
        if (r.start === undefined) return;
        const { start, end } = r, n = end - start + 1;
        // the next record without a name takes it from this one
        const next = list.find(x => x.start !== undefined && x.start > end);
        put(lines => { if (next && !next.own && r.own) { next.own = true; lines[next.start] = text(next); } lines.splice(start, n); });
        list.forEach(x => { if (x.start > end) { x.start -= n; x.end -= n; } });
        delete r.start;
    }
    function row(r) {
        const t = el('tr');
        field(t, r, 'name', 'Name', !r.own || r.many);
        const type = el('td');
        type.append(el('span', 'zr-type', r.type));
        t.append(type);
        field(t, r, 'ttl', 'TTL', r.many);
        field(t, r, 'value', 'Value', r.many);
        const td = el('td'), b = el('button', 'zr-del', 'Delete');
        b.type = 'button';
        b.setAttribute('aria-label', 'Delete ' + r.name + ' ' + r.type);
        b.onclick = () => { drop(r); list = list.filter(x => x !== r); t.remove(); note(); };
        td.append(b);
        t.append(td);
        return t;
    }
    function draft(type) {
        const r = { own: true, many: false, name: '', a: '\t', ttl: '14400', b: '\t', cls: 'IN', c: '\t', type, d: '\t', value: '', rest: '' }, t = row(r);
        t.classList.add('is-new');
        list.push(r);
        body.append(t);
        t.querySelector('input').focus();
        note();
    }
    const said = el('span', 'zr-count');
    const note = () => { said.textContent = list.length === 1 ? '1 record' : list.length + ' records'; };
    function fill() {
        list = parse();
        body.replaceChildren(...list.map(row));
        note();
    }

    const seg = el('span', 'fe-seg'), views = [['Records', true], ['File', false]].map(([t, rec]) => { const b = el('button', '', t); b.type = 'button'; b.onclick = () => show(rec); seg.append(b); return [b, rec]; });
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', 'View');
    function show(rec) {
        if (rec) fill();
        fe.classList.toggle('fe-is-rec', rec);
        views.forEach(([b, r]) => b.setAttribute('aria-pressed', String(r === rec)));
        said.hidden = !rec;
    }
    fe.querySelector('.fe-tools').prepend(seg);
    fe.querySelector('.fe-body').after(box, add);
    fe.querySelector('.fe-foot').append(said);
    ta.addEventListener('input', () => { if (!mine && fe.classList.contains('fe-is-rec')) fill(); });
    show(true);
})();
