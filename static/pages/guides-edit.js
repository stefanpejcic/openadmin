// the how-to articles as users see them, title and link are typed right in the list, the JSON file stays under File
(() => {
    const ta = document.getElementById('howto_guides'), fe = ta && ta.closest('.fe');
    if (!fe) return;
    let data = {}, mine = false;
    const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; };
    const hint = fe.querySelector('[data-fe-hint]');
    const box = el('div', 'gd'), list = el('ul', 'gd-list'), foot = el('div', 'gd-foot'), add = el('button', 'fe-text-btn', 'Add article'), all = el('label', 'gd-all');
    add.type = 'button';
    all.append(el('span', '', 'Link to all articles'));
    const base = el('input');
    base.type = 'url';
    base.placeholder = 'https://';
    base.spellcheck = false;
    all.append(base);
    foot.append(add, all);
    box.append(list, foot);

    function parse() {
        try {
            const d = JSON.parse(ta.value.trim() || '{}');
            if (!d || typeof d !== 'object' || Array.isArray(d) || (d.how_to_topics && !Array.isArray(d.how_to_topics))) return false;
            data = d;
            data.how_to_topics = data.how_to_topics || [];
            return true;
        } catch { return false; }
    }
    // one article per line, the way the file comes by default
    function write() {
        const rest = Object.entries(data).filter(([k]) => k !== 'how_to_topics').map(([k, v]) => ',\n    ' + JSON.stringify(k) + ': ' + JSON.stringify(v)).join('');
        ta.value = '{\n    "how_to_topics": [' + data.how_to_topics.map(t => '\n        ' + JSON.stringify(t)).join(',') + (data.how_to_topics.length ? '\n    ' : '') + ']' + rest + '\n}\n';
        mine = true;
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        ta.dispatchEvent(new Event('change', { bubbles: true }));
        mine = false;
    }
    const icon = d => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" aria-hidden="true"><path d="' + d + '"/></svg>';
    function tool(label, d, act) {
        const b = el('button', 'fe-tool');
        b.type = 'button';
        b.title = label;
        b.setAttribute('aria-label', label);
        b.innerHTML = icon(d);
        b.onclick = act;
        return b;
    }
    function row(t) {
        const li = el('li'), words = el('div', 'gd-words'), tools = el('div', 'gd-tools');
        [['title', 'Title', 'What the article explains'], ['link', 'Link', 'https://']].forEach(([key, label, hold]) => {
            const i = el('input', 'gd-' + key);
            i.value = t[key] || '';
            i.placeholder = hold;
            i.setAttribute('aria-label', label);
            if (key === 'link') { i.type = 'url'; i.spellcheck = false; i.dir = 'ltr'; }
            i.oninput = () => { t[key] = i.value; write(); };
            // Enter would save the whole page
            i.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); const n = i.nextElementSibling || li.nextElementSibling?.querySelector('input'); (n || add).focus(); } };
            words.append(i);
        });
        const move = by => { const a = data.how_to_topics, at = a.indexOf(t), to = at + by; if (to < 0 || to >= a.length) return; a.splice(to, 0, a.splice(at, 1)[0]); write(); draw(); list.children[to].querySelectorAll('.gd-tools button')[by < 0 ? 0 : 1].focus(); };
        tools.append(
            tool('Move up', 'M12 19V5m-6 6 6-6 6 6', () => move(-1)),
            tool('Move down', 'M12 5v14m-6-6 6 6 6-6', () => move(1)),
            tool('Remove', 'M6 6l12 12M18 6 6 18', () => { const at = data.how_to_topics.indexOf(t); data.how_to_topics.splice(at, 1); write(); draw(); (list.children[Math.min(at, list.children.length - 1)]?.querySelector('input') || add).focus(); }));
        li.append(words, tools);
        return li;
    }
    function draw() {
        list.replaceChildren(...data.how_to_topics.map(row));
        base.value = data.knowledge_base_link || '';
    }
    base.oninput = () => { data.knowledge_base_link = base.value; write(); };
    base.onkeydown = e => { if (e.key === 'Enter') e.preventDefault(); };
    add.onclick = () => { data.how_to_topics.push({ title: '', link: '' }); write(); draw(); list.lastElementChild.querySelector('input').focus(); };

    const seg = el('span', 'fe-seg');
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', 'View');
    const views = [['Preview', true], ['File', false]].map(([t, pre]) => { const b = el('button', '', t); b.type = 'button'; b.onclick = () => show(pre); seg.append(b); return [b, pre]; });
    function show(pre) {
        const bad = pre && !parse();
        if (bad) pre = false;
        hint.textContent = bad ? 'The file is not valid JSON, fix it here first.' : '';
        if (pre) draw();
        fe.classList.toggle('fe-is-rec', pre);
        views.forEach(([b, p]) => b.setAttribute('aria-pressed', String(p === pre)));
        if (!pre) dispatchEvent(new Event('resize'));
    }
    fe.querySelector('.fe-tools').prepend(seg);
    fe.querySelector('.fe-body').after(box);
    ta.addEventListener('input', () => { if (!mine && fe.classList.contains('fe-is-rec')) show(true); });
    show(true);
})();
