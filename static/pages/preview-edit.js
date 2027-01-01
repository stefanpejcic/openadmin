// the preview of a page and its code share one place, the preview is first
document.querySelectorAll('.grid:has(> .fe, > div > .fe):has(iframe)').forEach(function (grid) {
    const fe = grid.querySelector('.fe'), page = grid.querySelector('iframe').parentElement, area = fe.querySelector('textarea');
    grid.classList.add('pv');
    page.classList.add('pv-page');
    const go = document.createElement('button'), word = document.createElement('span'), seg = document.createElement('span');
    go.type = 'button';
    go.className = 'pv-go';
    go.append(word);
    page.append(go);
    seg.className = 'fe-seg';
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', 'View');
    const views = [['Preview', 'page'], ['Edit', 'code']].map(function (v) {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = v[0];
        b.onclick = function () { show(v[1], true); };
        seg.append(b);
        return [b, v[1]];
    });
    fe.querySelector('.fe-tools').prepend(seg);
    function show(view, move) {
        grid.dataset.view = view;
        views.forEach(function (v) { v[0].setAttribute('aria-pressed', String(v[1] === view)); });
        word.textContent = view === 'page' ? 'Edit' : 'Preview';
        go.setAttribute('aria-label', view === 'page' ? 'Edit the page' : 'Back to the preview');
        if (view === 'code') { dispatchEvent(new Event('resize')); if (move) area.focus({ preventScroll: true }); }
    }
    go.onclick = function () { show(grid.dataset.view === 'page' ? 'code' : 'page', true); };
    show(area.value.trim() ? 'page' : 'code');
});
