// daily summary: the tabs next to the chart and the tooltip of every bar, needs charts.js
(function () {
    const list = document.querySelector('.ds .mt');
    if (list) {
        const tabs = [...list.querySelectorAll('[role=tab]')];
        const pick = tab => tabs.forEach(t => {
            const on = t === tab;
            t.setAttribute('aria-selected', on);
            t.tabIndex = on ? 0 : -1;
            document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
        });
        list.addEventListener('click', e => {
            const tab = e.target.closest('[role=tab]');
            if (tab) pick(tab);
        });
        list.addEventListener('keydown', e => {
            const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
            if (!step) return;
            e.preventDefault();
            const next = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length];
            pick(next);
            next.focus();
        });
    }
    let shown = null;
    document.addEventListener('mousemove', e => {
        const bar = e.target.closest && e.target.closest('.ds [data-tip]');
        if (bar === shown) return;
        shown = bar;
        if (!bar) return opChart.hideTip();
        const parts = bar.dataset.tip.split('|'), box = bar.getBoundingClientRect();
        const rows = parts.length === 3 && bar.closest('.d30')
            ? [{ name: parts[1], value: parts[2], color: opChart.ink() }]
            : parts.slice(1).map((p, i) => {
                const at = p.indexOf(' ');
                const name = p.slice(at + 1);
                return { name: name[0].toUpperCase() + name.slice(1), value: p.slice(0, at), color: i ? '#ef4444' : opChart.ink() };
            });
        opChart.showTip(parts[0], rows, box.left + box.width / 2, e.clientY);
    });
})();
