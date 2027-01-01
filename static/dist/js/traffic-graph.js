// hover for all the traffic graphs, needs charts.js, data-start is set when hours count from the start of a day in server time
(function () {
    const hh = h => String(h % 24).padStart(2, '0') + ':00';
    const number = n => Number(n).toLocaleString('en-US');
    let mark, shown;
    function clear() {
        if (!shown) return;
        shown = null;
        mark.remove();
        opChart.hideTip();
    }
    document.addEventListener('mousemove', e => {
        const svg = e.target.closest && e.target.closest('svg[data-traffic]');
        if (!svg) return clear();
        shown = svg;
        const box = svg.getBoundingClientRect(), hours = svg.dataset.traffic.split(',').map(h => h.split('/'));
        const last = hours.length - 1, bar = 'bar' in svg.dataset, at = (e.clientX - box.left) / box.width;
        const i = Math.max(0, Math.min(last, bar ? Math.floor(at * hours.length) : Math.round(at * last)));
        const [all, bad] = hours[i];
        // same place as the point of the line, see trafficCurve
        const height = svg.viewBox.baseVal.height, x = bar ? (i + .5) * 96 / hours.length : i / last * 96;
        const y = height - 1 - all / Math.max(1, ...hours.map(h => +h[0])) * (height - 3);
        if (!mark) {
            mark = document.createElementNS('http://www.w3.org/2000/svg', 'path');
            Object.entries({ stroke: 'currentColor', 'stroke-width': 6, 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke' }).forEach(a => mark.setAttribute(...a));
        }
        mark.setAttribute('d', `M${x} ${y}h.01`);
        if (bar) mark.remove(); else if (mark.parentNode !== svg) svg.append(mark);
        const day = 'start' in svg.dataset;
        const from = (day ? 0 : new Date(svg.dataset.from * 1000).getUTCHours()) + i;
        const rows = [{ name: 'Requests', value: number(all), color: opChart.ink() }];
        if (bad) rows.push({ name: 'Server errors (5xx)', value: number(bad), color: '#ef4444' });
        opChart.showTip(hh(from) + '–' + hh(from + 1) + (day ? '' : ' UTC'), rows, box.left + x / 96 * box.width, box.top + y / height * box.height);
    });
})();
