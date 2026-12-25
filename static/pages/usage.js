// --- Utility Functions ---
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024, sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatDiskSize(bytes) {
    const TB = 1024 ** 4, GB = 1024 ** 3;
    if (bytes > TB) {
        const tb = bytes / TB;
        return (tb % 1 > 0.51 ? Math.ceil(tb) : Math.floor(tb)) + ' TB';
    } else {
        const gb = bytes / GB;
        return (gb % 1 > 0.51 ? Math.ceil(gb) : Math.floor(gb)) + ' GB';
    }
}

// --- Disk Usage ---
// warnings above the tabs, each check sets or clears its own key
const usageWarnings = {};
const usageNotes = {};
let usageCores = 0;
// total CPU of the last 30 seconds, one reading a second
const cpuReadings = [];
// a note explains a number that looks bad and isn't, the box is only yellow when there's a real warning in it
function setUsageWarning(key, text, note = false) {
    if (text) usageWarnings[key] = text; else delete usageWarnings[key];
    usageNotes[key] = note;
    const list = $('#usage_warnings_list').empty();
    const order = ['cpu', 'load', 'ram', 'swap', 'disk'];
    order.filter(k => usageWarnings[k]).forEach(k => list.append($('<p>').text(usageWarnings[k])));
    const warn = Object.keys(usageWarnings).some(k => !usageNotes[k]);
    $('#usage_warnings').toggleClass('hidden', list.children().length === 0)
        .toggleClass('bg-yellow-50 text-yellow-900 dark:bg-yellow-950/70 dark:text-yellow-500', warn)
        .toggleClass('bg-gray-50 text-gray-700 dark:bg-gray-900 dark:text-gray-300', !warn);
}

function updateHomeUsage(data) {
    const home = data.find(d => d.mountpoint === '/');
    if (!home) return console.log('Mountpoint "/" not found.');
    const percent = Math.round(home.percent);

    $('#current_disk_usage_percentage_also, .home_usage').text(percent + '%');
    setUsageWarning('disk', percent >= 90 ? `Disk / is ${percent}% full. Free up space or add disk before it fills up, services and databases stop when it does.` : '');

    updateTile('disk', percent, `${formatDiskSize(home.used)} / ${formatDiskSize(home.total)}`);

    // Disk info
    $('#disk_device').text(home.device || 'N/A');
    $('#disk_fstype').text(home.fstype || 'N/A');
    $('#disk_total').text(formatDiskSize(home.total));
    $('#disk_used').text(formatDiskSize(home.used));
    $('#disk_free').text(formatDiskSize(home.free));

}

function fetchDiskUsage() {
    $.getJSON('/json/disk', updateHomeUsage);
}

// --- RAM Info ---
function updateRamInfo() {
    $.get("/json/memory", data => {
        const ram = data.human_readable.ram, swap = data.human_readable.swap;
        const ramPercent = parseInt(ram.percent);
        $("#human-readable-info").html(`${ram.used} / ${ram.total} (${ram.percent})`);
        $('.ram_usage').text(ramPercent + '%');
        const swapPercent = parseInt(swap.percent);
        setUsageWarning('ram', ramPercent >= 90 ? `RAM is ${ramPercent}% used. Find what's using it on Processes, or add RAM before processes get killed.` : '');
        setUsageWarning('swap', swapPercent >= 90 ? `Swap is ${swapPercent}% used, so the server is short on memory. Add RAM, lower memory usage or increase swap.` : '');
        $("#swap-human-readable-info").html(`${swap.used} / ${swap.total} (${swap.percent})`);
        updateRamChart(data.human_readable);
        updateTile('ram', ramPercent, `${ram.used} / ${ram.total}`);
        updateTile('swap', swapPercent || 0, swapPercent || toGB(swap.total) ? `${swap.used} / ${swap.total}` : 'No swap');
    });
}

function escapeHtml(v) {
    return String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// --- Charts ---
const chartPoints = 60;
// times are the server's, like in the history
const serverClock = Date.parse(window.serverTime) - Date.now();
const recentUsage = (window.recentUsage || []).filter(s => Date.now() + serverClock - Date.parse(s.ts.replace(' ', 'T')) < 6 * 36e5).slice(-chartPoints);
// past gives the values of a saved snapshot, disk and network speed aren't saved so they start empty
function liveChart(id, series, unit, y, past) {
    const start = past ? recentUsage : [];
    const th = opChart.theme();
    const ink = () => opChart.ink(), gray = () => opChart.rgb('gray');
    const tooltip = opChart.tooltip();
    tooltip.callbacks = { label: c => c.dataset.label + ': ' + formatDecimal(c.parsed.y) + unit };
    return new Chart(document.getElementById(id), {
        type: 'line',
        data: {
            labels: start.map(s => s.ts.slice(11, 16)),
            datasets: series.map((s, i) => ({
                label: s.label, data: start.map(s => past(s)[i]),
                borderColor: i ? gray : ink, pointHoverBackgroundColor: i ? gray : ink, borderDash: s.dash || [],
                borderWidth: 2, pointRadius: 0, pointHoverRadius: 4, cubicInterpolationMode: 'monotone',
                fill: s.area ? 'start' : false, backgroundColor: s.area ? opChart.fade : (i ? gray : ink)
            }))
        },
        plugins: [opChart.cursor],
        options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            interaction: { mode: 'index', intersect: false },
            plugins: { legend: { display: false }, tooltip },
            scales: {
                x: { ticks: { color: th.tick, maxTicksLimit: 6, maxRotation: 0, autoSkipPadding: 24 }, grid: { display: false } },
                y: { min: 0, grid: { color: th.grid }, ticks: { color: th.tick, maxTicksLimit: 5, callback: v => formatDecimal(v) + unit }, ...y }
            }
        }
    });
}

function addReading(chart, values) {
    // new arrays, moving the old ones leaves the dot under the pointer behind
    const next = (list, v) => [...list, v].slice(-chartPoints);
    chart.data.labels = next(chart.data.labels, new Date(Date.now() + serverClock).toLocaleTimeString('en-GB'));
    chart.data.datasets.forEach((d, i) => { d.data = next(d.data, values[i]); });
    chart.update('none');
}

// a circle at the top of the page
function updateTile(key, percent, note) {
    const tile = document.querySelector(`[data-tile="${key}"]`), ring = tile.querySelector('[data-usage-ring]');
    tile.querySelector('[data-usage-value]').textContent = Math.round(percent) + '%';
    tile.querySelector('[data-usage-note]').textContent = note;
    ring.setAttribute('stroke-dasharray', Math.min(100, percent) + ' 100');
    // full swap is normal on many servers, so it never goes red
    ring.setAttribute('class', percent >= 90 && key !== 'swap' ? 'stroke-red-500' : percent >= 70 ? 'stroke-yellow-500' : 'stroke-gray-900 dark:stroke-gray-50');
}

let chartRam, chartLoad, chartCpu, chartIO, chartNet;
function initCharts() {
    chartLoad = liveChart('chart-load', [{ label: '1 min' }, { label: '5 min' }, { label: '15 min', dash: [4, 3] }], '', { suggestedMax: 1 },
        s => [+s.load['1m'], +s.load['5m'], +s.load['15m']]);
    chartCpu = liveChart('chart-cpu', [{ label: 'CPU', area: true }], '%', { suggestedMax: 20 }, s => [s.cpu_pct]);
    chartRam = liveChart('chart-ram', [{ label: 'RAM', area: true }, { label: 'Swap' }], ' GB', {},
        s => [formatGB(s.mem.used_mb), formatGB(s.swap.used_mb)]);
    chartIO = liveChart('chart-io', [{ label: 'Read', area: true }, { label: 'Write' }], ' MB/s', { suggestedMax: 1 });
    chartNet = liveChart('chart-net', [{ label: 'Received', area: true }, { label: 'Sent' }], ' MB/s', { suggestedMax: 1 });
}

const formatGB = mb => +(mb / 1024).toFixed(2);
// "3.50 GB" or "380 MB" in GB
function toGB(text) {
    const unit = { K: 1 / 1024 / 1024, M: 1 / 1024, G: 1, T: 1024 }[(String(text).match(/[KMGT]/i) || ['G'])[0].toUpperCase()];
    return +(parseFloat(text) * unit).toFixed(2) || 0;
}
function updateRamChart(mem) {
    const y = chartRam.options.scales.y;
    y.max = Math.ceil(Math.max(toGB(mem.ram.total), toGB(mem.swap.used)));
    y.ticks.stepSize = y.max / 4;
    addReading(chartRam, [toGB(mem.ram.used), toGB(mem.swap.used)]);
}

// MB/s of two counters summed over all disks or interfaces, null for the first reading
const lastCounters = {};
function rates(key, data, fields) {
    const now = Date.now(), last = lastCounters[key];
    lastCounters[key] = { now, data };
    if (!last) return null;
    return fields.map(f => {
        let sum = 0;
        for (const k in data) if (last.data[k]) sum += Math.max(0, data[k][f] - last.data[k][f]);
        return +(sum / 1024 / 1024 / ((now - last.now) / 1000)).toFixed(2);
    });
}
function updateIOChart(data) {
    const r = rates('io', data, ['read_bytes', 'write_bytes']);
    if (r) addReading(chartIO, r);
}
function updateNetChart(data) {
    const r = rates('net', data, ['bytes_recv', 'bytes_sent']);
    if (r) addReading(chartNet, r);
}

// --- Server Load ---
function formatDecimal(num) {
    return parseFloat(num.toFixed(2)).toString();
}

// the load counts processes that run, wait for the CPU or wait for the disk, so the CPU and the disk say which one it is
function loadWarning(l5, percent, cores, readings, ioWait, memoryWait) {
    // the first seconds have too few readings to tell
    if (percent < 90 || readings.length < 5) return ['', false];
    const cpu = Math.round(readings.reduce((a, b) => a + b, 0) / readings.length);
    const load = `Load average ${formatDecimal(l5)} is ${percent}% of the ${cores} CPU cores`;
    if (cpu >= 80) return [`${load} and the CPU is ${cpu}% used, processes are waiting for CPU time.`, false];
    if (memoryWait >= 10) return [`${load}, but the CPU is only ${cpu}% used. Processes are waiting for memory, check Memory & swap below.`, false];
    if (ioWait >= 20) return [`${load}, but the CPU is only ${cpu}% used. Processes are waiting for the disk, check Disk IO below.`, false];
    return [`${load}, but the CPU is only ${cpu}% used, so the server isn't overloaded. Many short processes or an account at its own CPU limit can raise the load like this.`, true];
}

function getServerLoad() {
    fetch('/json/load').then(res => res.json()).then(load => {
        const l1 = +load.load1min, l5 = +load.load5min, l15 = +load.load15min;
        $('#load1min').text(formatDecimal(l1));
        $('#load5min').text(formatDecimal(l5));
        $('#load15min').text(formatDecimal(l15));
        addReading(chartLoad, [l1, l5, l15]);
        // 5 min average so a short spike doesn't warn
        const loadPercent = usageCores ? Math.round(l5 / usageCores * 100) : 0;
        const [text, note] = loadWarning(l5, loadPercent, usageCores, cpuReadings, +load.io_wait || 0, +load.memory_wait || 0);
        setUsageWarning('load', text, note);

        // trend arrow, 1 min against 5 min
        const diff = l1 - l5;
        const indicator = $('#load-indicator');
        if (diff >= 0.1) {
            indicator.html('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" class="remixicon size-4"><path d="M13.0001 7.82843V20H11.0001V7.82843L5.63614 13.1924L4.22192 11.7782L12.0001 4L19.7783 11.7782L18.3641 13.1924L13.0001 7.82843Z"/></svg><span class="sr-only">rising</span>');
        } else if (diff <= -0.1) {
            indicator.html('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" class="remixicon size-4"><path d="M13.0001 16.1716L18.3641 10.8076L19.7783 12.2218L12.0001 20L4.22192 12.2218L5.63614 10.8076L11.0001 16.1716V4H13.0001V16.1716Z"/></svg><span class="sr-only">falling</span>');
        } else {
            indicator.html('');
        }
    });
}

// --- CPU Info ---
function fetchCpuUsage() {
    $.getJSON('/json/cpu', data => {
        const container = $('.container2').empty();
        let total = 0, count = 0;
        $.each(data, (core, usage) => {
            total += usage; count++;
            container.append($('<span>').addClass('h-6 rounded-sm ' + coreShade(usage)).attr('title', `Core ${core}: ${usage.toFixed(1)}%`));
        });
        const avg = count ? (total / count).toFixed(1) : 0;
        usageCores = count;
        if (count) cpuReadings.push(total / count);
        if (cpuReadings.length > 30) cpuReadings.shift();
        // up to 32 cores fill one row, more go into even rows
        container.css('grid-template-columns', `repeat(${count <= 32 ? count : Math.ceil(count / Math.ceil(count / 32))}, minmax(0, 1fr))`);
        container.attr('aria-label', `Per-core CPU load, ${count} cores, ${avg}% on average`);
        setUsageWarning('cpu', avg >= 90 ? `CPU is ${avg}% used. Check Processes for what's using it.` : '');
        $('#cpu_total').text(avg + '%');
        addReading(chartCpu, [+avg]);
        updateTile('cpu', +avg, count === 1 ? '1 core' : count + ' cores');
    });
}

// blue 100 to 600 by load, idle cores go gray-800 in dark mode
function coreShade(usage) {
    if (usage < 10) return 'bg-blue-100 dark:bg-gray-800';
    if (usage < 25) return 'bg-blue-200 dark:bg-blue-900';
    if (usage < 45) return 'bg-blue-300';
    if (usage < 65) return 'bg-blue-400';
    if (usage < 85) return 'bg-blue-500';
    return 'bg-blue-600';
}

// --- IO + Network ---
function fetchIO() {
    $.getJSON('/json/io', data => {
        const tbody = $('#io-table-body').empty();
        $.each(data, (disk, stats) => {
            tbody.append(`<tr class="hover:bg-gray-50 dark:hover:bg-gray-900/60">
                <td class="px-4 py-2.5 text-sm whitespace-nowrap font-medium text-gray-900 dark:text-gray-50">${escapeHtml(disk)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.read_count}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.write_count}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${formatBytes(stats.read_bytes)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${formatBytes(stats.write_bytes)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.read_time} ms</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.write_time} ms</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.busy_time !== null ? stats.busy_time + ' ms' : '<span class="text-gray-400 dark:text-gray-600">–</span>'}</td>
            </tr>`);
        });
        updateIOChart(data);
    }).fail(() => $('#io-table-body').html('<tr><td colspan="8" class="px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-500">Couldn\'t load IO data.</td></tr>'));
}

function fetchNetwork() {
    $.getJSON('/json/network', data => {
        const tbody = $('#network-table-body').empty();
        $.each(data, (nic, stats) => {
            tbody.append(`<tr class="hover:bg-gray-50 dark:hover:bg-gray-900/60">
                <td class="px-4 py-2.5 text-sm whitespace-nowrap font-medium text-gray-900 dark:text-gray-50">${escapeHtml(nic)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${formatBytes(stats.bytes_sent)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${formatBytes(stats.bytes_recv)}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.packets_sent}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.packets_recv}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.errin}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.errout}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.dropin}</td>
                <td class="px-4 py-2.5 text-sm whitespace-nowrap text-gray-600 dark:text-gray-400 tabular-nums">${stats.dropout}</td>
            </tr>`);
        });
        updateNetChart(data);
    }).fail(() => $('#network-table-body').html('<tr><td colspan="9" class="px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-500">Couldn\'t load network data.</td></tr>'));
}

// --- Tab Events ---
function setupTabEvents() {
    // AlpineJS recommended, fallback to click
    $('[role=tab][aria-controls]').on('click', function () {
        const tab = $(this).attr('aria-controls');
        if (tab === 'io') fetchIO();
        if (tab === 'network') fetchNetwork();
    });
}

// --- Cache and Swap Clear ---
function setupMemoryActions() {
    const csrf_token = $('meta[name="csrf-token"]').attr('content');
    $('#clear-cache').on('click', function () {
        $.ajax({
            url: '/server/memory_usage/drop',
            type: 'POST',
            headers: { 'X-CSRFToken': csrf_token },
            success: res => showToast(res.message, 'success'),
            error: xhr => showToast((xhr.responseJSON && xhr.responseJSON.message) || 'Failed to reach the server.', 'error')
        });
    });
    $('#clear-swap').on('click', function () {
        $.ajax({
            url: '/server/memory_usage/drop-swap',
            type: 'POST',
            headers: { 'X-CSRFToken': csrf_token },
            success: res => showToast(res.message, 'success'),
            error: xhr => showToast((xhr.responseJSON && xhr.responseJSON.message) || 'Failed to reach the server.', 'error')
        });
    });
}

// --- Looping Updaters ---
function refreshServerLoadAndRamUsage() {
    getServerLoad();
    updateRamInfo();
    setTimeout(refreshServerLoadAndRamUsage, 2000);
}

// --- Init ---
$(function () {
    fetchDiskUsage();
    initCharts();
    // speed needs two readings
    [0, 1000].forEach(ms => setTimeout(() => { fetchIO(); fetchNetwork(); }, ms));
    refreshServerLoadAndRamUsage();
    setupTabEvents();
    setupMemoryActions();
    fetchCpuUsage();
    setInterval(fetchCpuUsage, 1000);
    setInterval(fetchIO, 3000);
    setInterval(fetchNetwork, 3000);
});
