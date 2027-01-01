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
    setUsageWarning('disk', percent >= 80 ? `Disk / is ${percent}% full. Free up space or add disk before it fills up, services and databases stop when it does.` : '');

    updateTile('disk', percent, `${formatDiskSize(home.used)} / ${formatDiskSize(home.total)}`);

    // Disk info
    $('#disk_device').text(home.device || 'N/A');
    $('#disk_fstype').text(home.fstype || 'N/A');
    $('#disk_total').text(formatDiskSize(home.total));
    $('#disk_used').text(formatDiskSize(home.used));
    $('#disk_free').text(formatDiskSize(home.free));
    rootDisk = home;
    drawDisk();

}

// --- Disk drawing ---
const partColors = ['var(--p0)', 'var(--p1)', 'var(--p2)', 'var(--p3)'];
// the same limits as the circles at the top
const usageTone = percent => ({ bad: 'full', warn: 'warm' }[opUse(percent)] || '');
function setTone(el, percent) { ['full', 'warm'].forEach(c => el.classList.toggle(c, c === usageTone(percent))); }
let rootDisk = null, diskFolders = [];
function sizeText(bytes) {
    return bytes >= 1024 ** 4 ? (bytes / 1024 ** 4).toFixed(1) + ' TB' : bytes >= 1024 ** 3 ? (bytes / 1024 ** 3).toFixed(1) + ' GB' : Math.round(bytes / 1024 ** 2) + ' MB';
}

// the biggest measured folders, everything else that is used, then what is left
function diskParts() {
    const used = rootDisk.total - rootDisk.free > 0 ? Math.min(rootDisk.used, rootDisk.total) : 0;
    const parts = diskFolders.slice(0, partColors.length).map((f, i) => ({ key: 'f' + i, name: f.path, bytes: f.bytes, color: partColors[i] }));
    const rest = Math.max(0, used - parts.reduce((sum, p) => sum + p.bytes, 0));
    parts.push(parts.length ? { key: 'else', name: 'Everything else', bytes: rest, color: 'var(--rest)' } : { key: 'else', bytes: rest, color: partColors[0] });
    parts.push({ key: 'free', bytes: Math.max(0, rootDisk.total - used), color: 'var(--fr)' });
    return parts;
}

function drawDisk() {
    if (!rootDisk || !rootDisk.total) return;
    const parts = diskParts(), total = parts.reduce((sum, p) => sum + p.bytes, 0);
    $('#disk_folders').html(parts.filter(p => p.name).map(p =>
        `<div class="sub" data-p="${p.key}"><i style="background:${p.color}"></i><span>${escapeHtml(p.name)}</span><b>${sizeText(p.bytes)}</b></div>`).join(''));

    // every disk of an array holds a part of / so they all get the same picture, one with its own folders shows how full it is
    document.querySelectorAll('#dk svg[role=img]').forEach(svg => {
        const disk = serverDisks.find(d => d.name === svg.closest('[data-disk]')?.dataset.disk);
        const own = disk && !disk.root ? [{ key: 'own', bytes: disk.used, color: 'var(--g2)' }, { key: 'free', bytes: disk.total ? disk.total - disk.used : 1, color: 'var(--fr)' }] : parts;
        fillDisk(svg, own);
        const at = disk && !disk.root ? disk : rootDisk;
        setTone(svg, at.total > 0 ? at.used / (at.used + (at.free ?? at.total - at.used)) * 100 : 0);
        svg.style.setProperty('--use', at.total ? Math.min(1, at.used / at.total) : 0);
        svg.setAttribute('aria-label', `Disk ${disk ? disk.name : ''}, ${formatDiskSize(at.used)} of ${formatDiskSize(at.total)} used`);
    });
}

// four shades of one color mixed like on a contributions map, the same square always gets the same one
const shade = i => ' on g' + [2, 3, 1, 4, 2, 3, 2, 1, 3, 4, 2, 1, 3][(i * 5 + (i >> 2)) % 13];

function fillDisk(svg, parts) {
    const total = parts.reduce((sum, p) => sum + p.bytes, 0), sectors = svg.querySelector('.ssd-parts');
    if (sectors) {
        // filled from the bottom row up, an NVMe disk is narrow and has 12 rows of 5, the others 11 of 9
        const nvme = !!sectors.dataset.cols, cols = nvme ? 5 : 9, count = nvme ? 60 : 99, step = nvme ? 14 : 15.5, side = nvme ? 11.5 : 12.5;
        const keys = Array(count).fill('free');
        let at = 0;
        parts.filter(p => p.key !== 'free').forEach(p => {
            const from = Math.round(at / total * count);
            at += p.bytes;
            keys.fill(p.key, from, Math.round(at / total * count));
        });
        // a disk with little on it isn't empty
        if (at > 0 && keys[0] === 'free') keys[0] = 'else';
        sectors.innerHTML = keys.map((key, i) => `<rect class="sd-c${key === 'free' ? '' : shade(i)}" data-s="${key}" x="${(nvme ? 61.25 : 26.75) + i % cols * step}" y="${(nvme ? 222 : 210) - Math.floor(i / cols) * step}" width="${side}" height="${side}" rx="2"/>`).join('');
        return;
    }
    const point = (r, a) => `${(100 + r * Math.sin(a)).toFixed(2)} ${(98 - r * Math.cos(a)).toFixed(2)}`;
    let angle = 0, slices = '';
    parts.forEach(p => {
        // a full circle has no arc
        const a = angle, b = angle + Math.min(p.bytes / total * 2 * Math.PI, 2 * Math.PI - 0.0001), large = b - a > Math.PI ? 1 : 0;
        angle += p.bytes / total * 2 * Math.PI;
        if (b - a < 1e-4) return;
        slices += `<path data-p="${p.key}" data-mid="${((a + b) / 2 * 180 / Math.PI - 90).toFixed(1)}" fill="${p.color}" d="M${point(86, a)}A86 86 0 ${large} 1 ${point(86, b)}L${point(27, b)}A27 27 0 ${large} 0 ${point(27, a)}Z"/>`;
    });
    svg.querySelector('.hd-p').innerHTML = slices;
}

// --- Disks of the server and what they say about their health ---
let serverDisks = [];
// makers count in thousands, a 480 GB disk says 480 GB on its label, a virtual one has no type and is sized like everything else here
const diskMaker = bytes => bytes >= 1e12 ? +(bytes / 1e12).toFixed(1) + ' TB' : Math.round(bytes / 1e9) + ' GB';
const diskLabel = d => d.type ? `${diskMaker(d.size)} ${d.type}` : formatDiskSize(d.size);
const diskState = d => (d.problems || []).some(p => p.severity === 'critical') ? 'bad' : (d.problems || []).length ? 'warn' : '';

function fetchDisks() {
    $.getJSON('/server/resource-usage/disks', data => {
        const health = data.health || {}, checked = health.disks || [];
        serverDisks = data.disks.map(d => { const health = checked.find(h => h.name === d.name); return { ...d, health, problems: health?.problems }; });
        showDisks();
        drawDisk();
        showHealth(checked, health.checked_at);
    });
}

const days = h => h ? Math.round(h / 24).toLocaleString('en') + ' days' : '-';
const healthName = d => d.gone_since ? 'Not found' : { bad: 'Failing', warn: 'Warning', '': 'Good' }[diskState(d)];

// the same box the charts use: the part under the pointer, the space and what the disk says about itself
function diskTip(e) {
    const svg = e.target.closest('#dk svg[role=img]');
    if (!svg || !rootDisk || !window.opChart) return window.opChart?.hideTip();
    const disk = serverDisks.find(d => d.name === svg.closest('[data-disk]')?.dataset.disk) || (serverDisks.length === 1 ? serverDisks[0] : null);
    const space = disk && !disk.root ? disk : rootDisk, h = disk?.health, rows = [];
    const add = (name, value, color = 'transparent') => rows.push({ name, value, color, bar: true });
    const part = space === rootDisk && diskParts().find(p => p.name && p.key === e.target.dataset.p);
    if (part) add(part.name, sizeText(part.bytes), getComputedStyle(e.target).fill);
    if (space.total) {
        add('Used', formatDiskSize(space.used));
        add('Free', formatDiskSize(space.free ?? space.total - space.used));
    }
    if (disk) add('Disk size', diskLabel(disk));
    if (h) {
        add('Health', healthName(h), { bad: '#ef4444', warn: '#eab308', '': '#22c55e' }[diskState(h)]);
        if (h.temp) add('Temperature', h.temp + ' °C');
        if (h.hours) add('Powered on', days(h.hours));
        if (h.wear != null) add('Life used', h.wear + '%');
        // an NVMe disk counts read errors and not sectors
        if (disk.type === 'NVMe') add('Read errors', h.unreadable); else add('Bad sectors', h.bad_sectors);
    }
    opChart.showTip(disk ? 'Disk ' + disk.name : rootDisk.device, rows, e.clientX, e.clientY);
}

function showDisks() {
    const n = serverDisks.length, box = document.getElementById('dk');
    if (!n) return;
    if (n === 1) {
        // the SSD picture becomes the narrow one
        if (serverDisks[0].type === 'NVMe') document.getElementById('v-ssd').innerHTML = document.getElementById('v-nvme').innerHTML;
        box.classList.add(...[diskState(serverDisks[0])].filter(Boolean));
        return;
    }
    box.classList.add('many');
    box.style.setProperty('--dn', n <= 4 ? 2 : n <= 9 ? 3 : 4);
    // several disks are drawn as what they are, so there is nothing to choose
    const ssd = document.getElementById('v-ssd'), hdd = document.getElementById('v-hdd');
    const drawing = { SSD: ssd.innerHTML, HDD: hdd.innerHTML, NVMe: document.getElementById('v-nvme').innerHTML };
    ssd.innerHTML = serverDisks.map(d => `<figure data-disk="${escapeHtml(d.name)}" class="${diskState(d)}">${drawing[d.type] || drawing.SSD}<figcaption>${escapeHtml(d.name)}</figcaption></figure>`).join('');
    // without the cage, so a small one is still easy to read
    ssd.querySelectorAll('.dv').forEach(svg => svg.setAttribute('viewBox', svg.dataset.small));
    ssd.hidden = false;
    hdd.remove();
    document.getElementById('dsw').hidden = true;
    const kinds = {};
    serverDisks.forEach(d => { const k = diskLabel(d); kinds[k] = (kinds[k] || 0) + 1; });
    const raid = [...new Set(serverDisks.map(d => d.raid).filter(Boolean))].map(r => r.replace(/^raid/, 'RAID '));
    $('#disk_count').prop('hidden', false).find('b').text(Object.entries(kinds).map(([k, c]) => `${c} × ${k}`).concat(raid).join(', '));
}


// the row already says which disk it is
const problemText = text => text.replace(/^Disk \S+( \d+)? (\([^)]*\) )?/, '').replace(/^./, c => c.toUpperCase());

function showHealth(disks, at) {
    const box = $('#disk_health');
    if (!disks.length) return;
    const rows = disks.map(d => {
        const s = diskState(d);
        return `<tr data-disk-row="${escapeHtml(d.name)}"><td><b>${escapeHtml(d.name)}</b><small>${escapeHtml(d.model)}</small></td><td class="${s}">${healthName(d)}</td><td>${d.temp ? d.temp + ' °C' : '-'}</td><td>${days(d.hours)}</td><td>${d.wear == null ? '-' : d.wear + '%'}</td><td>${d.name.startsWith('nvme') ? '-' : d.bad_sectors}</td></tr>`
            + (d.problems || []).map(p => `<tr class="dh-p"><td colspan="6" class="${p.severity === 'critical' ? 'bad' : 'warn'}">${escapeHtml(problemText(p.text))}</td></tr>`).join('');
    }).join('');
    box.prop('hidden', false).html(`<div class="overflow-x-auto"><table><thead><tr><th>Disk</th><th>Health</th><th>Temperature</th><th>Powered on</th><th>Life used</th><th>Bad sectors</th></tr></thead><tbody>${rows}</tbody></table></div>`);
    $('#disk_checked').text(`Disk health from ${at}.`);
}

function setupDisk() {
    const box = document.getElementById('dk'), platters = () => box.querySelectorAll('.hd-p');
    const off = () => { box.classList.remove('dim'); platters().forEach(p => { p.style.transform = ''; }); };
    box.addEventListener('mouseover', e => {
        const part = e.target.closest('[data-p]');
        if (!part) return off();
        const key = part.dataset.p;
        box.classList.add('dim');
        box.querySelectorAll('[data-p],[data-s]').forEach(x => x.classList.toggle('hi', (x.dataset.p || x.dataset.s) === key));
        // the platter turns to bring the part under the arm, not when the platter itself is under the pointer
        platters().forEach(platter => {
            const slice = platter.querySelector(`[data-p="${key}"]`);
            if (slice && !platter.contains(part)) platter.style.transform = `rotate(${(((62 - slice.dataset.mid + 180) % 360) + 360) % 360 - 180}deg)`;
        });
    });
    box.addEventListener('mouseleave', off);
    const pic = box.querySelector('.dk-pic');
    pic.addEventListener('mousemove', diskTip);
    pic.addEventListener('mouseleave', () => window.opChart?.hideTip());

    const menu = document.getElementById('dsw');
    const show = styleMenu(menu, style => { pick(style); savePref('disk_style', style === 'hdd' ? 'hdd' : '').catch(saveFailed); });
    const pick = style => { if (serverDisks.length < 2) ['ssd', 'hdd'].forEach(s => { document.getElementById('v-' + s).hidden = s !== style; }); show(style); };
    pick(menu.dataset.pref.split(':')[1] || 'ssd');
    if (document.getElementById('disk_space')) { fetchDiskFolders(); fetchDisks(); }
}
const saveFailed = () => showToast("Couldn't save your choice.", 'error');

// the list with its button comes from the server again when a measurement starts or ends
async function refreshSpace() {
    const page = new DOMParser().parseFromString(await (await fetch(location.pathname)).text(), 'text/html').getElementById('disk_space');
    if (page) document.getElementById('disk_space').replaceWith(page);
}
document.addEventListener('click', async e => {
    const button = e.target.closest('#disk_measure');
    if (!button) return;
    button.disabled = true;
    try {
        const r = await fetch('/server/resource-usage/folders', { method: 'POST', headers: { 'X-CSRFToken': document.querySelector('meta[name="csrf-token"]').content } });
        if (!r.ok) throw new Error(r.status);
        await refreshSpace();
        fetchDiskFolders();
    } catch {
        button.disabled = false;
        showToast("Couldn't start measuring. Try again.", 'error');
    }
});

// the sizes of the last measurement, asked again while a new one runs
function fetchDiskFolders() {
    $.getJSON('/server/resource-usage/folders', data => {
        diskFolders = data.folders;
        drawDisk();
        if (data.measuring) setTimeout(fetchDiskFolders, 10000);
        else if (document.querySelector('#disk_space[data-measuring="1"]')) refreshSpace();
    });
}

function fetchDiskUsage() {
    $.getJSON('/json/disk', updateHomeUsage);
}

// --- RAM sticks ---
let ramNow = null, ramModules = { modules: [], slots: 0, ecc: false };

const moduleSize = mb => mb >= 1024 ? +(mb / 1024).toFixed(1) + ' GB' : mb + ' MB';
const sameOnAll = key => { const all = [...new Set(ramModules.modules.map(m => m[key]).filter(Boolean))]; return all.length === 1 ? all[0] : ''; };

// how many of the 48 squares are in use, and up to which one is cache
function ramSquares() {
    const upTo = bytes => Math.round(bytes / ramNow.info.total * 48);
    const used = Math.max(1, upTo(ramNow.info.used));
    return [used, Math.max(used, upTo(ramNow.info.used + ramNow.info.cache))];
}

// isometric planes, everything on them is drawn as plain rectangles
const iso = {
    top: z => `matrix(.866 .5 -.866 .5 0 ${-z})`,
    front: (x, y, z) => `matrix(.866 .5 0 1 ${((x - y) * .866).toFixed(2)} ${((x + y) * .5 - z).toFixed(2)})`,
    side: (x, y, z) => `matrix(.866 -.5 0 1 ${((x - y) * .866).toFixed(2)} ${((x + y) * .5 - z).toFixed(2)})`,
    // a box at x,y on height z, with drawings on its top and front
    box: (x, y, w, d, h, z, top = '', front = '', rx = 0) => `<g transform="${iso.front(x, y + d, z + h)}"><rect width="${w}" height="${h}" class="b"/><path d="M0 .5H${w}" class="e"/>${front}</g><g transform="${iso.side(x + w, y + d, z + h)}"><rect width="${d}" height="${h}" class="c"/><path d="M0 .5H${d}" class="e2"/></g><g transform="${iso.top(z + h)}"><rect x="${x}" y="${y}" width="${w}" height="${d}" rx="${rx}" class="a"/>${top}</g>`,
    svg: (w, d, up, inner, attrs = '') => `<svg class="dv" fill="none" viewBox="${[-d * .866 - 8, -up - 6, (w + d) * .866 + 16, (w + d) * .5 + up + 26].map(v => v.toFixed(1)).join(' ')}" ${attrs}><ellipse cx="${((w - d) * .433).toFixed(1)}" cy="${((w + d) * .25 + 26).toFixed(1)}" rx="${((w + d) * .43).toFixed(1)}" ry="${((w + d) * .24).toFixed(1)}" fill="url(#dv-sh)"/>${inner}</svg>`
};

// a stick for each module and an empty socket for each free slot, the memory is spread over all of them so they fill together
function drawRam() {
    const box = document.getElementById('ram_sticks');
    if (!ramNow || !box) return;
    const modules = ramModules.modules.length ? ramModules.modules : [{}];
    const n = Math.max(modules.length, ramModules.slots), banks = n > 8 ? 2 : 1, rows = Math.ceil(n / banks);
    const step = rows <= 2 ? 66 : rows <= 4 ? 48 : rows <= 8 ? 34 : 24, width = banks * 270 + 10, depth = rows * step + 24;
    setTone(document.getElementById('rk'), ramNow.percent);
    // 16 columns of 3 on 8 chips, a column at a time from the left
    const [on, cached] = ramSquares();
    const squares = Array.from({ length: 48 }, (_, i) => { const col = Math.floor(i / 3); return `<rect class="sd-c${i < on ? ' on ru' : i < cached ? ' on rc' : ''}" x="${11.5 + Math.floor(col / 2) * 28 + col % 2 * 10}" y="${36 - i % 3 * 10}" width="8" height="8" rx="1.5"/>`; }).join('');
    const chips = Array.from({ length: 8 }, (_, i) => `<rect x="${8 + i * 28}" y="12" width="25" height="36" rx="2" class="pit"/>`).join('');
    const pins = `<path d="M8 56H98M108 56H226" class="pins"/>`, edge = `<rect x="4" width="${(on / 48 * 224).toFixed(1)}" height="2" class="ru"/>`;
    const slots = Array.from({ length: n }, (_, i) => {
        const x = 14 + Math.floor(i / rows) * 270, y = 16 + i % rows * step, m = modules[i];
        const socket = iso.box(x - 8, y, 250, 14, 8, 10, `<rect x="${x}" y="${y + 5}" width="234" height="4" class="pit"/>`);
        // every stick is its own picture inside the board, the box over it asks which one is under the pointer
        return m ? `<svg class="rs" overflow="visible" data-m="${i}" role="img" aria-label="RAM ${escapeHtml(m.slot || '')}, ${ramNow.percent}% used">${socket}${iso.box(x, y + 4, 234, 6, 62, 16, '', chips + squares + pins + edge)}</svg>`
            : `<svg class="rs rs-e" overflow="visible" data-m="-1" role="img" aria-label="Empty slot">${socket}</svg>`;
    }).join('');
    const lanes = Array.from({ length: banks * 9 }, (_, i) => `M${24 + i * 28} 4V${depth - 4}`).join('');
    box.innerHTML = iso.svg(width, depth, 74, iso.box(0, 0, width, depth, 10, 0, `<path class="tr" d="${lanes}"/>`, '', 5) + slots);
}

function showRamModules() {
    const { modules, slots, ecc } = ramModules, counts = {};
    modules.forEach(m => { const k = moduleSize(m.size); counts[k] = (counts[k] || 0) + 1; });
    const row = (id, text) => { const el = document.getElementById(id); el.hidden = !text; el.querySelector('b').textContent = text || ''; };
    row('ram_modules', Object.entries(counts).map(([k, c]) => `${c} × ${k}`).join(', '));
    row('ram_type', [sameOnAll('type'), ecc && 'ECC'].filter(Boolean).join(' '));
    row('ram_speed', sameOnAll('speed') && sameOnAll('speed') + ' MT/s');
    row('ram_slots', slots && `${modules.length} of ${slots} used`);
    drawRam();
}

function ramTip(e) {
    const svg = e.target.closest('[data-m]');
    if (!svg || !ramNow || !window.opChart) return window.opChart?.hideTip();
    const m = ramModules.modules[svg.dataset.m], rows = [];
    const add = (name, value) => value && rows.push({ name, value, color: 'transparent', bar: true });
    if (svg.dataset.m === '-1') add('Module', 'None');
    if (m) {
        add('Size', moduleSize(m.size));
        add('Type', m.type);
        add('Speed', m.speed && m.speed + ' MT/s');
        add('Maker', m.maker);
        add('Part number', m.part);
    }
    // these are for the whole server, on one of several modules they would look like its own
    if (svg.dataset.m !== '-1' && ramModules.modules.length < 2) { add('Used', ramNow.used); add('Cache', ramNow.cache); add('Free', ramNow.free); }
    opChart.showTip(svg.dataset.m === '-1' ? 'Empty slot' : m?.slot || 'RAM', rows, e.clientX, e.clientY);
}

function setupRam() {
    const box = document.getElementById('ram_sticks');
    box.addEventListener('mousemove', ramTip);
    box.addEventListener('mouseleave', () => window.opChart?.hideTip());
    // a virtual server has no modules, a reseller doesn't see them
    if (document.getElementById('disk_space')) $.getJSON('/server/resource-usage/memory', data => { ramModules = data; showRamModules(); });
}

// --- RAM Info ---
function updateRamInfo() {
    $.get("/json/memory", data => {
        const ram = data.human_readable.ram, swap = data.human_readable.swap;
        const ramPercent = parseInt(ram.percent);
        $("#human-readable-info").html(`<b>${ramPercent}%</b><small>${ram.used} / ${ram.total}</small>`);
        $('.ram_usage').text(ramPercent + '%');
        const before = ramNow && ramSquares().join();
        ramNow = { percent: ramPercent, used: ram.used, cache: ram.cache, free: ram.free, info: data.ram_info };
        $('#ram_used').text(ram.used);
        $('#ram_cache').text(ram.cache);
        $('#ram_free').text(ram.free);
        $('#ram_total').text(ram.total);
        if (before !== ramSquares().join()) drawRam();
        else setTone(document.getElementById('rk'), ramPercent);
        const swapPercent = parseInt(swap.percent);
        setUsageWarning('ram', ramPercent >= 80 ? `RAM is ${ramPercent}% used. Find what's using it on Processes, or add RAM before processes get killed.` : '');
        setUsageWarning('swap', swapPercent >= 80 ? `Swap is ${swapPercent}% used, so the server is short on memory. Add RAM, lower memory usage or increase swap.` : '');
        $("#swap-human-readable-info").html(`<b>${swapPercent || 0}%</b><small>${toGB(swap.total) ? `${swap.used} / ${swap.total}` : 'No swap'}</small>`);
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
    const dark = () => document.documentElement.classList.contains('dark');
    const th = { ...opChart.theme(), tick: dark() ? '#b3b3b3' : '#525252' };
    const ink = () => opChart.ink(), gray = () => opChart.rgb(dark() ? '163,163,163' : '115,115,115');
    const tooltip = opChart.tooltip();
    tooltip.callbacks = { label: c => c.dataset.label + ': ' + formatDecimal(c.parsed.y) + unit };
    return new Chart(document.getElementById(id), {
        type: 'line',
        data: {
            labels: start.map(s => s.ts.slice(11, 16)),
            datasets: series.map((s, i) => ({
                label: s.label, data: start.map(s => past(s)[i]),
                borderColor: i ? gray : ink, pointHoverBackgroundColor: i ? gray : ink, borderDash: s.dash || [],
                borderWidth: i ? 2 : 2.5, pointRadius: 0, pointHoverRadius: 4, cubicInterpolationMode: 'monotone',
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
    tile.dataset.tone = key === 'swap' && usageTone(percent) ? 'warm' : usageTone(percent);
    ring.setAttribute('class', opUse(percent) === 'bad' && key !== 'swap' ? 'stroke-red-500' : opUse(percent) ? 'stroke-yellow-500' : 'stroke-gray-900 dark:stroke-gray-50');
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

// what counts the same bytes again: partitions, LVM and RAID over the disks, bridges and container interfaces over the network card
function onlyReal(data) {
    const names = Object.keys(data);
    const real = names.filter(n => !/^(dm-|md|zram|sr|lo$|veth|podman|docker|br-|cni|virbr)/.test(n) && !names.some(d => d !== n && n.startsWith(d) && /^p?\d+$/.test(n.slice(d.length)) && (/\d$/.test(d) ? n[d.length] === 'p' : true)));
    return Object.fromEntries((real.length ? real : names).map(n => [n, data[n]]));
}

// bytes a second of two counters summed over all disks or interfaces, null for the first reading
const lastCounters = {};
function byteRates(key, all, fields) {
    const data = onlyReal(all);
    const now = Date.now(), last = lastCounters[key];
    lastCounters[key] = { now, data };
    if (!last) return null;
    return fields.map(f => {
        let sum = 0;
        for (const k in data) if (last.data[k]) sum += Math.max(0, data[k][f] - last.data[k][f]);
        return sum / ((now - last.now) / 1000);
    });
}
function rates(key, data, fields) {
    const r = byteRates(key, data, fields);
    return r && r.map(v => +(v / 1024 / 1024).toFixed(2));
}

// --- Last minute of disk and network, squares or rings ---
const ioHistory = { dr: [], dw: [], nr: [], nt: [] };
function rateText(v) {
    return v < 1024 ? Math.round(v) + ' B/s' : v < 1048576 ? (v / 1024).toFixed(v < 10240 ? 1 : 0) + ' KB/s' : (v / 1048576).toFixed(1) + ' MB/s';
}
function drawIO(key, now, total) {
    const history = ioHistory[key];
    history.push(now);
    if (history.length > 60) history.shift();
    const peak = Math.max(...history), empty = 60 - history.length;
    document.querySelectorAll(`[data-k="${key}"]`).forEach(box => {
        box.querySelector('b').textContent = rateText(now);
        const note = box.querySelector('small');
        if (note) {
            note.textContent = `Peak ${rateText(peak)}, ${formatBytes(total)} in total`;
            box.querySelector('.iq-r circle+circle').style.strokeDashoffset = 100 - (peak ? 100 * now / peak : 0);
            return;
        }
        box.querySelectorAll('.iq-g i').forEach((square, i) => {
            const v = history[i - empty] || 0;
            square.className = v ? 'on' : '';
            square.style.opacity = v ? (.25 + .75 * Math.sqrt(v / peak)).toFixed(2) : '';
            square.title = i < empty ? '' : `${rateText(v)}, ${59 - i} s ago`;
        });
    });
}
function updateStrip(keys, data, fields) {
    const r = byteRates(keys.join(), data, fields);
    if (!r) return;
    const real = onlyReal(data);
    keys.forEach((key, i) => drawIO(key, r[i], Object.values(real).reduce((sum, d) => sum + d[fields[i]], 0)));
}
function setupIOStyle() {
    const menus = [...document.querySelectorAll('[data-iosw]')];
    const show = menus.map(menu => styleMenu(menu, style => { pick(style); savePref('io_style', style === 'rings' ? 'rings' : '').catch(saveFailed); }));
    const pick = style => { document.documentElement.classList.toggle('io-rings', style === 'rings'); show.forEach(s => s(style)); };
    pick(menus[0].dataset.pref.split(':')[1] || 'squares');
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
let cpuInfo = null, cpuNow = [];
const cpuShade = usage => usage < 5 ? '' : usage < 25 ? ' c1' : usage < 50 ? ' c2' : usage < 75 ? ' c3' : ' c4';

function shadeCpu() {
    document.querySelectorAll('#cpu_chips [data-t]').forEach(el => el.setAttribute('class', 'cc-t' + cpuShade(cpuNow[el.dataset.t])));
}

function fetchCpuUsage() {
    $.getJSON('/json/cpu', data => {
        const before = cpuNow.length;
        // they come sorted by name, core_10 before core_2
        cpuNow = Object.keys(data).sort((a, b) => a.slice(5) - b.slice(5)).map(k => data[k]);
        const count = cpuNow.length, avg = count ? (cpuNow.reduce((a, b) => a + b, 0) / count).toFixed(1) : 0;
        usageCores = count;
        if (count) cpuReadings.push(+avg);
        if (cpuReadings.length > 30) cpuReadings.shift();
        if (count !== before) drawCpu();
        else shadeCpu();
        setTone(document.getElementById('ck'), avg);
        document.getElementById('ck').style.setProperty('--use', Math.min(1, avg / 100));
        const top = cpuNow.indexOf(Math.max(...cpuNow));
        cpuRow('cpu_busy', count > 1 && `#${top + 1}, ${cpuNow[top].toFixed(0)}%`);
        setUsageWarning('cpu', avg >= 80 ? `CPU is ${avg}% used. Check Processes for what's using it.` : '');
        $('#cpu_total').text(avg + '%');
        addReading(chartCpu, [+avg]);
        updateTile('cpu', +avg, count === 1 ? '1 core' : count + (cpuInfo && cpuCores().length < count ? ' threads' : ' cores'));
    });
}

function cpuRow(id, text) {
    const el = document.getElementById(id);
    el.hidden = !text;
    el.querySelector('b').textContent = el.querySelector('b').title = text || '';
}

// the threads of every core, without the details each thread counts as a core
function cpuCores() {
    const cores = new Map();
    cpuNow.forEach((_, i) => {
        const t = cpuInfo?.threads.length === cpuNow.length ? cpuInfo.threads[i] : { socket: 0, core: i }, key = t.socket + ':' + t.core;
        if (!cores.has(key)) cores.set(key, { socket: t.socket, threads: [] });
        cores.get(key).threads.push(i);
    });
    return [...cores.values()];
}

// the board with a chip for each processor, a frame for each core and a square in it for each thread
function drawCpu() {
    const all = cpuCores(), chips = [...new Set(all.map(c => c.socket))].map(s => all.filter(c => c.socket === s));
    const across = Math.ceil(Math.sqrt(chips.length)), down = Math.ceil(chips.length / across), width = across * 206 + 44, depth = down * 206 + 44;
    const parts = chips.map((cores, at) => {
        const cx = 40 + at % across * 206, cy = 40 + Math.floor(at / across) * 206;
        const n = cores.length, start = Math.ceil(Math.sqrt(n));
        let cols = start;
        while (n % cols && cols <= start * 1.5) cols++;
        if (n % cols) cols = start;
        const rows = Math.ceil(n / cols), w = 124 / cols, h = Math.min(124 / rows, w * 1.5), gap = Math.min(8, w * .16), top = cy + 85 - rows * h / 2;
        const squares = cores.map(({ threads }, i) => {
            const x = cx + 23 + i % cols * w + gap / 2, y = top + Math.floor(i / cols) * h + gap / 2, cw = w - gap, ch = h - gap;
            const pad = threads.length > 1 && w > 20 ? 3 : 0, tg = pad ? 3 : Math.min(1, gap / 2), tw = (cw - 2 * pad - tg * (threads.length - 1)) / threads.length;
            return (pad ? `<rect class="cc-c" x="${x}" y="${y}" width="${cw}" height="${ch}" rx="4"/>` : '') +
                threads.map((t, k) => `<rect data-t="${t}" data-c="${i}" class="cc-t" x="${x + pad + k * (tw + tg)}" y="${y + pad}" width="${tw}" height="${ch - 2 * pad}" rx="${Math.min(4, tw / 5)}"/>`).join('');
        }).join('');
        const pins = Array.from({ length: 13 }, (_, i) => `M${cx + 13 + i * 12} ${cy - 22}V${cy + 192}M${cx - 22} ${cy + 13 + i * 12}H${cx + 192}`).join('');
        return `<g class="cc" role="img" aria-label="Processor, ${n} cores"><g transform="${iso.top(10)}"><path class="tr" d="${pins}"/><circle cx="${cx + 85}" cy="${cy + 85}" r="135" fill="url(#dv-gl)" class="glow"/></g>${iso.box(cx, cy, 170, 170, 8, 10, '', '', 4)}${iso.box(cx + 12, cy + 12, 146, 146, 14, 18, `<rect x="${cx + 18}" y="${cy + 18}" width="134" height="134" rx="5" class="pit"/>${squares}`, '', 5)}</g>`;
    }).join('');
    // coils along the back edge like on a real board
    const coils = Array.from({ length: across * 7 }, (_, i) => iso.box(16 + i * 30, 4, 18, 10, 12, 10)).join('');
    document.getElementById('cpu_chips').innerHTML = iso.svg(width, depth, 34, iso.box(0, 0, width, depth, 10, 0, '', '', 6) + coils + parts);
    shadeCpu();
    cpuRow('cpu_model', cpuInfo?.model);
    cpuRow('cpu_sockets', chips.length > 1 && chips.length);
    cpuRow('cpu_cores', cpuInfo && all.length);
    cpuRow('cpu_threads', cpuNow.length);
    cpuRow('cpu_speed', cpuInfo?.mhz && (cpuInfo.mhz / 1000).toFixed(1) + ' GHz');
}

function cpuTip(e) {
    const el = e.target.closest('[data-t]');
    if (!el || !window.opChart) return window.opChart?.hideTip();
    opChart.showTip(`Core ${+el.dataset.c + 1}`, [{ name: `Thread #${+el.dataset.t + 1}`, value: cpuNow[el.dataset.t].toFixed(0) + '%', color: 'transparent', bar: true }], e.clientX, e.clientY);
}

function setupCpu() {
    const box = document.getElementById('cpu_chips');
    box.addEventListener('mousemove', cpuTip);
    box.addEventListener('mouseleave', () => window.opChart?.hideTip());
    // a reseller sees the load without the details
    if (document.getElementById('disk_space')) $.getJSON('/server/resource-usage/cpu', data => { cpuInfo = data; drawCpu(); });
}

// --- IO + Network ---
const grouped = n => (+n).toLocaleString('en-US');
let ioReadings = 0, netReadings = 0;
// the squares get every reading, the table and the graph every third
const everyThird = n => n < 2 || n % 3 === 1;
function fetchIO() {
    $.getJSON('/json/io', data => {
        updateStrip(['dr', 'dw'], data, ['read_bytes', 'write_bytes']);
        if (!everyThird(ioReadings++)) return;
        const tbody = $('#io-table-body').empty();
        $.each(data, (disk, stats) => {
            tbody.append(`<tr>
                <td>${escapeHtml(disk)}</td>
                <td>${grouped(stats.read_count)}</td>
                <td>${grouped(stats.write_count)}</td>
                <td>${formatBytes(stats.read_bytes)}</td>
                <td>${formatBytes(stats.write_bytes)}</td>
                <td>${grouped(stats.read_time)} ms</td>
                <td>${grouped(stats.write_time)} ms</td>
                <td>${stats.busy_time !== null ? grouped(stats.busy_time) + ' ms' : '–'}</td>
            </tr>`);
        });
        updateIOChart(data);
    }).fail(() => $('#io-table-body').html('<tr><td colspan="8" class="px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-500">Couldn\'t load IO data.</td></tr>'));
}

function fetchNetwork() {
    $.getJSON('/json/network', data => {
        updateStrip(['nr', 'nt'], data, ['bytes_recv', 'bytes_sent']);
        if (!everyThird(netReadings++)) return;
        const tbody = $('#network-table-body').empty();
        $.each(data, (nic, stats) => {
            tbody.append(`<tr>
                <td>${escapeHtml(nic)}</td>
                <td>${formatBytes(stats.bytes_sent)}</td>
                <td>${formatBytes(stats.bytes_recv)}</td>
                <td>${grouped(stats.packets_sent)}</td>
                <td>${grouped(stats.packets_recv)}</td>
                <td>${grouped(stats.errin)}</td>
                <td>${grouped(stats.errout)}</td>
                <td>${grouped(stats.dropin)}</td>
                <td>${grouped(stats.dropout)}</td>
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
    setupDisk();
    setupRam();
    setupIOStyle();
    fetchIO();
    fetchNetwork();
    refreshServerLoadAndRamUsage();
    setupTabEvents();
    setupMemoryActions();
    setupCpu();
    fetchCpuUsage();
    setInterval(fetchCpuUsage, 1000);
    setInterval(fetchIO, 1000);
    setInterval(fetchNetwork, 1000);
});
