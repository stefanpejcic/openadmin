// shared by every page of _layout.html, loaded deferred right before Alpine so the alpine:init listeners are in place
// resource bar polling in the header, only on pages that show it
(function () {
if (!document.getElementById("sse_cpu")) return;
// a stale or broken cache from an older version must not take the rest of this file down with it
let cachedData = {};
try { cachedData = JSON.parse(localStorage.getItem("sseData") || "{}") || {}; } catch (e) { cachedData = {}; }

function formatBytes(bytes) {
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    if (bytes === 0) return '0 B';
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, i)).toFixed(2) + ' ' + sizes[i];
}

const esc = t => String(t).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const toneText = pct => opUse(pct) === "bad" ? "text-red-600 dark:text-red-500" : opUse(pct) ? "text-yellow-600 dark:text-yellow-500" : "text-gray-900 dark:text-gray-50";
const toneStroke = pct => opUse(pct) === "bad" ? "stroke-red-500 dark:stroke-red-500" : opUse(pct) ? "stroke-yellow-500 dark:stroke-yellow-500" : "stroke-gray-900 dark:stroke-gray-50";

// label on the left, value on the right, a percent colours the value
function tipRow(label, value, pct = 0) {
    return `<div class="flex min-w-0 items-baseline justify-between gap-4 py-0.5"><span class="truncate text-gray-500" title="${esc(label)}">${esc(label)}</span><span class="shrink-0 font-medium tabular-nums ${toneText(pct)}">${esc(value)}</span></div>`;
}

// a circle with the percent used, the title with the value next to it and the rows below
function showCard(key, { title, pct, tone = pct, value, note, rows }) {
    const body = document.querySelector(`#tooltip-sse_${key} [data-usage-body]`);
    const icon = document.getElementById("sse_" + key).parentElement.querySelector("[data-usage-icon] path");
    const p = Math.max(0, Math.min(100, pct || 0));
    body.innerHTML = `<div class="flex items-center gap-3">
        <span class="relative inline-grid size-12 shrink-0 place-items-center">
            <svg viewBox="0 0 36 36" class="size-12 -rotate-90" aria-hidden="true"><circle cx="18" cy="18" r="15.9155" fill="none" stroke-width="3.5" class="stroke-gray-200 dark:stroke-gray-800"></circle><circle cx="18" cy="18" r="15.9155" fill="none" stroke-width="3.5" stroke-dasharray="${p} 100" class="${toneStroke(tone)}"></circle></svg>
            <svg class="absolute size-[1.125rem] text-gray-500 dark:text-gray-400" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="${icon.dataset.icon || icon.getAttribute("d")}"/></svg>
        </span>
        <span class="min-w-0 flex-1">
            <span class="flex items-baseline justify-between gap-3 text-sm"><span class="font-medium text-gray-900 dark:text-gray-50">${esc(title)}</span><span class="font-semibold tabular-nums ${toneText(tone)}">${esc(value)}</span></span>
            <span class="mt-0.5 block truncate tabular-nums text-gray-500">${esc(note)}</span>
        </span>
    </div>` + (rows ? `<div class="mt-3 max-h-56 overflow-y-auto border-t border-gray-200 pt-2 dark:border-gray-800">${rows}</div>` : "");
}
const coresText = n => n + (n === 1 ? " core" : " cores");

// the limits are in opUse, the icon stays as it is
const TONES = ["text-yellow-600", "dark:text-yellow-500", "text-red-600", "dark:text-red-500"];
function toneByPercent(el, pct) {
    if (!el) return;
    el.classList.remove(...TONES);
    if (opUse(pct) === "bad") el.classList.add("text-red-600", "dark:text-red-500");
    else if (opUse(pct)) el.classList.add("text-yellow-600", "dark:text-yellow-500");
}

// the reason for a warning goes first in the card
function flagUsage(key, level, message) {
    const value = document.getElementById('sse_' + key);
    const tip = document.querySelector('#tooltip-sse_' + key + ' [data-usage-body]');
    if (!value || !tip) return;
    // load has no percent of its own, its colour comes from the level
    if (key === 'load') toneByPercent(value, level === 'error' ? 100 : level ? 80 : 0);
    const old = tip.querySelector('[data-usage-alert]');
    if (old) old.remove();
    if (level) {
        const p = document.createElement('p');
        p.dataset.usageAlert = '';
        p.className = 'mt-2 font-medium ' + (level === 'error' ? 'text-red-600 dark:text-red-500' : 'text-yellow-700 dark:text-yellow-500');
        p.textContent = message;
        tip.firstElementChild.after(p);
    }
}
function usageLevel(pct) { return { bad: 'error', warn: 'warning' }[opUse(pct)] || ''; }

// load is compared to the cpu cores, as many as the cores means busy and twice as many means things are queueing
let usageCores = {};
// the load the header shows, checked again when new core counts arrive
let shownLoad = null;
function flagLoad(data) {
    const rows = data.servers ? data.servers : [{ name: '', load1min: data.load1min }];
    let worst = null;
    for (const s of rows) {
        const cores = usageCores[s.name] || usageCores[''] || 0;
        if (!cores) continue;
        const ratio = s.load1min / cores;
        if (!worst || ratio > worst.ratio) worst = { ratio, cores, load: s.load1min, name: s.name };
    }
    if (!worst || worst.ratio < 1) return flagUsage('load', '', '');
    const on = worst.name ? ' on ' + worst.name : '';
    const level = worst.ratio >= 2 ? 'error' : 'warning';
    flagUsage('load', level, level === 'error'
        ? `Load ${worst.load.toFixed(2)}${on} is over twice the ${worst.cores} CPU cores`
        : `Load ${worst.load.toFixed(2)}${on} is above the ${worst.cores} CPU cores`);
}

// more load than cores is yellow and twice as much red
const loadTone = pct => pct >= 200 ? 100 : pct >= 100 ? 80 : 0;
function showLoad() {
    if (!shownLoad) return;
    document.getElementById("sse_load").textContent = shownLoad.load1min.toFixed(2);
    if (shownLoad.servers) {
        const pctOf = s => usageCores[s.name] ? s.load1min / usageCores[s.name] * 100 : 0;
        const servers = [...shownLoad.servers].sort((a, b) => pctOf(b) - pctOf(a) || b.load1min - a.load1min);
        const top = servers[0];
        showCard("load", { title: "Load", pct: top ? pctOf(top) : 0, tone: top ? loadTone(pctOf(top)) : 0, value: shownLoad.load1min.toFixed(2), note: "Last 1, 5 and 15 minutes",
            rows: servers.map(s => tipRow(s.name, `${s.load1min.toFixed(2)} / ${s.load5min.toFixed(2)} / ${s.load15min.toFixed(2)}`, loadTone(pctOf(s)))).join("") });
    } else {
        const cores = usageCores[''] || 0;
        const pct = cores ? shownLoad.load1min / cores * 100 : 0;
        const time = (label, v) => `<div class="rounded-md bg-gray-50 px-2 py-1.5 text-center dark:bg-gray-900"><div class="font-semibold tabular-nums text-sm text-gray-900 dark:text-gray-50">${v.toFixed(2)}</div><div class="text-gray-500">${label}</div></div>`;
        showCard("load", { title: "Load", pct, tone: loadTone(pct), value: shownLoad.load1min.toFixed(2), note: cores ? `${pct.toFixed(0)}% of ${coresText(cores)}` : "Last minute",
            rows: `<div class="mb-1.5 grid grid-cols-3 gap-1.5 pt-1">${time("1 min", shownLoad.load1min)}${time("5 min", shownLoad.load5min)}${time("15 min", shownLoad.load15min)}</div>` + (shownLoad.io_wait !== undefined ? tipRow("Time spent waiting for the disk", shownLoad.io_wait.toFixed(1) + "%", shownLoad.io_wait) : "") });
    }
    flagLoad(shownLoad);
}

function updateSSEUI(data) {
    if (data.cpu !== undefined) {
        const el = document.getElementById("sse_cpu");
        // a master gets every member's average and shows the busiest one
        if (Array.isArray(data.cpu.servers)) {
            const servers = [...data.cpu.servers].sort((a, b) => b.avg - a.avg);
            const busy = servers[0];
            const top = busy ? busy.avg : 0;
            el.textContent = top.toFixed(0) + "%";
            toneByPercent(el, top);
            showCard("cpu", { title: "CPU", pct: top, value: top.toFixed(1) + "%", note: busy ? `Busiest server: ${busy.name}` : "", rows: servers.map(s => tipRow(`${s.name} (${coresText(s.cores)})`, s.avg.toFixed(1) + "%", s.avg)).join("") });
            usageCores = {};
            servers.forEach(s => { usageCores[s.name] = s.cores; });
            flagUsage('cpu', busy ? usageLevel(busy.avg) : '', busy ? `CPU on ${busy.name} is at ${busy.avg.toFixed(0)}%` : '');
        } else if (data.cpu.total !== undefined) {
            // resellers get only the total, not the cores
            const total = data.cpu.total;
            el.textContent = total.toFixed(0) + "%";
            toneByPercent(el, total);
            showCard("cpu", { title: "CPU", pct: total, value: total.toFixed(1) + "%", note: "Average of the last second" });
            usageCores = {};
            flagUsage('cpu', usageLevel(total), `CPU is at ${total.toFixed(0)}%`);
        } else {
            const cores = Object.entries(data.cpu).map(([name, val]) => [parseInt(name.replace(/\D/g, ''), 10), val]).sort((a, b) => a[0] - b[0]);
            const avg = cores.reduce((a, c) => a + c[1], 0) / (cores.length || 1);
            el.textContent = avg.toFixed(0) + "%";
            toneByPercent(el, avg);
            showCard("cpu", { title: "CPU", pct: avg, value: avg.toFixed(1) + "%", note: `Average of ${coresText(cores.length)}`,
                rows: `<div class="grid grid-cols-2 gap-x-6">${cores.map(([n, val]) => tipRow("Core " + n, val.toFixed(1) + "%", val)).join("")}</div>` });
            usageCores = { '': cores.length };
            flagUsage('cpu', usageLevel(avg), `CPU is at ${avg.toFixed(0)}%`);
        }
        showLoad();
    }

    if (data.memory !== undefined) {
        const mem = data.memory.human_readable;
        const pct = parseFloat(mem.ram.percent);
        document.getElementById("sse_memory").textContent = pct.toFixed(0) + "%";
        toneByPercent(document.getElementById("sse_memory"), pct);
        if (data.memory.servers) {
            const servers = [...data.memory.servers].sort((a, b) => parseFloat(b.ram.percent) - parseFloat(a.ram.percent));
            showCard("memory", { title: "RAM", pct, value: mem.ram.percent, note: servers.length ? `Fullest server: ${servers[0].name}` : "", rows: servers.map(s => tipRow(s.name, `${s.ram.used} of ${s.ram.total}`, parseFloat(s.ram.percent))).join("") });
        } else if (!mem.ram.total) {
            showCard("memory", { title: "RAM", pct, value: mem.ram.percent, note: "Used now" });
        } else {
            showCard("memory", { title: "RAM", pct, value: mem.ram.percent, note: `${mem.ram.used} of ${mem.ram.total} used`,
                rows: tipRow("Available", mem.ram.available) + (parseFloat(mem.swap.total) ? tipRow("Swap", `${mem.swap.used} of ${mem.swap.total}`, Math.min(99, parseFloat(mem.swap.percent))) : tipRow("Swap", "None")) });
        }
        flagUsage('memory', usageLevel(pct), `RAM is ${pct.toFixed(0)}% used`);
    }

    if (data.load !== undefined) {
        shownLoad = data.load;
        showLoad();
    }

    if (data.disk !== undefined) {
        const root = data.disk.find(d => d.mountpoint === "/");
        // a master's first entry is only the number shown in the header
        const cluster = data.disk[0] && data.disk[0].device === "Fullest server";
        const disks = (cluster ? data.disk.slice(1) : data.disk.filter(d => !d.mountpoint.startsWith("/mnt"))).sort((a, b) => b.percent - a.percent);
        if (root) {
            document.getElementById("sse_disk").textContent = root.percent.toFixed(0) + "%";
            toneByPercent(document.getElementById("sse_disk"), root.percent);
            showCard("disk", { title: "Disk", pct: root.percent, value: root.percent.toFixed(1) + "%", note: root.total === undefined ? "Used now" : cluster ? (disks[0] ? `Fullest server: ${disks[0].device}` : "") : `${formatBytes(root.used)} of ${formatBytes(root.total)} used`,
                rows: root.total === undefined ? "" : cluster ? disks.map(d => tipRow(d.device, `${formatBytes(d.used)} of ${formatBytes(d.total)}`, d.percent)).join("")
                    : tipRow("Free", formatBytes(root.free)) + tipRow("Partition", root.device) + disks.filter(d => d.device !== root.device).map(d => tipRow(d.mountpoint, `${formatBytes(d.used)} of ${formatBytes(d.total)}`, d.percent)).join("") });
            flagUsage('disk', usageLevel(root.percent), `Disk ${cluster ? 'on the fullest server' : '/'} is ${root.percent.toFixed(0)}% full`);
        }
    }

}

// one card under the bar shows what's pointed at and stays open while the mouse is over it, so its links can be clicked
(function () {
    const bar = document.getElementById("tour-resource-usage");
    const card = bar && bar.querySelector("[data-usage-card]");
    const shell = card && card.querySelector("[data-usage-shell]");
    if (!shell) return;
    const links = [...bar.querySelectorAll("[data-usage-link]")];
    let timer, shown = "", at, moved = false;
    // a page that opens under a resting mouse gets a pointer event too, only a mouse that really moved opens the card
    document.addEventListener("pointermove", e => { moved = moved || !!at && (e.screenX !== at[0] || e.screenY !== at[1]); at = [e.screenX, e.screenY]; }, true);
    function show(key) {
        clearTimeout(timer);
        if (shown === key) return;
        const from = shown ? shell.offsetHeight : 0;
        shell.querySelectorAll("[data-usage-panel]").forEach(p => p.classList.toggle("hidden", p.id !== "tooltip-sse_" + key));
        links.forEach(l => l.toggleAttribute("data-open", l.dataset.usageLink === key));
        card.classList.remove("invisible", "opacity-0");
        shown = key;
        // the card grows or shrinks to the new content instead of jumping
        shell.style.height = "";
        const to = shell.offsetHeight;
        if (from && from !== to) {
            shell.style.height = from + "px";
            shell.offsetHeight;
            shell.style.height = to + "px";
        }
    }
    function hide() {
        clearTimeout(timer);
        shown = "";
        card.classList.add("invisible", "opacity-0");
        links.forEach(l => l.removeAttribute("data-open"));
    }
    shell.addEventListener("transitionend", e => { if (e.target === shell) shell.style.height = ""; });
    links.forEach(link => {
        const key = link.dataset.usageLink;
        let touch = false, waiting;
        const point = e => {
            if (e.pointerType === "touch" || !moved || waiting || shown === key) return;
            clearTimeout(timer);
            waiting = timer = setTimeout(() => { waiting = 0; show(key); }, shown ? 40 : 100);
        };
        link.addEventListener("pointerenter", point);
        link.addEventListener("pointermove", point);
        link.addEventListener("pointerleave", () => { clearTimeout(waiting); waiting = 0; });;
        link.addEventListener("focus", () => { if (link.matches(":focus-visible")) show(key); });
        // on a phone the first tap opens the card, its links go on from there
        link.addEventListener("pointerdown", e => { touch = e.pointerType === "touch"; });
        link.addEventListener("click", e => { if (touch && shown !== key) { e.preventDefault(); show(key); } });
    });
    card.addEventListener("pointerenter", () => clearTimeout(timer));
    bar.addEventListener("pointerleave", e => { if (e.pointerType === "touch") return; clearTimeout(timer); timer = setTimeout(hide, 250); });
    bar.addEventListener("focusout", e => { if (!bar.contains(e.relatedTarget)) hide(); });
    bar.addEventListener("keydown", e => { if (e.key === "Escape") hide(); });
    document.addEventListener("pointerdown", e => { if (!bar.contains(e.target)) hide(); });
})();

if (Object.keys(cachedData).length) {
    try { updateSSEUI(cachedData); } catch (e) { cachedData = {}; localStorage.removeItem("sseData"); }
}

const resourceIntervals = { cpu: 15 * 1000, memory: 30 * 1000, load: 15 * 60 * 1000, disk: 5 * 60 * 1000 };
const resourceFetchedAt = {};

function fetchResource(resource) {
    if (document.hidden) return;
    resourceFetchedAt[resource] = Date.now();
    fetch(`/json/${resource}?cluster=all`)
        .then(res => res.json())
        .then(data => {
            updateSSEUI({[resource]: data});
            cachedData[resource] = data;
            window.dispatchEvent(new CustomEvent('op-usage', { detail: cachedData }));
            localStorage.setItem("sseData", JSON.stringify(cachedData));
        })
        .catch(err => console.error(`Error fetching ${resource}:`, err));
}

window.addEventListener("load", () => {
    for (const [resource, ms] of Object.entries(resourceIntervals)) {
        setInterval(() => fetchResource(resource), ms);
        fetchResource(resource);
    }
});

// background tabs skip the polls, so catch up on whatever went stale once the tab is active again
document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    for (const [resource, ms] of Object.entries(resourceIntervals)) {
        if (Date.now() - (resourceFetchedAt[resource] || 0) >= ms) fetchResource(resource);
    }
});
})();

// server flashes become toasts with their own category, errors stay until closed
document.addEventListener('DOMContentLoaded', () => {
    const box = document.getElementById('op-flashes');
    if (!box) return;
    if (typeof window.showToast !== 'function' || !document.getElementById('toast-container')) { box.hidden = false; return; }
    const tone = { danger: 'error', error: 'error', warning: 'warning', success: 'success' };
    box.querySelectorAll('[data-category]').forEach(el => {
        // showToast puts the message in as text, so the flash is never parsed as HTML
        window.showToast(el.textContent.trim(), tone[el.dataset.category] || 'info');
    });
    box.remove();
});

// keyboard shortcuts
document.addEventListener('alpine:init', () => {
  Alpine.data('openadminShortcuts', () => ({
    shortcuts: {},
    names: {},
    showHelp: false,
    mac: /Mac|iPhone|iPad/.test(navigator.platform),

    async init() {
      // Ctrl+K and the menu item work even without a shortcuts.json
      window.addEventListener('keydown', this.handleKeydown.bind(this));
      window.addEventListener('op-shortcuts', () => this.open());
      try {
        const res = await fetch('/shortcuts.json', { cache: 'no-store' });
        if (!res.ok) return;
        const data = await res.json();
        if (data && typeof data === 'object') this.shortcuts = data;
      } catch {}
    },

    // page names come from the search index, resellers can't read it so they keep the url
    async open() {
      this.showHelp = true;
      if (Object.keys(this.names).length) return;
      try {
        const res = await fetch('/search/pages');
        if (!res.ok) return;
        const names = {};
        for (const p of await res.json()) if (p && p.link) names[p.link.replace(/\/$/, '')] = p.name;
        this.names = names;
      } catch {}
    },

    get hasShortcuts() { return Object.keys(this.shortcuts).length > 0; },

    get groups() {
      const go = [], other = [];
      for (const [combo, url] of Object.entries(this.shortcuts)) {
        if (url === '/logout') { other.push({ combo, label: 'Log out' }); continue; }
        go.push({ combo, url, label: this.names[String(url).replace(/\/$/, '')] || url });
      }
      if (!this.shortcuts['?']) other.unshift({ combo: '?', label: 'Show keyboard shortcuts' });
      if (!this.shortcuts.f) other.unshift({ combo: 'f', label: 'Search' });
      other.unshift({ combo: 'ctrl+k', label: document.documentElement.classList.contains('op-bold') ? 'Search' : 'Show keyboard shortcuts' });
      other.push({ combo: 'escape', label: 'Close this dialog' });
      return go.length ? [{ title: 'Go to', rows: go }, { title: 'Other', rows: other }] : [{ title: 'Other', rows: other }];
    },

    keys(combo) {
      const map = this.mac
        ? { ctrl: '⌘', shift: '⇧', alt: '⌥', escape: 'Esc' }
        : { ctrl: 'Ctrl', shift: 'Shift', alt: 'Alt', escape: 'Esc' };
      return combo.split('+').map(k => map[k] || (k.length === 1 ? k.toUpperCase() : k.charAt(0).toUpperCase() + k.slice(1)));
    },

    handleKeydown(event) {
      // a ticked checkbox keeps the focus but nobody types in it
      if (event.target.matches?.('input:not([type=checkbox], [type=radio]), textarea, select') || event.target.isContentEditable) return;

      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        event.stopPropagation();
        this.open();
        return;
      }

      const combo = this.normalize(event);
      const target = this.shortcuts[combo];

      // ? is on another key with or without Shift on each keyboard
      if (event.key === '?' && !event.ctrlKey && !event.metaKey && !this.shortcuts['?'] && !target) {
        if (!this.showHelp && [...document.querySelectorAll('[aria-modal="true"], [role="alertdialog"]')].some(d => d.getClientRects().length)) return;
        event.preventDefault();
        if (this.showHelp) this.showHelp = false; else this.open();
        return;
      }

      if (!target && combo === 'f') {
        // not under an open dialog
        if ([...document.querySelectorAll('[aria-modal="true"], [role="alertdialog"]')].some(d => d.getClientRects().length)) return;
        event.preventDefault();
        window.dispatchEvent(new CustomEvent('op-search'));
        return;
      }
      if (!target) return;

      event.preventDefault();
      window.location.href = target;
    },

    normalize(event) {
      const keys = [];
      if (event.ctrlKey || event.metaKey) keys.push('ctrl');
      if (event.shiftKey) keys.push('shift');
      if (event.altKey) keys.push('alt');
      keys.push(event.key.toLowerCase());
      return keys.join('+');
    }
  }));
});

// sidebar toggle
function toggleSidebar(){const root=document.documentElement;const isOpen=root.classList.toggle('sidebar-open');if(window.innerWidth>=768){sessionStorage.setItem('sidebarOpen',isOpen);}}
// on phones the sidebar is an overlay, a tap outside it or Escape closes it, a click made by a script doesn't
document.addEventListener('click',e=>{if(e.isTrusted&&window.innerWidth<768&&document.documentElement.classList.contains('sidebar-open')&&!e.target.closest('#sidebar,#sidebar_toggle_button,[data-dock=menu]')){document.documentElement.classList.remove('sidebar-open');}});document.addEventListener('keydown',e=>{if(e.key==='Escape'&&window.innerWidth<768){document.documentElement.classList.remove('sidebar-open');}});window.addEventListener('resize',()=>{if(window.innerWidth<768){document.documentElement.classList.remove('sidebar-open');}});

// forms with data-warn-unsaved get the "unsaved changes" bar and a prompt before leaving
(function(){
    const UNSAVED_BTN='relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border px-3 py-2 text-center text-sm font-medium transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2 border-transparent ';
    let form=null,bar=null,row=null,rowSeen=false;
    // the bar steps aside while the form's own [data-save-row] is on screen
    const watch=new IntersectionObserver(all=>{rowSeen=all[all.length-1].isIntersecting;place();});
    const place=()=>{if(bar)bar.style.display=form&&!rowSeen?'':'none';};
    const ignored=t=>t.type==='search'||t.closest('[data-filter]')||(t.getAttribute('x-model')||'').includes('searchQuery');
    const show=f=>{
        form=f;
        if(!bar){
            bar=document.createElement('div');
            bar.setAttribute('role','status');
            bar.className='fixed right-4 bottom-4 z-40 flex items-center gap-3 rounded-md border border-gray-200 bg-white py-2 pr-2 pl-4 shadow-lg sm:right-6 sm:bottom-6 dark:border-gray-800 dark:bg-gray-950';
            bar.innerHTML='<span class="text-sm text-gray-500 dark:text-gray-500">You have unsaved changes.</span>'+
                '<button type="button" data-act="discard" class="'+UNSAVED_BTN+'bg-transparent text-gray-900 hover:bg-gray-100 dark:text-gray-50 dark:hover:bg-gray-800/80">Discard</button>'+
                '<button type="button" data-act="save" class="'+UNSAVED_BTN+'bg-black text-white shadow-xs hover:bg-gray-800 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60">Save changes</button>';
            bar.querySelector('[data-act=discard]').onclick=()=>{form=null;location.reload();};
            // [data-save] is a save button that validates first
            bar.querySelector('[data-act=save]').onclick=()=>{if(!form)return;const own=form.querySelector('[data-save]');if(own)own.click();else form.requestSubmit();};
            document.body.appendChild(bar);
        }
        const own=f.querySelector('[data-save-row]')||(f.id&&document.querySelector('[data-save-row="'+f.id+'"]'));
        if(own!==row){watch.disconnect();row=own;rowSeen=false;if(row)watch.observe(row);}
        place();
    };
    const clear=()=>{form=null;place();};
    window.opClearUnsaved=clear;
    const mark=e=>{const t=e.target;if(!t.closest)return;const f=t.form||t.closest('form');if(f&&f.matches('[data-warn-unsaved]')&&!ignored(t))show(f);};
    document.addEventListener('input',mark);
    document.addEventListener('change',mark);
    // for toggles that change state without an input event
    document.addEventListener('op-unsaved',mark);
    document.addEventListener('submit',e=>{if(!e.defaultPrevented)clear();});
    window.addEventListener('beforeunload',e=>{if(form){e.preventDefault();e.returnValue='';}});
})();

// theme picker in the user menu: light or dark
(function () {
    const group = document.getElementById('theme-modes');
    if (!group) return;
    const root = document.documentElement;
    const sidebar = document.getElementById('sidebar');
    const btns = Array.from(group.querySelectorAll('[data-theme]'));
    const current = () => root.classList.contains('dark') ? 'dark' : 'light';
    const sync = () => {
        const mode = current();
        btns.forEach(b => {
            const on = b.dataset.theme === mode;
            b.setAttribute('aria-checked', String(on));
            b.tabIndex = on ? 0 : -1;
        });
    };
    // transitions pause for a frame so colors don't animate on the flip
    const set = mode => {
        const pause = document.createElement('style');
        pause.textContent = '*,*::before,*::after{transition:none!important}';
        document.head.appendChild(pause);
        root.classList.toggle('dark', mode === 'dark');
        if (sidebar) sidebar.classList.toggle('dark', root.classList.contains('op-bold'));
        localStorage.setItem('color-theme', mode);
        sync();
        window.getComputedStyle(pause).opacity;
        requestAnimationFrame(() => pause.remove());
    };
    btns.forEach(b => b.addEventListener('click', () => set(b.dataset.theme)));
    // arrow keys move between the two like any radio group
    group.addEventListener('keydown', e => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const next = btns[(btns.findIndex(b => b.dataset.theme === current()) + step + btns.length) % btns.length];
        set(next.dataset.theme);
        next.focus();
    });
    sync();
})();

// tooltips and dismiss buttons for pages that don't load flowbite
document.addEventListener('DOMContentLoaded',function(){if(typeof window.initTooltips==='function')return;function place(t,tip,p){var r=t.getBoundingClientRect(),w=tip.offsetWidth,h=tip.offsetHeight,x,y;if(p==='left'){x=r.left-w-8;y=r.top+(r.height-h)/2}else if(p==='right'){x=r.right+8;y=r.top+(r.height-h)/2}else if(p==='bottom'){x=r.left+(r.width-w)/2;y=r.bottom+8}else{x=r.left+(r.width-w)/2;y=r.top-h-8}x=Math.max(8,Math.min(x,innerWidth-w-8));y=Math.max(8,y);tip.style.position='fixed';tip.style.left=x+'px';tip.style.top=y+'px'}document.querySelectorAll('[data-tooltip-target]').forEach(function(t){var tip=document.getElementById(t.getAttribute('data-tooltip-target'));if(!tip)return;tip.style.position='fixed';tip.style.left='0';tip.style.top='0';var timer;function show(){clearTimeout(timer);tip.style.visibility='visible';tip.style.opacity='1';tip.style.pointerEvents='none';place(t,tip,t.getAttribute('data-tooltip-placement')||'top')}function later(){clearTimeout(timer);timer=setTimeout(show,200)}function hide(){clearTimeout(timer);tip.style.visibility='hidden';tip.style.opacity='0'}t.addEventListener('mouseenter',later);t.addEventListener('focus',show);t.addEventListener('mouseleave',hide);t.addEventListener('blur',hide);t.addEventListener('keydown',function(e){if(e.key==='Escape')hide()})});document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-dismiss-target]');if(!b)return;var sel=b.getAttribute('data-dismiss-target'),el=b.closest(sel)||document.querySelector(sel);if(el){el.style.transition='opacity .15s';el.style.opacity='0';setTimeout(function(){el.style.display='none'},300)}})});

// product tour, driver.js only loads when the tour starts
(function(){var loading=null;function css(h){var l=document.createElement('link');l.rel='stylesheet';l.href=h;document.head.appendChild(l);}function js(src){return new Promise(function(ok,fail){var s=document.createElement('script');s.src=src;s.onload=ok;s.onerror=fail;document.head.appendChild(s);});}function load(){if(!loading){css('/static/dist/css/driverjs131.min.css');loading=js('/static/dist/js/driverjs131.min.js').then(function(){return js('/static/dist/js/tour-steps.js');}).then(function(){return js('/static/dist/js/tour.js');});}return loading;}window.OPTour={start:function(f){load().then(function(){window.OPTour.start(f);});},markComplete:function(){var t=document.querySelector('meta[name="csrf-token"]');fetch('/api/tour/complete',{method:'POST',headers:t?{'X-CSRFToken':t.content}:{}}).catch(function(){});}};if(localStorage.getItem('op_tour_active')==='1')load();else if(location.pathname==='/dashboard'&&/[?&]tour=1/.test(location.search)){history.replaceState(null,'','/dashboard');window.OPTour.start();}})();

// branded stand-in for window.confirm, resolves true or false, or 'alt' for the extra button from opts.alt
window.opConfirm = function (message, opts) {
    opts = opts || {};
    let text = String(message || '').trim(), title = opts.title;
    const verb = (text.match(/^(delete|remove|kill|disable|clear|leave|detach|stop|reset|drop|terminate|restart|cancel)\b/i) || [])[1];
    const danger = opts.danger !== undefined ? opts.danger : !!verb;
    const okLabel = opts.ok || (verb ? verb.charAt(0).toUpperCase() + verb.slice(1).toLowerCase() : 'Continue');
    // the question itself is the title, what it does is the text under it
    const asked = !title && document.documentElement.classList.contains('op-bold') && text.match(/^([^?]{4,120}\?)\s*([\s\S]*)$/);
    if (asked) { title = asked[1]; text = asked[2]; }
    const btn = 'relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border px-3 py-2 text-center text-sm font-medium shadow-xs transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2';
    const okClass = danger
        ? 'border-transparent bg-red-600 text-white hover:bg-red-700 dark:bg-red-700 dark:hover:bg-red-600'
        : 'border-transparent bg-black text-white hover:bg-gray-800 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60';
    const icon = danger
        ? '<span class="flex size-10 shrink-0 items-center justify-center rounded-full bg-red-50 text-red-600 dark:bg-red-500/10 dark:text-red-500"><svg xmlns="http://www.w3.org/2000/svg" class="remixicon size-5" aria-hidden="true" viewBox="0 0 24 24" fill="currentColor"><path d="M12.8659 3.00017L22.3922 19.5002C22.6684 19.9785 22.5045 20.5901 22.0262 20.8662C21.8742 20.954 21.7017 21.0002 21.5262 21.0002H2.47363C1.92135 21.0002 1.47363 20.5525 1.47363 20.0002C1.47363 19.8246 1.51984 19.6522 1.60761 19.5002L11.1339 3.00017C11.41 2.52187 12.0216 2.358 12.4999 2.63414C12.6519 2.72191 12.7782 2.84815 12.8659 3.00017ZM4.20568 19.0002H19.7941L11.9999 5.50017L4.20568 19.0002ZM10.9999 16.0002H12.9999V18.0002H10.9999V16.0002ZM10.9999 9.00017H12.9999V14.0002H10.9999V9.00017Z"/></svg></span>'
        : '';
    return new Promise(function (resolve) {
        const prev = document.activeElement;
        const wrap = document.createElement('div');
        wrap.className = 'fixed inset-0 z-[60] flex items-center justify-center bg-black/30 p-4';
        wrap.setAttribute('role', danger ? 'alertdialog' : 'dialog');
        wrap.setAttribute('aria-modal', 'true');
        wrap.setAttribute('data-op-confirm', '');
        wrap.setAttribute('aria-labelledby', 'op-confirm-title');
        wrap.setAttribute('aria-describedby', 'op-confirm-text');
        wrap.innerHTML =
            '<div class="w-full max-w-lg rounded-md border border-gray-200 bg-white shadow-lg dark:border-gray-900 dark:bg-raised">' +
            '<div class="flex gap-4 px-6 pt-6">' + icon + '<div class="min-w-0">' +
            '<h2 id="op-confirm-title" class="text-base font-semibold text-gray-900 dark:text-gray-50"></h2>' +
            '<p id="op-confirm-text" class="mt-1 text-sm break-words text-gray-500 dark:text-gray-500"></p>' +
            (opts.confirmText ? '<label for="op-confirm-input" class="mt-4 block text-sm text-gray-900 dark:text-gray-50">Type <b class="font-semibold" data-name></b> to confirm</label>' +
                '<input id="op-confirm-input" type="text" autocomplete="off" spellcheck="false" class="mt-2 block rounded-md border border-gray-300 bg-white text-gray-900 shadow-xs outline-hidden transition placeholder:text-gray-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-200 disabled:border-gray-300 disabled:bg-gray-100 disabled:text-gray-400 aria-[invalid=true]:border-red-500 aria-[invalid=true]:ring-2 aria-[invalid=true]:ring-red-200 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:placeholder:text-gray-500 dark:focus:border-blue-700 dark:focus:ring-blue-700/30 dark:disabled:border-gray-700 dark:disabled:bg-gray-800 dark:disabled:text-gray-500 dark:aria-[invalid=true]:border-red-700 dark:aria-[invalid=true]:ring-red-700/30 w-full appearance-none px-2.5 py-2 text-sm">' : '') +
            '</div></div>' +
            '<div class="mt-6 flex flex-col-reverse gap-2 border-t border-gray-200 px-6 py-4 sm:flex-row sm:justify-end dark:border-gray-900">' +
            '<button type="button" data-act="cancel" class="' + btn + ' border-gray-300 bg-white text-gray-900 hover:bg-gray-50 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60">Cancel</button>' +
            (opts.alt ? '<button type="button" data-act="alt" class="' + btn + ' border-gray-300 bg-white text-gray-900 hover:bg-gray-50 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60"></button>' : '') +
            '<button type="button" data-act="ok" class="' + btn + ' ' + okClass + '"></button></div></div>';
        wrap.querySelector('#op-confirm-title').textContent = title || (danger ? 'Are you sure?' : 'Please confirm');
        wrap.querySelector('#op-confirm-text').textContent = text;
        wrap.querySelector('#op-confirm-text').hidden = !text;
        // opts.extra is an element shown under the text
        if (opts.extra) wrap.querySelector('#op-confirm-text').after(opts.extra);
        const ok = wrap.querySelector('[data-act=ok]');
        const cancel = wrap.querySelector('[data-act=cancel]');
        ok.textContent = okLabel;
        const alt = wrap.querySelector('[data-act=alt]');
        if (alt) {
            alt.textContent = opts.alt;
            alt.addEventListener('click', function () { close('alt'); });
        }
        // type-to-confirm keeps the button disabled until the name matches
        const typed = wrap.querySelector('#op-confirm-input');
        if (typed) {
            wrap.querySelector('[data-name]').textContent = opts.confirmText;
            ok.disabled = true;
            ok.classList.add('disabled:opacity-50', 'disabled:pointer-events-none');
            typed.addEventListener('input', function () { ok.disabled = typed.value.trim() !== String(opts.confirmText); });
        }
        function close(result) {
            document.removeEventListener('keydown', onKey, true);
            wrap.remove();
            if (prev && prev.focus) prev.focus();
            resolve(result);
        }
        function onKey(e) {
            if (e.key === 'Escape') { e.preventDefault(); close(false); }
            if (e.key === 'Tab') {
                e.preventDefault();
                const links = opts.extra ? Array.from(opts.extra.querySelectorAll('a')) : [];
                const stops = links.concat([typed, cancel, alt, ok]).filter(function (el) { return el && !el.disabled; });
                const at = stops.indexOf(document.activeElement);
                stops[(at + (e.shiftKey ? stops.length - 1 : 1)) % stops.length].focus();
            }
        }
        ok.addEventListener('click', function () { if (!ok.disabled) close(true); });
        cancel.addEventListener('click', function () { close(false); });
        wrap.addEventListener('mousedown', function (e) { if (e.target === wrap) close(false); });
        document.addEventListener('keydown', onKey, true);
        document.body.appendChild(wrap);
        (typed || (danger ? cancel : ok)).focus();
    });
};

// data-confirm on a form or its submit button asks before the form goes out
document.addEventListener('submit', function (e) {
    const form = e.target;
    const sub = e.submitter;
    const msg = (sub && sub.getAttribute('data-confirm')) || form.getAttribute('data-confirm');
    if (!msg) return;
    if (form.__opConfirmed) { form.__opConfirmed = false; return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    // data-confirm-text="name" adds a type-the-name step for deletes that can't be undone
    const name = (sub && sub.getAttribute('data-confirm-text')) || form.getAttribute('data-confirm-text');
    window.opConfirm(msg, name ? { confirmText: name } : undefined).then(function (yes) {
        if (!yes) return;
        form.__opConfirmed = true;
        if (form.requestSubmit) form.requestSubmit(sub || undefined); else form.submit();
    });
}, true);

// data-dropdown-toggle menus without flowbite: click opens the target under its button, outside click or Esc closes it
(function () {
    let open = null;
    function close() {
        if (!open) return;
        open.menu.classList.add('hidden');
        open.btn.setAttribute('aria-expanded', 'false');
        open = null;
    }
    function place(btn, menu) {
        // out of the row first, else it pushes the button down and the menu opens too low
        menu.style.position = 'fixed';
        const r = btn.getBoundingClientRect();
        menu.style.zIndex = '50';
        menu.style.margin = '0';
        // full height when it fits, otherwise capped to the bigger side of the button and scrolled
        menu.style.maxHeight = '';
        const below = innerHeight - r.bottom - 12, above = r.top - 12;
        let h = menu.offsetHeight;
        if (h > below && h > above) {
            h = Math.max(below, above);
            menu.style.maxHeight = h + 'px';
            menu.style.overflowY = 'auto';
        }
        const w = menu.offsetWidth;
        let left = r.left;
        if (left + w > innerWidth - 8) left = Math.max(8, r.right - w);
        let top = r.bottom + 4;
        if (h > below && above > below) top = r.top - h - 4;
        menu.style.left = left + 'px';
        menu.style.top = top + 'px';
    }
    document.querySelectorAll('[data-dropdown-toggle]').forEach(function (btn) {
        btn.setAttribute('aria-haspopup', 'true');
        btn.setAttribute('aria-expanded', 'false');
    });
    document.addEventListener('click', function (e) {
        const btn = e.target.closest('[data-dropdown-toggle]');
        if (btn) {
            const menu = document.getElementById(btn.getAttribute('data-dropdown-toggle'));
            if (!menu) return;
            e.preventDefault();
            const same = open && open.menu === menu;
            close();
            if (same) return;
            menu.classList.remove('hidden');
            place(btn, menu);
            btn.setAttribute('aria-expanded', 'true');
            open = { btn: btn, menu: menu, at: Date.now() };
            return;
        }
        if (open && !open.menu.contains(e.target)) close();
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && open) { const b = open.btn; close(); b.focus(); } });
    window.addEventListener('resize', close);
    // the page can still move a little from before the click, that doesn't close what was just opened
    window.addEventListener('scroll', function (e) { if (open && Date.now() - open.at > 250 && !open.menu.contains(e.target)) close(); }, true);
})();

// the magnifier of a search field is a spinner while typing and until its results or page load
(function () {
    function on(input) { input._searches = (input._searches || 0) + 1; input.toggleAttribute('data-searching', true); }
    function off(input) { if (--input._searches < 1) { input._searches = 0; input.removeAttribute('data-searching'); } }
    window.opSearching = function (input, result) { on(input); Promise.resolve(result).catch(function () {}).then(function () { off(input); }); };
    document.addEventListener('input', function (e) {
        const input = e.target;
        if (input.type !== 'search') return;
        if (input._typing) { clearTimeout(input._typing); } else { on(input); }
        input._typing = setTimeout(function () { input._typing = null; off(input); }, 450);
    }, true);
    document.addEventListener('submit', function (e) { if (!e.defaultPrevented) e.target.querySelectorAll('input[type="search"]').forEach(on); });
    // coming back with the back button would still show it
    window.addEventListener('pageshow', function (e) { if (e.persisted) document.querySelectorAll('input[data-searching]').forEach(function (i) { i._searches = 0; i.removeAttribute('data-searching'); }); });
})();

// data-copy puts its text on the clipboard, over plain http there is no clipboard so the text is picked from a field
document.addEventListener('click', async e => {
    const b = e.target.closest('[data-copy]');
    if (!b) return;
    e.preventDefault();
    let ok = true;
    try { await navigator.clipboard.writeText(b.dataset.copy); } catch {
        const t = document.createElement('textarea');
        t.value = b.dataset.copy; t.style.cssText = 'position:fixed;opacity:0';
        document.body.append(t); t.select(); ok = document.execCommand('copy'); t.remove(); b.focus();
    }
    if (!ok) return;
    b.classList.add('is-done');
    clearTimeout(b._copied);
    b._copied = setTimeout(() => b.classList.remove('is-done'), 1600);
});
