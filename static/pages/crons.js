// says in words when each job runs and marks fields cron wouldn't accept
(function () {
const FIELDS = [
    { name: 'Minute', min: 0, max: 59 },
    { name: 'Hour', min: 0, max: 23 },
    { name: 'Day', min: 1, max: 31 },
    { name: 'Month', min: 1, max: 12, names: ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'] },
    { name: 'Weekday', min: 0, max: 6, names: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] },
];
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MONTH_DAYS = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

// every value a field stands for, null when it isn't valid
function expand(text, field) {
    const out = new Set();
    const num = t => {
        const named = field.names ? field.names.indexOf(t.toLowerCase()) : -1;
        const n = named >= 0 ? named + field.min : /^\d+$/.test(t) ? Number(t) : NaN;
        return n >= field.min && n <= field.max ? n : NaN;
    };
    for (const part of text.split(',')) {
        const m = part.match(/^(\*|\w+)(?:-(\w+))?(?:\/(\d+))?$/);
        if (!m || (m[1] === '*' && m[2])) return null;
        const step = m[3] === undefined ? 1 : Number(m[3]);
        const from = m[1] === '*' ? field.min : num(m[1]);
        const to = m[1] === '*' ? field.max : m[2] !== undefined ? num(m[2]) : m[3] !== undefined ? field.max : from;
        if (!step || isNaN(from) || isNaN(to) || from > to) return null;
        for (let n = from; n <= to; n += step) out.add(n);
    }
    return [...out].sort((a, b) => a - b);
}

const pad = n => String(n).padStart(2, '0');
const list = a => a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1];
const stepOf = t => (t.match(/^\*\/(\d+)$/) || [])[1];

function describe(parts) {
    const [mins, hours, days, months, week] = parts.map((p, i) => expand(p, FIELDS[i]));
    if (!mins || !hours || !days || !months || !week) return null;
    const [m, h, d, mo, w] = parts;
    const weekdays = [...new Set(week.map(n => n % 7))];
    const anyDay = d === '*', anyWeekday = w === '*';
    if (anyWeekday && !months.some(n => days[0] <= MONTH_DAYS[n - 1])) return 'Disabled, there is no such date';

    let day = '';
    if (!anyWeekday) day = weekdays.length === 7 ? '' : weekdays.join() === '1,2,3,4,5' ? 'Monday to Friday' : list(weekdays.map(n => DAYS[n]));
    if (!anyDay && stepOf(d) !== '1') {
        const n = stepOf(d) ? `every ${stepOf(d)} days` : `day ${list(days)} of the month`;
        day = day ? `${day} or ${n}` : n;
    }
    const inMonths = months.length === 12 ? '' : ' in ' + list(months.map(n => MONTHS[n - 1]));

    let time;
    if (mins.length === 1 && hours.length <= 4) {
        const at = 'at ' + list(hours.map(n => `${pad(n)}:${pad(mins[0])}`));
        if (!day) return `Every day ${at}${inMonths}`;
        const first = day[0].toUpperCase() + day.slice(1);
        return (day.startsWith('every') ? first : day.startsWith('day') ? 'On ' + day : 'Every ' + day).replace('Every Monday to Friday', 'Monday to Friday') + ` ${at}${inMonths}`;
    }
    if (mins.length === 1) {
        const past = mins[0] ? `, ${mins[0]} min past the hour` : '';
        time = h === '*' ? 'Every hour' + past : stepOf(h) ? `Every ${stepOf(h)} hours` + past : hours.length === hours[hours.length - 1] - hours[0] + 1 ? `Every hour from ${pad(hours[0])}:${pad(mins[0])} to ${pad(hours[hours.length - 1])}:${pad(mins[0])}` : `At minute ${mins[0]}, ${hours.length} times a day`;
    } else {
        time = mins.length === 60 ? 'Every minute' : stepOf(m) ? `Every ${stepOf(m)} minutes` : `At minute ${list(mins)}`;
        if (hours.length !== 24) time += hours.length === hours[hours.length - 1] - hours[0] + 1 ? ` from ${pad(hours[0])}:00 to ${pad(hours[hours.length - 1])}:59` : ` in hours ${list(hours.map(pad))}`;
    }
    return time + (day ? ', ' + day : '') + inMonths;
}

if (typeof module !== 'undefined') { module.exports = { describe }; return; }

document.querySelectorAll('#crons_table tbody tr[id]').forEach(row => {
    const inputs = [...row.querySelectorAll('[data-cron]')], text = row.querySelector('[data-cron-text]');
    if (inputs.length !== 5) return;
    const update = () => {
        const parts = inputs.map(i => i.value.trim());
        inputs.forEach((input, i) => {
            const bad = !expand(parts[i], FIELDS[i]);
            input.toggleAttribute('aria-invalid', bad);
            if (bad) input.setAttribute('aria-invalid', 'true');
            // what isn't limited steps back
            input.classList.toggle('text-gray-400', !bad && parts[i] === '*');
            input.classList.toggle('dark:text-gray-600', !bad && parts[i] === '*');
        });
        const wrong = FIELDS.filter((f, i) => !expand(parts[i], f));
        const on = inputs.indexOf(document.activeElement);
        text.textContent = !wrong.length && on >= 0 ? `${inputs[on].title.split(',')[0]}: ${FIELDS[on].min}-${FIELDS[on].max}, * for every, */5 for every 5th` : wrong.length ? `${wrong[0].name} must be ${wrong[0].min}-${wrong[0].max}, * or */5` : describe(parts);
        text.title = text.textContent;
        text.classList.toggle('text-gray-500', !wrong.length);
        text.classList.toggle('text-red-600', !!wrong.length);
        text.classList.toggle('dark:text-red-500', !!wrong.length);
    };
    inputs.forEach(i => { i.addEventListener('input', update); i.addEventListener('focus', () => { i.select(); update(); }); i.addEventListener('blur', () => setTimeout(update)); });
    update();
});
})();
