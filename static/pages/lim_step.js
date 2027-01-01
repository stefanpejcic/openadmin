// a limit goes up and down in steps that fit its size
function limStep(value, way) {
    const v = Number(value) || 0, size = way < 0 ? v - .001 : v, step = size < .5 ? .1 : size < 2 ? .25 : size < 8 ? .5 : 1;
    const next = way > 0 ? Math.floor(v / step + 1.0001) * step : Math.ceil(v / step - 1.0001) * step;
    // one step down never takes the limit off, that has its own button
    return String(Math.round((next > 0 ? next : v || .1) * 1000) / 1000);
}
