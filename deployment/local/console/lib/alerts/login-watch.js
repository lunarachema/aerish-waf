'use strict';
// Many wrong passwords in ten minutes, from one address or from many together.
// People sometimes type their password as the user name, so only names that exist here
// are ever repeated in a message.
const WINDOW = 10 * 60 * 1000;
const MAX_ADDRESSES = 5000;
const EVERYBODY = 5; // times the limit, for all addresses together

// deps: { notify, limit(), isUser(name) }. Returns fn({ ip, user }).
function createLoginWatcher({ notify, limit, isUser }) {
  const table = new Map(); // address, '' = all together -> { times, users }
  function count(address, user, now) {
    if (!table.has(address)) {
      if (table.size >= MAX_ADDRESSES) for (const [k, v] of table) if (now - v.times[v.times.length - 1] > WINDOW) table.delete(k);
      if (table.size >= MAX_ADDRESSES && address) return null;
      table.set(address, { times: [], users: new Set() });
    }
    const e = table.get(address);
    e.times = e.times.filter((t) => now - t < WINDOW).slice(-10000); e.times.push(now);
    if (user && isUser(user)) e.users.add(user);
    return e;
  }
  return ({ ip, user }, now = Date.now()) => {
    const one = count(ip || 'unknown', user, now); const all = count('', user, now); const max = limit();
    const tell = (e, address) => { notify('login_failures', { address, count: e.times.length, users: [...e.users].slice(0, 10).join(', ') }, { now }); e.times = [now]; e.users.clear(); };
    if (one && one.times.length >= max) tell(one, ip);
    else if (all.times.length >= max * EVERYBODY) tell(all, '');
  };
}
module.exports = { createLoginWatcher };
