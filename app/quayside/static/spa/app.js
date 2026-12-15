// Quayside Ops: a small single-page app that talks to api.<domain> with bearer tokens.
(function () {
  const API = location.protocol + '//' + location.host.replace(/^app\./, 'api.');
  const view = document.getElementById('view');
  const store = {
    get access() { return sessionStorage.getItem('qs_access_token'); },
    get refresh() { return sessionStorage.getItem('qs_refresh_token'); },
    save(t) { sessionStorage.setItem('qs_access_token', t.access_token); sessionStorage.setItem('qs_refresh_token', t.refresh_token); },
    clear() { sessionStorage.removeItem('qs_access_token'); sessionStorage.removeItem('qs_refresh_token'); sessionStorage.removeItem('qs_me'); }
  };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const money = (p) => '£' + (p / 100).toLocaleString('en-GB', { minimumFractionDigits: 2 });

  async function refreshTokens() {
    if (!store.refresh) return false;
    const r = await fetch(API + '/v1/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: store.refresh }) });
    if (!r.ok) return false;
    store.save(await r.json());
    return true;
  }

  async function api(path, opts = {}, retried = false) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (store.access) headers.Authorization = 'Bearer ' + store.access;
    const r = await fetch(API + path, Object.assign({}, opts, { headers }));
    if (r.status === 401 && !retried) {
      if (await refreshTokens()) return api(path, opts, true);
      store.clear(); go('/login'); throw new Error('signed out');
    }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(data.message || data.error || ('HTTP ' + r.status)), { data, status: r.status });
    return data;
  }

  function go(path) { history.pushState({}, '', path); render(); }
  window.addEventListener('popstate', render);
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-link]');
    if (a) { e.preventDefault(); go(a.getAttribute('href')); }
  });

  async function chrome() {
    const signedIn = !!store.access;
    document.getElementById('nav').hidden = !signedIn;
    const who = document.getElementById('who');
    if (!signedIn) { who.textContent = ''; return null; }
    let me = JSON.parse(sessionStorage.getItem('qs_me') || 'null');
    if (!me) { me = await api('/v1/me'); sessionStorage.setItem('qs_me', JSON.stringify(me)); }
    document.getElementById('nav-admin').hidden = me.role !== 'admin';
    who.innerHTML = esc(me.name) + ' · <a id="signout">Sign out</a>';
    document.getElementById('signout').onclick = () => { store.clear(); go('/login'); };
    return me;
  }

  // ---- views ----
  function loginView(msg) {
    view.innerHTML = `<div class="card narrow"><h1>Sign in to Quayside Ops</h1>
      <form id="login-form"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" required autofocus>
      <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit" id="sign-in">Sign in</button></form><div id="msg">${msg ? '<div class="error">' + esc(msg) + '</div>' : ''}</div></div>`;
    document.getElementById('login-form').onsubmit = async (e) => {
      e.preventDefault();
      const r = await fetch(API + '/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: e.target.email.value, password: e.target.password.value }) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) { document.getElementById('msg').innerHTML = '<div class="error">' + esc(data.message || 'Sign-in failed') + '</div>'; return; }
      mfaView(data.mfa_token);
    };
  }

  function mfaView(mfaToken, msg) {
    view.innerHTML = `<div class="card narrow"><h1>Enter your code</h1><p class="muted">Open your authenticator app and enter the 6-digit code.</p>
      <form id="mfa-form"><label for="code">Code</label><input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus>
      <button type="submit" id="verify">Verify</button></form><div id="msg">${msg ? '<div class="error">' + esc(msg) + '</div>' : ''}</div></div>`;
    document.getElementById('mfa-form').onsubmit = async (e) => {
      e.preventDefault();
      const r = await fetch(API + '/v1/auth/mfa', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mfa_token: mfaToken, code: e.target.code.value }) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) { if (data.error === 'mfa_session_expired') return loginView(data.message); return mfaView(mfaToken, data.message || 'That code did not work'); }
      store.save(data); go('/invoices');
    };
  }

  async function invoicesView() {
    const { invoices } = await api('/v1/invoices');
    view.innerHTML = `<div class="card"><h1>Invoices</h1><table><tr><th>Number</th><th>Customer</th><th>Amount</th><th>Status</th><th>Due</th></tr>
      ${invoices.map((i) => `<tr><td><a href="/invoices/${i.id}" data-link>${esc(i.number)}</a></td><td>${esc(i.customer)}</td><td>${money(i.amount_pence)}</td><td><span class="pill">${esc(i.status)}</span></td><td>${esc(i.due_date)}</td></tr>`).join('')}
      </table></div>`;
  }

  async function invoiceView(id) {
    try {
      const i = await api('/v1/invoices/' + encodeURIComponent(id));
      view.innerHTML = `<div class="card"><p><a href="/invoices" data-link>&larr; All invoices</a></p><h1>Invoice ${esc(i.number)}</h1>
        <table><tr><th>Customer</th><td>${esc(i.customer)}</td></tr><tr><th>Amount</th><td>${money(i.amount_pence)}</td></tr>
        <tr><th>Status</th><td>${esc(i.status)}</td></tr><tr><th>Due</th><td>${esc(i.due_date)}</td></tr><tr><th>Notes</th><td>${esc(i.notes)}</td></tr></table></div>`;
    } catch (e) { view.innerHTML = `<div class="card"><h1>Not found</h1><p class="muted">${esc(e.message)}</p></div>`; }
  }

  async function teamView() {
    const { members } = await api('/v1/team');
    view.innerHTML = `<div class="card"><h1>Team</h1><table><tr><th>Name</th><th>Email</th><th>Role</th><th>Title</th></tr>
      ${members.map((m) => `<tr><td><a href="/team/${m.id}" data-link>${esc(m.name)}</a></td><td>${esc(m.email)}</td><td>${esc(m.role)}</td><td>${esc(m.job_title)}</td></tr>`).join('')}
      </table></div>`;
  }

  async function memberView(id) {
    const m = await api('/v1/users/' + encodeURIComponent(id));
    view.innerHTML = `<div class="card"><p><a href="/team" data-link>&larr; Team</a></p><h1>${esc(m.name)}</h1>
      <p>${esc(m.job_title)} · ${esc(m.email)} · <span class="pill">${esc(m.role)}</span></p></div>`;
  }

  async function profileView(notice) {
    const me = await api('/v1/me');
    view.innerHTML = `<div class="card"><h1>Your profile</h1>${notice ? '<div class="notice">' + esc(notice) + '</div>' : ''}
      <form id="profile-form" style="max-width:420px"><label for="name">Name</label><input id="name" name="name" value="${esc(me.name)}">
      <label for="job_title">Job title</label><input id="job_title" name="job_title" value="${esc(me.job_title)}">
      <button type="submit">Save</button></form></div>`;
    document.getElementById('profile-form').onsubmit = async (e) => {
      e.preventDefault();
      const updated = await api('/v1/me', { method: 'PATCH', body: JSON.stringify({ name: e.target.name.value, job_title: e.target.job_title.value }) });
      sessionStorage.setItem('qs_me', JSON.stringify(updated));
      await chrome(); profileView('Saved.');
    };
  }

  async function adminView() {
    try {
      const { events } = await api('/v1/admin/audit');
      view.innerHTML = `<div class="card"><h1>Audit log</h1><table><tr><th>When</th><th>Who</th><th>What</th></tr>
        ${events.map((ev) => `<tr><td>${new Date(ev.created * 1000).toLocaleString()}</td><td>${esc(ev.actor)}</td><td>${esc(ev.action)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No events yet.</td></tr>'}
        </table></div>`;
    } catch (e) { view.innerHTML = `<div class="card"><h1>Audit log</h1><div class="error">${esc(e.message)}</div></div>`; }
  }

  async function render() {
    const path = location.pathname;
    if (!store.access) { await chrome(); return loginView(); }
    try {
      await chrome();
      if (path === '/' || path === '/login') return go('/invoices');
      let m;
      if (path === '/invoices') return invoicesView();
      if ((m = path.match(/^\/invoices\/(\d+)$/))) return invoiceView(m[1]);
      if (path === '/team') return teamView();
      if ((m = path.match(/^\/team\/(\d+)$/))) return memberView(m[1]);
      if (path === '/profile') return profileView();
      if (path === '/admin') return adminView();
      view.innerHTML = '<div class="card"><h1>Page not found</h1></div>';
    } catch (e) { if (e.message !== 'signed out') view.innerHTML = `<div class="card"><div class="error">${esc(e.message)}</div></div>`; }
  }
  render();
})();
