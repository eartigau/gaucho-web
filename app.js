/* GAUCHO's page: the password, the list of the objects, one object.
   Every data file is gzipped then encrypted (AES-GCM, key from the password
   by PBKDF2-SHA256: data/salt.json); nothing is readable without it. */
'use strict';

const $ = (id) => document.getElementById(id);
const COLOURS = ['#62c2ff', '#6ce2ad', '#ffb454', '#ff7a90', '#b48cff', '#f5e663',
  '#4fd1c5', '#f78fb3', '#a3e635', '#fda4af', '#93c5fd', '#fcd34d'];
const KEY_STORE = 'gaucho_key_v1';
let KEY = null;
let INDEX = null;
// the notes of the targets, as published (notes.bin, pipeline/notes.py):
//   {objects: {OBJ: {notes, instruments}}, names: {login: name}}
let NOTES = { objects: {}, names: {} };
// who writes notes: a GitHub token of someone of the private repository,
//   kept in this browser only
// what the team says of a target (the user, 2026-12-15): several at once, each
//   change signed and with a comment (notes/<OBJ>/status.json); "to be
//   reviewed" until anything is said
const STATUSES = [
  ['review', '⏳', 'To be reviewed'],
  ['clean', '✨', 'Clean but no signal'],
  ['tentative', '🔭', 'Tentative signal, requires follow-up'],
  ['dropped', '⛔', 'Dropped for RV, problematic'],
  ['tantalizing', '👀', 'Tantalizing astrometry'],
  ['candidate', '🎯', 'Astrometric candidate'],
];
const STATUS_OF = Object.fromEntries(STATUSES.map(([key, icon, label]) => [key, { icon, label }]));
// a target's status: {now: keys, history, said: whether anyone said one}
function statusOf(name) {
  const got = ((NOTES.objects || {})[name] || {}).status;
  return got && got.history && got.history.length ? { now: got.now, history: got.history, said: true } : { now: ['review'], history: [], said: false };
}
// the icons of some statuses, their names in the title
function statusIcons(keys, extra = '') {
  const known = keys.filter((k) => STATUS_OF[k]);
  return el('span', { class: 'status-icons', title: known.map((k) => `${STATUS_OF[k].icon} ${STATUS_OF[k].label}`).join('\n') + extra },
    known.map((k) => STATUS_OF[k].icon).join(''));
}
const GH_STORE = 'gaucho_github_v1';
const GH_REPO = 'eartigau/gaucho';
let GH = null;
const CACHE = {};

// ── the key ───────────────────────────────────────────────────────────────
async function saltInfo() {
  const answer = await fetch('data/salt.json', { cache: 'no-cache' });
  return answer.json();
}

async function keyFromPassword(password) {
  const info = await saltInfo();
  const salt = Uint8Array.from(atob(info.salt), (c) => c.charCodeAt(0));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password),
    'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: info.rounds, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
}

async function remember(key) {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  localStorage.setItem(KEY_STORE, btoa(String.fromCharCode(...raw)));
}

async function remembered() {
  const said = localStorage.getItem(KEY_STORE);
  if (!said) return null;
  const raw = Uint8Array.from(atob(said), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['decrypt']);
}

// the name a data file has on the site: HMAC-SHA256 of its own name
//   (GJ1061.bin...) with the key, 32 hexadecimal characters (website.opaque):
//   the public repository shows no target's name
const NAMES = new Map();
async function opaque(name, key = KEY) {
  if (!NAMES.has(key)) {
    const raw = await crypto.subtle.exportKey('raw', key);
    NAMES.set(key, { mac: await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), done: new Map() });
  }
  const box = NAMES.get(key);
  if (!box.done.has(name)) {
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', box.mac, new TextEncoder().encode(name)));
    box.done.set(name, Array.from(mac.slice(0, 16), (b) => b.toString(16).padStart(2, '0')).join('') + '.bin');
  }
  return box.done.get(name);
}

async function decrypt(path, key = KEY) {
  if (path.startsWith('data/') && path !== 'data/salt.json') path = 'data/' + await opaque(decodeURIComponent(path.slice(5)), key);
  const answer = await fetch(path, { cache: 'no-cache' });
  if (!answer.ok) throw new Error(`${path}: ${answer.status}`);
  const all = new Uint8Array(await answer.arrayBuffer());
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12) }, key, all.slice(12));
  const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'));
  return new Response(stream).arrayBuffer();
}

async function decryptJSON(path, key = KEY) {
  return JSON.parse(new TextDecoder().decode(await decrypt(path, key)));
}

// (not called open: a function of the page's top level would be window.open,
//   which the PDF buttons need)
async function unlock(key) {
  INDEX = await decryptJSON('data/index.bin', key);
  KEY = key;
  NOTES = await decryptJSON('data/notes.bin', key).catch(() => ({ objects: {}, names: {} }));
  try { GH = JSON.parse(localStorage.getItem(GH_STORE)); } catch (err) { GH = null; }
  drawGitHub();
  await liveNotes().catch(() => null);
  $('gate').hidden = true;
  $('logout').hidden = false;
  $('updated').textContent = 'updated ' + (INDEX.updated || '').replace('T', ' ').slice(0, 16);
  route();
}

async function start() {
  $('gate_form').addEventListener('submit', async (event) => {
    event.preventDefault();
    $('gate_said').textContent = 'opening...';
    try {
      const key = await keyFromPassword($('password').value);
      await unlock(key);
      await remember(key);
      $('gate_said').textContent = '';
    } catch (err) {
      $('gate_said').textContent = 'That password opens nothing here.';
    }
  });
  $('logout').onclick = () => { localStorage.removeItem(KEY_STORE); location.reload(); };
  window.addEventListener('hashchange', route);
  const key = await remembered().catch(() => null);
  if (key) {
    try { await unlock(key); return; } catch (err) { localStorage.removeItem(KEY_STORE); }
  }
  $('gate').hidden = false;
}

function route() {
  if (!KEY) return;
  const hash = decodeURIComponent(location.hash || '#/');
  const match = hash.match(/^#\/o\/(.+)$/);
  if (match) showObject(match[1]);
  else if (hash === '#/completeness') showCompleteness();
  else if (hash === '#/detections') showDetections();
  else if (hash === '#/constraints') showConstraints();
  else if (hash === '#/github') showGitHubManual();
  else showIndex();
}

// ── notes: GitHub, the private repository ─────────────────────────────────
function drawGitHub() {
  const button = $('github');
  button.hidden = false;
  button.textContent = GH ? `GitHub: ${GH.login}` : 'GitHub: sign in';
  button.title = GH ? `writing as ${GH.name} (${GH.login}); click to sign out of GitHub in this browser` : 'sign in with a GitHub token to write notes and choose instruments';
  button.onclick = GH ? () => { if (confirm(`Sign out of GitHub (${GH.login}) in this browser?`)) { localStorage.removeItem(GH_STORE); GH = null; drawGitHub(); route(); } } : githubSignIn;
}
async function ghApi(path, options = {}) {
  const answer = await fetch('https://api.github.com' + path, Object.assign({}, options, {
    headers: Object.assign({ Authorization: `Bearer ${GH.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' }, options.headers || {}) }));
  if (answer.status === 404 && options.missingOk) return null;
  if (!answer.ok) { const err = new Error(`GitHub ${answer.status}: ${(await answer.text()).slice(0, 200)}`); err.status = answer.status; throw err; }
  return answer.status === 204 ? null : answer.json();
}
async function githubSignIn() {
  const token = prompt(`Paste a GitHub token of yours that may write in ${GH_REPO} (how to make one: the page "GitHub: user manual", #/github). It stays in this browser only.`);
  if (!token) return;
  GH = { token: token.trim() };
  try {
    const me = await ghApi('/user');
    const repo = await ghApi(`/repos/${GH_REPO}`);
    if (!repo.permissions || !repo.permissions.push) throw new Error(`this token may not write in ${GH_REPO}`);
    // a fine-grained token sees the repository without its files: its
    //   permission Contents (Read and write) is needed
    await ghApi(`/repos/${GH_REPO}/contents/notes/README.md?ref=main`).catch((err) => {
      throw new Error(err.status === 403 ? 'this token cannot read the repository\'s files: give it the permission "Contents: Read and write" (github.com/settings/personal-access-tokens, Edit)' : err.message);
    });
    GH = { token: GH.token, login: me.login, name: me.name || me.login };
    localStorage.setItem(GH_STORE, JSON.stringify(GH));
  } catch (err) { GH = null; alert(`GitHub: ${err.message}`); }
  drawGitHub();
  await liveNotes().catch(() => null);
  route();
}
// every note of the repository, read now (one signed in sees what was just
//   written, before the Action publishes it): NOTES.objects made again
async function liveNotes() {
  if (!GH) return;
  const tree = await ghApi(`/repos/${GH_REPO}/git/trees/main?recursive=1`);
  const files = (tree.tree || []).filter((f) => f.type === 'blob' && /^notes\/[^/]+\/[^/]+\.json$/.test(f.path));
  const objects = {};
  await Promise.all(files.map(async (f) => {
    const [, obj, file] = f.path.split('/');
    const blob = await ghApi(`/repos/${GH_REPO}/git/blobs/${f.sha}`);
    let said = {};
    try { said = JSON.parse(fromB64(blob.content)); } catch (err) { return; }
    const one = objects[obj] || (objects[obj] = { notes: [], instruments: null, status: null });
    if (file === 'status.json') { const h = said.history || []; if (h.length) one.status = { now: h[h.length - 1].status || [], history: h }; }
    else if (file === 'instruments.json') { if ((said.off || []).length) one.instruments = { off: said.off, why: said.why || '', set: said.set, by: said.by }; }
    else (said.notes || []).forEach((q) => { if (String(q.text || '').trim()) one.notes.push(Object.assign({}, q, { login: file.slice(0, -5) })); });
  }));
  Object.values(objects).forEach((one) => one.notes.sort((a, b) => String(a.made).localeCompare(String(b.made))));
  NOTES = { objects, names: Object.assign({}, NOTES.names || {}, GH ? { [GH.login]: GH.name } : {}), live: true };
  // the names of the others, from their GitHub profiles (once each)
  const logins = new Set();
  Object.values(objects).forEach((one) => { one.notes.forEach((q) => logins.add(q.login)); ((one.status || {}).history || []).forEach((q) => q.by && logins.add(q.by)); });
  await Promise.all([...logins].filter((l) => !NOTES.names[l]).map(async (l) => { const who = await ghApi(`/users/${l}`).catch(() => null); NOTES.names[l] = (who && who.name) || l; }));
}
const toB64 = (text) => { let out = ''; new TextEncoder().encode(text).forEach((b) => { out += String.fromCharCode(b); }); return btoa(out); };
const fromB64 = (text) => new TextDecoder().decode(Uint8Array.from(atob(text.replace(/\s/g, '')), (c) => c.charCodeAt(0)));
const nameOf = (login) => (NOTES.names || {})[login] || (GH && GH.login === login ? GH.name : login);
// a target's notes and choice of instruments: as published, or read now in
//   the repository when signed in (with each file's sha, to write it)
async function notesOf(name) {
  const published = (NOTES.objects || {})[name] || {};
  const out = { notes: published.notes || [], instruments: published.instruments || null, status: published.status || null, files: {}, live: false };
  if (!GH) return out;
  const list = await ghApi(`/repos/${GH_REPO}/contents/notes/${encodeURIComponent(name)}?ref=main`, { missingOk: true }) || [];
  Object.assign(out, { notes: [], instruments: null, status: null, live: true });
  for (const f of list.filter((q) => q.name.endsWith('.json'))) {
    const file = await ghApi(`/repos/${GH_REPO}/contents/${f.path}?ref=main`);
    const said = JSON.parse(fromB64(file.content));
    out.files[f.name] = { sha: file.sha, said };
    if (f.name === 'status.json') { const h = said.history || []; if (h.length) out.status = { now: h[h.length - 1].status || [], history: h }; }
    else if (f.name === 'instruments.json') { if ((said.off || []).length) out.instruments = { off: said.off, why: said.why || '', set: said.set, by: said.by }; }
    else (said.notes || []).forEach((q) => out.notes.push(Object.assign({}, q, { login: f.name.slice(0, -5) })));
  }
  out.notes.sort((a, b) => String(a.made).localeCompare(String(b.made)));
  return out;
}
async function writeFile(path, said, sha, message) {
  const body = said === null ? { message, sha, branch: 'main' } : { message, content: toB64(JSON.stringify(said, null, 1) + '\n'), branch: 'main' };
  if (said !== null && sha) body.sha = sha;
  return ghApi(`/repos/${GH_REPO}/contents/${path}`, { method: said === null ? 'DELETE' : 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}
// one's own notes on a target changed (change: the list -> the new list),
//   from what the repository holds now; a file left empty is deleted
async function changeMine(name, change) {
  const path = `notes/${encodeURIComponent(name)}/${GH.login}.json`;
  for (let attempt = 0; attempt < 2; attempt++) {
    const file = await ghApi(`/repos/${GH_REPO}/contents/${path}?ref=main`, { missingOk: true });
    const said = file ? JSON.parse(fromB64(file.content)) : { login: GH.login, notes: [] };
    said.login = GH.login;
    said.notes = change(said.notes || []);
    try {
      if (!said.notes.length) { if (file) await writeFile(path, null, file.sha, `notes: ${name}`); return; }
      await writeFile(path, said, file && file.sha, `notes: ${name}`);
      return;
    } catch (err) { if (attempt || ![409, 422].includes(err.status)) throw err; }
  }
}
const stampNow = () => new Date().toISOString().slice(0, 19) + 'Z';
const dayOf = (iso) => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '');

// the notes of a target, and the instruments its analysis of the velocities
//   uses (S, T: its signals; none for a target without velocities)
async function showNotes(name, slot, S, T) {
  const list = el('div', { class: 'notes-list' });
  const statusRow = el('div', { class: 'status-row' });
  const said = el('p', { class: 'hint' });
  const right = el('div');
  const hint = el('span', { class: 'hint' }, GH ? `writing as ${GH.name} (${GH.login}); on the site for everyone a minute or two after saving · ` : 'sign in with GitHub (top right) to write; what is shown is what was published · ', el('a', { href: '#/github', text: 'GitHub: user manual' }));
  slot.replaceChildren(card('s12', ['Notes', hint], el('div', { class: 'notes-grid' }, el('div', {}, statusRow, list, said), right)));
  // what was published first; what the repository holds once read
  const published = (NOTES.objects || {})[name] || {};
  let held = { notes: published.notes || [], instruments: published.instruments || null, status: published.status || null, files: {} };
  async function load() {
    try { held = await notesOf(name); } catch (err) { said.textContent = `could not read the notes: ${err.message}`; held = { notes: [], instruments: null, files: {} }; }
    draw();
  }
  async function act(what, work) {
    said.textContent = `${what}...`;
    try { await work(); said.textContent = `${what}: done; the site shows it to everyone in a minute or two`; } catch (err) { said.textContent = `${what}: ${err.message}`; }
    await load();
    liveNotes().catch(() => null);
  }
  // the status: a chip a status, the current ones lit; a change needs a
  //   comment, and is signed
  function drawStatus() {
    const now = held.status && held.status.history && held.status.history.length ? held.status.now : ['review'];
    const picked = new Set(now);
    const chips = STATUSES.map(([key, icon, label]) => {
      const chip = el('button', { type: 'button', class: `button status-chip ${picked.has(key) ? 'on' : ''}`, disabled: !GH, title: label, text: `${icon} ${label}` });
      chip.onclick = () => { if (picked.has(key)) picked.delete(key); else picked.add(key); chip.classList.toggle('on'); };
      return chip;
    });
    const comment = el('input', { type: 'text', placeholder: 'a comment on the change (needed)', disabled: !GH, style: 'flex: 1; min-width: 12em' });
    const save = GH ? el('button', { type: 'button', class: 'button on', text: 'save the status', onclick: () => {
      const keys = STATUSES.map(([key]) => key).filter((k) => picked.has(k));
      const why = comment.value.trim();
      if (!keys.length) { said.textContent = 'choose one status at least'; return; }
      if (!why) { said.textContent = 'a change of status needs a comment'; comment.focus(); return; }
      act('saving the status', async () => {
        const path = `notes/${encodeURIComponent(name)}/status.json`;
        const file = await ghApi(`/repos/${GH_REPO}/contents/${path}?ref=main`, { missingOk: true });
        const was = file ? JSON.parse(fromB64(file.content)) : { history: [] };
        was.history = (was.history || []).concat([{ status: keys, comment: why, by: GH.login, when: stampNow() }]);
        await writeFile(path, was, file && file.sha, `status: ${name}`);
      });
    } }) : null;
    const last = held.status && held.status.history && held.status.history.length ? held.status.history[held.status.history.length - 1] : null;
    statusRow.replaceChildren(...[el('div', { class: 'label', text: 'Status' }), el('div', { class: 'row' }, chips),
      GH ? el('div', { class: 'row' }, comment, save) : null,
      el('p', { class: 'hint', text: last ? `set by ${nameOf(last.by)} (${last.by}), ${dayOf(last.when)}: ${last.comment}` : 'to be reviewed: no status said yet' })].filter(Boolean));
  }
  function draw() {
    drawStatus();
    const changes = ((held.status || {}).history || []).map((q) => Object.assign({ kind: 'status', made: q.when, login: q.by }, q));
    const items = [...held.notes, ...changes].sort((a, b) => String(a.made).localeCompare(String(b.made))).map((q) => {
      if (q.kind === 'status') {
        return el('div', { class: 'note status-change' }, el('div', { class: 'row' }, el('span', { class: 'who', text: nameOf(q.login) }), el('span', { class: 'hint', text: `${q.login}, ${dayOf(q.made)}, status:` }),
          statusIcons(q.status || []), el('span', { class: 'hint', text: (q.status || []).map((k) => (STATUS_OF[k] || {}).label).filter(Boolean).join(', ') })), el('div', { class: 'note-text', text: q.comment }));
      }
      const mine = GH && q.login === GH.login;
      const text = el('div', { class: 'note-text', text: q.text });
      const tools = mine ? el('span', { class: 'row' },
        el('button', { type: 'button', class: 'button', text: 'edit', onclick: () => {
          const box = el('textarea', { class: 'note-input', rows: '3' }); box.value = q.text;
          text.replaceChildren(box, el('span', { class: 'row' },
            el('button', { type: 'button', class: 'button on', text: 'save', onclick: () => act('saving', () => changeMine(name, (notes) => notes.map((n) => (n.id === q.id ? Object.assign({}, n, { text: box.value.trim(), edited: stampNow() }) : n)))) }),
            el('button', { type: 'button', class: 'button', text: 'cancel', onclick: draw })));
        } }),
        el('button', { type: 'button', class: 'button', text: 'delete', onclick: () => { if (confirm('Delete this note of yours?')) act('deleting', () => changeMine(name, (notes) => notes.filter((n) => n.id !== q.id))); } })) : null;
      return el('div', { class: 'note' }, el('div', { class: 'row' }, el('span', { class: 'who', text: nameOf(q.login) }), el('span', { class: 'hint', text: `${q.login}, ${dayOf(q.made)}${q.edited ? `, edited ${dayOf(q.edited)}` : ''}` }), tools), text);
    });
    list.replaceChildren(...(items.length ? items : [el('p', { class: 'hint', text: 'No note yet.' })]));
    if (GH) {
      const box = el('textarea', { class: 'note-input', rows: '2', placeholder: 'a note on this target, signed with your name' });
      list.append(box, el('button', { type: 'button', class: 'button on', text: 'add the note', onclick: () => {
        const text = box.value.trim();
        if (text) act('adding', () => changeMine(name, (notes) => notes.concat([{ id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, text, made: stampNow(), edited: null }])));
      } }));
    }
    drawInstruments();
  }
  function drawInstruments() {
    if (!T) { right.replaceChildren(el('p', { class: 'hint', text: 'No analysis of the velocities yet: no instrument to choose.' })); return; }
    // the choice, when this page knows it (read in the repository, or
    //   published); else what the analysis as published left out
    const known = held.live || !!((NOTES.objects || {})[name]);
    const off = new Set(known ? (held.instruments || {}).off || [] : S.left_out || []);
    const names = [...new Set([...T.names, ...off])].sort();
    const boxes = names.map((n) => { const box = el('input', { type: 'checkbox', disabled: !GH }); box.checked = !off.has(n); box.dataset.name = n; return box; });
    const why = el('input', { type: 'text', placeholder: 'why (with the choice)', value: (held.instruments || {}).why || '', disabled: !GH, style: 'width: 100%' });
    const used = new Set(S.left_out || []);
    const pending = known && ([...off].some((n) => !used.has(n)) || [...used].some((n) => !off.has(n)));
    const choice = held.instruments;
    right.replaceChildren(...[
      el('div', { class: 'label', text: 'Instruments of the analysis of the velocities' }),
      el('div', { class: 'inst-list' }, names.map((n, k) => el('label', { title: T.names.includes(n) ? 'in the analysis as published' : 'left out of the analysis as published' }, boxes[k], el('span', { text: n })))),
      why,
      GH ? el('button', { type: 'button', class: 'button on', text: 'save the choice', onclick: () => {
        const leave = boxes.filter((b) => !b.checked).map((b) => b.dataset.name);
        const file = held.files['instruments.json'];
        const path = `notes/${encodeURIComponent(name)}/instruments.json`;
        if (!leave.length && !file) return;
        act('saving the choice', () => (leave.length ? writeFile(path, { off: leave, why: why.value.trim(), set: stampNow(), by: GH.login }, file && file.sha, `instruments: ${name}`)
          : writeFile(path, null, file.sha, `instruments: ${name}`)));
      } }) : null,
      el('p', { class: 'hint', text: `${choice ? `left out by ${nameOf(choice.by)} (${choice.by}), ${dayOf(choice.set)}${choice.why ? `: ${choice.why}` : ''}. ` : known ? 'every instrument used. ' : ''}${pending ? 'Waiting for rali: the signals, the GP periodogram, kima with Gaia DR4 and the completeness of this star are made again with the choice (minutes for the signals, hours for kima and the completeness).' : (S.left_out || []).length ? `The analysis as published leaves out ${S.left_out.join(', ')}.` : 'The analysis as published uses every instrument.'}` })].filter(Boolean));
  }
  draw();
  if (GH) await load();
}

// the page that tells how to sign in with GitHub, write notes and choose
//   instruments (the user, 2026-12-15: "il faut que ce soit clair")
function showGitHubManual() {
  const view = $('view');
  const a = (href, text) => el('a', { href, target: '_blank', text });
  const li = (...kids) => el('li', {}, ...kids);
  const status = GH ? `You are signed in as ${GH.name} (${GH.login}).` : 'You are not signed in with GitHub in this browser.';
  view.replaceChildren(el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), 'GitHub: user manual', el('span', { class: 'hint', text: status })],
      el('p', { text: 'Reading this site needs only its password. Writing on it (notes on a target, the instruments of its analysis of the velocities) needs GitHub: what is written goes into the private repository eartigau/gaucho, signed with your GitHub name, so you must be one of its collaborators (ask Étienne Artigau to be added, then accept the invitation GitHub e-mails you, or at github.com/eartigau/gaucho/invitations).' })),
    card('s6', ['1. Make a token'],
      el('p', { class: 'hint', text: 'A token is a password for programs, that you make on GitHub and can revoke at any time.' }),
      el('div', { class: 'label', text: 'You are a collaborator of eartigau/gaucho (the usual case): a classic token' }),
      el('ol', { class: 'notes' },
        li('Open ', a('https://github.com/settings/tokens/new?scopes=repo&description=GAUCHO%20notes', 'github.com/settings/tokens/new'), ' (the link fills the name, "GAUCHO notes", and ticks the scope "repo").'),
        li('Choose an expiration (90 days, say; you will make another one then).'),
        li('Leave the scope "repo" ticked, nothing else; click "Generate token" at the bottom.'),
        li('Copy the token (it starts with ghp_). GitHub shows it only once.')),
      el('p', { class: 'hint' }, 'Why not a fine-grained token: GitHub does not let one act on a repository of someone else\'s account as its collaborator (', a('https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens', 'GitHub\'s documentation'), '). A classic token with "repo" opens every private repository of yours: keep it in this browser only, and revoke it at ', a('https://github.com/settings/tokens', 'github.com/settings/tokens'), ' when you no longer need it.'),
      el('div', { class: 'label', text: 'You own eartigau/gaucho: a fine-grained token, narrower' }),
      el('ol', { class: 'notes' },
        li('Open ', a('https://github.com/settings/personal-access-tokens/new', 'github.com/settings/personal-access-tokens/new'), '; a name, an expiration.'),
        li('Repository access: "Only select repositories", then eartigau/gaucho (check that it shows under the menu).'),
        li('Repository permissions: "Add permissions", Contents, set to "Read and write" (Metadata, read-only, comes by itself).'),
        li('"Generate token"; copy it (github_pat_...).'))),
    card('s6', ['2. Sign in on this site'],
      el('ol', { class: 'notes' },
        li('Click "GitHub: sign in", at the top right of the page.'),
        li('Paste the token; OK. The site checks with GitHub that it may write in eartigau/gaucho and read its files; the button then shows your login.'),
        li('To sign out (and forget the token in this browser): click that button again.')),
      el('p', { class: 'hint', text: 'The token stays in this browser (its local storage), and goes nowhere but to api.github.com. Another browser or computer: sign in there too.' }),
      el('div', { class: 'label', text: 'If the site says' }),
      el('ul', { class: 'notes' },
        li(el('strong', { text: '"this token may not write in eartigau/gaucho"' }), ': you are not a collaborator yet, or you have not accepted the invitation.'),
        li(el('strong', { text: '"cannot read the repository\'s files"' }), ': a fine-grained token without the permission Contents: Edit it (Contents: Read and write), then sign in again.'),
        li(el('strong', { text: '"GitHub 401: Bad credentials"' }), ': the token expired or was revoked: make another one, sign out and in.'))),
    card('s6', ['3. Notes'],
      el('ol', { class: 'notes' },
        li('Open a target (a row of the list). Its card "Notes" is right under its name.'),
        li('Write, then "add the note". It is signed with your GitHub name and the date.'),
        li('"edit" and "delete" show on your own notes only. Nobody else may change them: should someone try (outside this page), the repository undoes it.'),
        li('Everyone reading the site sees a new note a minute or two after it is saved; the list of the objects has a column "notes", and its filter searches them.'))),
    card('s12', ['Status of a target'],
      el('p', { class: 'hint', text: 'What the team says of a target, shown as icons in the list (column "status", searched by its filter) and on top of the card "Notes". Several at once; a change needs a comment, and is signed and dated like a note; every change is kept, nobody can rewrite one.' }),
      el('div', { class: 'tiles' }, STATUSES.map(([key, icon, label]) => el('div', { class: 'stat' }, el('div', { class: 'value', text: icon }), el('div', { class: 'sub', text: label + (key === 'review' ? ' (until anything is said)' : '') })))),
      el('ol', { class: 'notes' },
        li('On a target\'s page, card "Notes": click the statuses to light or put out (several may be lit).'),
        li('Write the comment that goes with the change (needed), then "save the status".'))),
    card('s6', ['4. Instruments of the analysis'],
      el('ol', { class: 'notes' },
        li('The right part of the card "Notes": a box per instrument of the analysis of the velocities, ticked when it is used.'),
        li('Untick an instrument to leave it out (say why in the field under the boxes), then "save the choice". Tick it again and save to take it back.'),
        li('rali takes the choice within 5 minutes and makes this star\'s analyses again: its signals (minutes), its GP periodogram, kima with Gaia DR4 and its completeness (hours). Until then the card says "Waiting for rali".'),
        li('The choice is the team\'s, not one person\'s: anyone who may write can change it; it says who made it last, and the repository keeps every change.')))));
}

// ── helpers ───────────────────────────────────────────────────────────────
function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'text') node.textContent = v;
    else if (k === 'html') node.innerHTML = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) node.append(kid);
  return node;
}
// cards onto a page, those there are
const put = (grid, ...cards) => grid.append(...cards.filter(Boolean));
// lines in a box of a few, which scrolls: its bar always seen, two arrows to
//   its top and its bottom, each greyed when it is there; as tall as its
//   lines when they are few
function scrollBox(list) {
  const box = el('div', { class: 'scrollbox' }, list);
  const go = (text, title, to) => el('button', { type: 'button', class: 'button', title, text, onclick: () => { box.scrollTop = to(); } });
  const up = go('↑', 'to the top', () => 0), down = go('↓', 'to the bottom', () => box.scrollHeight);
  const arrows = el('div', { class: 'arrows' }, up, down);
  const look = () => {
    arrows.hidden = box.scrollHeight <= box.clientHeight + 1;
    up.disabled = box.scrollTop <= 0;
    down.disabled = box.scrollTop + box.clientHeight >= box.scrollHeight - 1;
  };
  box.addEventListener('scroll', look);
  new ResizeObserver(look).observe(box);
  return el('div', { class: 'scrolled' }, box, arrows);
}
const fmt = (x, d = 1) => (x === null || x === undefined || Number.isNaN(x)) ? '' : Number(x).toFixed(d);
const dist = (plx) => (plx ? 1000 / plx : null);
function tile(label, value, sub) {
  return el('div', { class: 'stat' }, el('div', { class: 'label', text: label }),
    el('div', { class: 'value', text: value === null || value === undefined || value === '' ? '-' : String(value) }),
    sub ? el('div', { class: 'sub', text: sub }) : null);
}
function card(cls, title, ...kids) {
  return el('section', { class: `card ${cls}` }, title ? el('h2', {}, ...[].concat(title)) : null, ...kids);
}
const PLOT_LAYOUT = {
  paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(4,8,16,0.35)',
  font: { family: 'Space Grotesk, sans-serif', size: 11, color: '#e8eef8' },
  margin: { l: 52, r: 8, t: 6, b: 36 },
  xaxis: { gridcolor: 'rgba(200,220,255,0.08)', zerolinecolor: 'rgba(200,220,255,0.2)' },
  yaxis: { gridcolor: 'rgba(200,220,255,0.08)', zerolinecolor: 'rgba(200,220,255,0.2)' },
  legend: { orientation: 'h', y: 1.0, yanchor: 'bottom', font: { size: 10 } },
  // dark boxes with light text, for every plot (the user, 2026-12-15: the
  //   unified box of the visibility was white, its text pale grey)
  hoverlabel: { bgcolor: '#0f1d33', bordercolor: 'rgba(200,220,255,0.45)', font: { family: 'IBM Plex Mono, monospace', size: 10, color: '#e8eef8' } },
};
// every plot in SVG: a page holds a score of them, past the WebGL contexts a
//   browser gives a page (about 16), whose oldest it then loses, drawn white
//   (the user's GP periodograms and velocities, 2026-12-15)
const PLOT_CONFIG = { displaylogo: false, responsive: true,
  modeBarButtonsToRemove: ['lasso2d', 'select2d', 'autoScale2d'],
  toImageButtonOptions: { format: 'svg' } };
function layout(extra) {
  const out = JSON.parse(JSON.stringify(PLOT_LAYOUT));
  for (const [k, v] of Object.entries(extra || {})) out[k] = (typeof v === 'object' && !Array.isArray(v) && out[k]) ? Object.assign(out[k], v) : v;
  return out;
}
const sig = (x, n = 3) => {
  if (x === null || x === undefined || Number.isNaN(x)) return '';
  const v = Number(x);
  return (v !== 0 && (Math.abs(v) >= 1e5 || Math.abs(v) < 1e-3)) ? v.toExponential(n - 1) : String(Number(v.toPrecision(n)));
};
const SAYS = { companion: ['companion', 'good'], 'no companion': ['no companion', ''], undecided: ['undecided', ''],
  'not converged': ['not converged', 'warn'] };
function verdictPill(says, samples) {
  const [word, cls] = SAYS[says] || [says, ''];
  return el('span', { class: `pill ${cls}`, title: samples ? `kima, ${samples} samples a seed` : null, text: word });
}
// a planet published, in a word: its name's end and its period
// text of a catalogue that has HTML's entities in it (exoplanet.eu's
//   references: Su&aacute;rez Mascare&ntilde;o)
function plain(text) {
  if (!text || !String(text).includes('&')) return text;
  const box = document.createElement('textarea');
  box.innerHTML = text;
  return box.value;
}
function planetBadge(p) {
  return el('span', { class: 'badge planet', title: `${p.name}: P ${sig(p.period, 6)} d${p.k ? `, K ${sig(p.k)} m/s` : ''}${p.transits ? ', transits' : ''}; ${plain(p.reference) || p.source}${p.status === 'confirmed' ? '' : `; ${p.status}`}`,
    text: `${p.name.split(' ').pop()} ${sig(p.period, 3)} d${p.status === 'confirmed' ? '' : ' ?'}` });
}
// a signal of the velocities, in a word
function foundBadge(q) {
  return el('span', { class: `badge ${q.reading === 'unexplained' ? 'odd' : q.planet ? 'planet' : ''}`, title: `${q.trend ? `a trend, ${sig(q.seen)} m/s over the data` : `K ${sig(q.k)} m/s`}: ${q.planet || READ[q.reading][0]}`,
    text: q.trend ? 'trend' : `${sig(q.period, 3)}${q.planet ? ` ${q.planet.split(' ').pop()}` : ''}` });
}
function gaiaBadge(a) {
  if (!a) return '';
  if (a.orbit) return el('span', { class: 'badge odd', title: `an orbit in the astrometry alone, false alarm ${sig(a.fap, 2)}`, text: `orbit ${sig(a.orbit, 3)} d` });
  if (a.sigma >= 3) return el('span', { class: 'badge odd', title: `acceleration ${sig(a.g)} mas/yr²`, text: `accel. ${fmt(a.sigma, 1)} σ` });
  return el('span', { class: 'hint', title: `highest peak ${sig(a.peak, 4)} d, false alarm ${sig(a.fap, 2)}; acceleration ${fmt(a.sigma, 1)} σ; ${a.transits} transits`, text: 'nothing' });
}
// the two one-day aliases of a period (sidereal day)
const dayAliases = (p) => [1 / Math.abs(1 / p - 1.00273791), 1 / (1 / p + 1.00273791)];
function planetsCard(row, fold) {
  const asked = INDEX.planets_asked;
  const planets = row.planets || [];
  const title = ['Published planets', el('span', { class: 'hint', text: `NASA Exoplanet Archive and exoplanet.eu${asked ? `, asked ${asked}` : ': not asked yet'}; as published, whatever our own results say` })];
  if (!planets.length) return card('s12', title, el('p', { class: 'hint', text: asked ? 'None published.' : 'Not known yet.' }));
  const head = el('tr', {}, ['planet', 'period (d)', 'K (m/s)', 'e', 'mass (M⊕)', 'transits', 'one-day aliases of the period (d)', 'published', 'status', ''].map((h) => el('th', { text: h })));
  const body = planets.map((p) => el('tr', {}, el('td', {}, el('strong', { text: p.name })), el('td', { class: 'num', text: p.period ? `${sig(p.period, 7)}${p.period_err ? ` ± ${sig(p.period_err, 2)}` : ''}` : '' }),
    el('td', { class: 'num', text: sig(p.k) }), el('td', { class: 'num', text: sig(p.e, 2) }),
    el('td', { class: 'num', text: p.mass_mjup ? `${sig(p.mass_mjup * INDEX.mearth_per_mjup)}${/sin/i.test(p.mass_is || '') ? ' (m sin i)' : ''}` : '' }), el('td', { text: p.transits ? 'yes' : 'no' }),
    el('td', { class: 'mono', text: p.period ? dayAliases(p.period).map((a) => sig(a, 4)).join(', ') : '' }),
    el('td', {}, p.url ? el('a', { href: p.url, target: '_blank', text: plain(p.reference) || `${p.source} (${p.year})` }) : (plain(p.reference) || p.source)),
    el('td', {}, el('span', { class: `pill ${p.status === 'confirmed' ? 'good' : 'warn'}`, text: p.status })),
    el('td', {}, p.period && fold ? el('button', { type: 'button', class: 'button', text: 'fold', onclick: () => fold(p.period) }) : '')));
  return card('s12', title, el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body))));
}
function analysisCard(a) {
  return card('s12', [a.title, el('span', { class: 'hint', text: a.date }), a.figure ? el('button', { type: 'button', class: 'button', text: 'figure PDF', onclick: () => openReport(a.figure) }) : null,
    el('a', { class: 'hint', href: `https://github.com/eartigau/gaucho/tree/main/analyses/${encodeURIComponent(a.folder)}`, target: '_blank', text: 'GitHub' })],
  el('ul', { class: 'notes' }, (a.text || []).map((line) => el('li', {}, el('span', { text: line })))));
}
const STAGES = { new: ['queued', ''], linked: ['queued', ''], fetching: ['archives', 'run'],
  fetched: ['LBL', 'run'], published: ['done', 'good'], nothing: ['too few spectra', ''] };

// ── the list of the objects ───────────────────────────────────────────────
let SORT = { key: 'object', up: true };
let FILTER = '';
let SHOWN = 'velocities';
// the other filters of the list: an instrument, a largest RUWE (Gaia DR4),
//   the targets the team rejected (rejected.csv) shown, hidden or alone
let INST = '';
let RUWE_MAX = '';
let REJ = 'all';
// what instrument a dataset's label is of (HARPS03, HARPS15_HARPS and
//   HARPS EGGS are HARPS; ESPRESSO HR21 and ESPRESSO19 are ESPRESSO)
function instrumentOf(label) {
  const u = String(label).toUpperCase();
  if (u.startsWith('HARPS-N') || u.startsWith('HARPSN')) return 'HARPS-N';
  for (const [start, name] of [['SPIROU', 'SPIRou'], ['NIRPS', 'NIRPS'], ['ESPRESSO', 'ESPRESSO'], ['HARPS', 'HARPS'], ['CARMENES', 'CARMENES']]) if (u.startsWith(start)) return name;
  return String(label).split(/[ _]/)[0];
}
// every instrument an object has spectra or velocities of
function instrumentsOf(r) {
  const out = new Set(r.datasets.map((d) => instrumentOf(d.label)));
  if ((r.survey.SPIROU || {}).n_files) out.add('SPIRou');
  if ((r.survey.NIRPS_HE || {}).n_files) out.add('NIRPS');
  return out;
}
const REJECTED = { confirmed: ['our data and the catalogues agree', 'warn'], corrected: ['the reason holds; a number of the sheet did not', 'warn'],
  added: ['the sheet gave no reason: ours', 'warn'], partly: ['part of the reason could not be checked', ''], unverified: ['nothing of ours supports it', ''] };
// the notes of a target in the list: how many, the last one in full
const notesFor = (name) => ((NOTES.objects || {})[name] || {}).notes || [];
function notesCell(name) {
  const notes = notesFor(name);
  if (!notes.length) return el('td', { class: 'notes-cell' });
  const last = notes[notes.length - 1];
  const off = (((NOTES.objects || {})[name] || {}).instruments || {}).off || [];
  return el('td', { class: 'wrap notes-cell', title: notes.map((q) => `${nameOf(q.login)}, ${dayOf(q.made)}: ${q.text}`).join('\n\n') + (off.length ? `\n\nleft out: ${off.join(', ')}` : '') },
    el('span', { class: 'badge', text: `${notes.length} ${notes.length === 1 ? 'note' : 'notes'}` }), el('span', { text: ` ${nameOf(last.login)}: ${last.text.slice(0, 200)}${last.text.length > 200 ? '…' : ''}` }));
}
// and in a tile of its page: the reason, what checked it in full
function rejectedTile(q) {
  if (!q) return null;
  const node = tile('rejected', q.category, `${q.reason} (${q.status})`);
  node.title = `the sample's sheet: ${q.sheet_says}\nchecked: ${q.evidence}`;
  return node;
}
// a target the team rejected, in a pill: the reason, what checked it
function rejectedPill(q) {
  if (!q) return '';
  const [said, cls] = REJECTED[q.status] || [q.status, ''];
  return el('span', { class: `pill ${cls}`, title: `rejected (the sample's sheet): ${q.sheet_says}\nchecked (${q.status}: ${said}): ${q.evidence}`,
    text: `${q.category}${q.status === 'confirmed' || q.status === 'corrected' || q.status === 'added' ? '' : ' ?'}` });
}
const SHOW = { velocities: ['with velocities', (r) => r.has_page || r.datasets.length || r.stage === 'fetched'], gaia: ['with Gaia DR4 epochs', (r) => !!r.astro],
  signals: ['with a signal', (r) => (r.signals || []).length || (r.astro && (r.astro.orbit || r.astro.sigma >= 3))], all: ['all', () => true] };
// the completeness's samples
const SAMPLES = { all: ['all', () => true], nights: ['> 20 nights of SPIRou or NIRPS', (r) => r.nights] };
// what a signal reads as (signals.py, detections.py), in words and colour
const READ = { unexplained: ['unexplained', 'warn'], published: ['published planet', 'good'], alias: ['alias', ''], harmonic: ['harmonic', ''], rotation: ['rotation', ''],
  activity: ['activity', ''], season: ['season', ''], long: ['trend', ''], neighbour: ['known neighbour', 'run'], binary: ['binary', 'run'] };
const readPill = (kind, title) => el('span', { class: `pill ${(READ[kind] || ['', ''])[1]}`, title, text: (READ[kind] || [kind])[0] });

function showIndex() {
  const view = $('view');
  view.replaceChildren();
  const rows = INDEX.objects;
  const census = INDEX.census || {};
  const done = rows.filter((r) => r.published).length;
  const running = rows.reduce((n, r) => n + r.running.length, 0);
  const failed = rows.reduce((n, r) => n + r.failed.length, 0);
  const tiles = el('div', { class: 'tiles' },
    tile('with velocities', done, `${rows.filter((r) => !r.published && r.stage !== 'nothing').length} to come`),
    tile('with Gaia DR4 epochs', census.gaia, 'analysed, velocities or not'),
    INDEX.detections ? el('a', { class: 'stat link', href: '#/detections' }, el('div', { class: 'label', text: 'detections' }),
      el('div', { class: 'value', text: `${INDEX.detections.all}` }), el('div', { class: 'sub', text: `${INDEX.detections.unexplained} unexplained, on ${INDEX.detections.stars} stars →` })) : null,
    census.targets ? tile('sample', census.targets, `< ${census.mass} M☉ within 20 pc; ${census.nothing} without velocities`) : null,
    tile('LBL runs going', running), tile('LBL runs failed', failed),
    tile('with published planets', rows.filter((r) => (r.planets || []).length).length, `${rows.reduce((n, r) => n + (r.planets || []).length, 0)} planets, asked ${INDEX.planets_asked || 'not yet'}`),
    INDEX.completeness ? el('a', { class: 'stat link', href: '#/completeness' }, el('div', { class: 'label', text: 'completeness' }),
      el('div', { class: 'value', text: `${INDEX.completeness} stars` }), el('div', { class: 'sub', text: 'injection and recovery →' })) : null,
    el('a', { class: 'stat link', href: '#/github' }, el('div', { class: 'label', text: 'notes' }),
      el('div', { class: 'value', text: GH ? GH.login : 'GitHub' }), el('div', { class: 'sub', text: 'how to sign in and write: user manual →' })),
    INDEX.constraints ? el('a', { class: 'stat link', href: '#/constraints' }, el('div', { class: 'label', text: 'constraints' }),
      el('div', { class: 'value', text: `${INDEX.constraints.stars} stars` }), el('div', { class: 'sub', text: 'the sample as a whole: rates, limits →' })) : null,
    tile('joint with Gaia DR4', rows.filter((r) => r.joint && r.joint.m95).length, 'limits and kima'),
    tile('SPIRou nights', rows.reduce((n, r) => n + ((r.survey.SPIROU || {}).n_nights || 0), 0)),
    tile('NIRPS nights', rows.reduce((n, r) => n + ((r.survey.NIRPS_HE || {}).n_nights || 0), 0)));
  const filter = el('input', { type: 'text', placeholder: 'filter: name, type, instrument', value: FILTER,
    oninput: (e) => { FILTER = e.target.value; drawTable(); } });
  const counted = {};
  rows.forEach((r) => instrumentsOf(r).forEach((i) => { counted[i] = (counted[i] || 0) + 1; }));
  const instSelect = el('select', { title: 'objects with spectra or velocities of this instrument', onchange: (e) => { INST = e.target.value; drawTable(); } },
    el('option', { value: '', text: 'any instrument' }), ...Object.keys(counted).sort().map((i) => el('option', { value: i, text: `${i} (${counted[i]})` })));
  instSelect.value = INST;
  const ruweInput = el('input', { type: 'number', step: 'any', min: '0', placeholder: 'RUWE ≤', value: RUWE_MAX, style: 'width: 70px',
    title: 'the largest RUWE of Gaia DR4 shown (objects without one are left out once a value is typed)', oninput: (e) => { RUWE_MAX = e.target.value; drawTable(); } });
  const rejButtons = el('span', { class: 'row' });
  function drawRejected() {
    rejButtons.replaceChildren(el('span', { class: 'hint', text: 'rejected:' }), ...[['all', 'shown'], ['hide', 'hidden'], ['only', 'alone']].map(([key, name]) => el('button', { type: 'button',
      class: `button ${REJ === key ? 'on' : ''}`, text: name, title: 'the targets the team rejected (the sample\'s sheet), each reason checked against our data and the catalogues', onclick: () => { REJ = key; drawRejected(); drawTable(); } })));
  }
  drawRejected();
  const wrap = el('div', { class: 'table-wrap' });
  const samples = el('span', { class: 'row' });
  const count = el('span', { class: 'hint' });
  function drawSamples() {
    samples.replaceChildren(...Object.entries(SHOW).map(([key, [name]]) => el('button', { type: 'button',
      class: `button ${SHOWN === key ? 'on' : ''}`, text: name, onclick: () => { SHOWN = key; drawSamples(); drawTable(); } })));
  }
  view.append(el('div', { class: 'grid' },
    card('s12', ['GAUCHO', el('span', { class: 'hint', text: `every object below ${census.mass} M☉ within 20 pc, and Proxima (0.150 M☉), with the masses of Kirkpatrick et al. (2024): its velocities when it has some, its epochs of Gaia DR4; a row opens its page` })],
      tiles),
    card('s12', ['Objects', samples, filter, instSelect, ruweInput, rejButtons, count], wrap)));

  const columns = [
    ['object', 'object'], ['status', 'status'], ['notes', 'notes'], ['spt', 'type'], ['teff', 'Teff'], ['mass', 'mass (M☉)'], ['dist', 'd (pc)'],
    ['spirou', 'SPIRou n / nights'], ['nirps', 'NIRPS n / nights'], ['datasets', 'datasets'],
    ['planets', 'published planets'], ['signals', 'signals (d)'], ['rotation', 'rotation period(s) (d)'], ['cfht', 'CFHT nights'], ['lasilla', 'La Silla nights'], ['astro', 'Gaia DR4 alone'], ['ruwe', 'RUWE'], ['robust', 'best robust rms'], ['m95', 'limit at 100 d (M⊕)'], ['kima', 'kima'], ['state', 'state'], ['rejected', 'rejected']];
  function value(r, key) {
    if (key === 'dist') return dist(r.plx);
    if (key === 'mass') return r.census ? (r.census.mass || 0) : 99;
    if (key === 'spirou') return (r.survey.SPIROU || {}).n_nights || 0;
    if (key === 'nirps') return (r.survey.NIRPS_HE || {}).n_nights || 0;
    if (key === 'datasets') return r.datasets.length;
    if (key === 'robust') { const v = best(r); return v === null ? Infinity : v; }
    if (key === 'state') return r.stage || '';
    if (key === 'planets') return -(r.planets || []).length;
    if (key === 'signals') return -(r.signals || []).length;
    if (key === 'rotation') return r.rotation && r.rotation.length ? r.rotation[0].period : Infinity;
    if (['cfht', 'lasilla'].includes(key)) { const q = (r.visibility || {})[{ cfht: 'CFHT', lasilla: 'La Silla' }[key]]; return q ? -q.nights : 1; }
    if (key === 'astro') return r.astro ? (r.astro.orbit ? -1e6 : -(r.astro.sigma || 0)) : Infinity;
    if (key === 'ruwe') return r.astro && r.astro.ruwe ? r.astro.ruwe : Infinity;
    if (key === 'rejected') return r.rejected ? r.rejected.category : '~';
    if (key === 'notes') return -notesFor(r.object).length;
    if (key === 'status') return statusOf(r.object).now.map((k) => STATUSES.findIndex((q) => q[0] === k)).sort().join(',');
    if (key === 'm95') return r.joint && r.joint.m95 ? r.joint.m95 : Infinity;
    if (key === 'kima') return (r.joint && r.joint.says) || '~';
    return r[key];
  }
  function best(r) {
    const vals = r.datasets.filter((d) => d.kind === 'LBL' && d.stats && d.stats.robust !== null).map((d) => d.stats.robust);
    return vals.length ? Math.min(...vals) : null;
  }
  function drawTable() {
    const words = FILTER.toLowerCase().split(/\s+/).filter(Boolean);
    let list = rows.filter(SHOW[SHOWN][1]).filter((r) => words.every((w) => [r.object, r.spt || '', r.stage || '', (r.joint || {}).says || '', (r.planets || []).length ? 'planet published' : '', ...(r.planets || []).map((p) => p.name), ...(r.signals || []).map((q) => READ[q.reading][0]), ...(r.census ? r.census.members : []),
      ...r.datasets.map((d) => d.label), r.rejected ? `rejected ${r.rejected.category}` : '', ...notesFor(r.object).map((q) => `${q.text} ${nameOf(q.login)}`), ...statusOf(r.object).now.map((k) => STATUS_OF[k] ? STATUS_OF[k].label : '')].join(' ').toLowerCase().includes(w)));
    if (INST) list = list.filter((r) => instrumentsOf(r).has(INST));
    const most = parseFloat(RUWE_MAX);
    if (Number.isFinite(most)) list = list.filter((r) => r.astro && r.astro.ruwe && r.astro.ruwe <= most);
    if (REJ === 'hide') list = list.filter((r) => !r.rejected);
    else if (REJ === 'only') list = list.filter((r) => r.rejected);
    list = list.slice().sort((a, b) => {
      const x = value(a, SORT.key), y = value(b, SORT.key);
      const c = (typeof x === 'number' && typeof y === 'number') ? x - y : String(x || '').localeCompare(String(y || ''));
      return SORT.up ? c : -c;
    });
    count.textContent = `${list.length} objects`;
    const head = el('tr', {}, columns.map(([key, name]) => el('th', {
      class: SORT.key === key ? (SORT.up ? 'sorted up' : 'sorted') : null, text: name,
      onclick: () => { SORT = { key, up: SORT.key === key ? !SORT.up : true }; drawTable(); } })));
    const body = list.map((r) => {
      const s = r.survey.SPIROU || {}, n = r.survey.NIRPS_HE || {};
      const [word, cls] = STAGES[r.stage] || [r.stage || '', ''];
      const state = r.stage === 'nothing' ? el('span', { class: 'hint', text: 'no velocities' }) : el('span', { class: `pill ${r.failed.length ? 'warn' : cls}`,
        text: r.failed.length ? `${word}, ${r.failed.length} failed` : (r.running.length ? `LBL ${r.running.length} going` : word) });
      const sets = r.datasets.map((d) => el('span', { class: `badge ${d.kind === 'LBL' ? 'lbl' : 'arch'}`,
        title: d.stats ? `${d.stats.n} points, ${d.stats.nights} nights, robust rms ${fmt(d.stats.robust, 2)} m/s` : (d.state || ''),
        text: d.label + (d.stats ? ` ${d.stats.nights}` : '') }));
      const go = r.has_page || r.astro || r.rotation || r.visibility ? el('a', { href: `#/o/${encodeURIComponent(r.object)}`, text: r.object }) : el('span', { text: r.object });
      const st = statusOf(r.object), lastChange = st.history[st.history.length - 1];
      const statusCell = el('td', { class: `status-cell ${st.said ? '' : 'unsaid'}` }, statusIcons(st.now, lastChange ? `\n\n${nameOf(lastChange.by)}, ${dayOf(lastChange.when)}: ${lastChange.comment}` : '\n\nnothing said yet'));
      return el('tr', {}, el('td', {}, go), statusCell, notesCell(r.object), el('td', { text: r.spt || '' }), el('td', { class: 'num', text: fmt(r.teff, 0) }),
        el('td', { class: 'num', title: r.census ? r.census.members.join(' + ') : null,
          text: r.census ? (r.census.mass ? fmt(r.census.mass, 3) : 'BD') : '' }),
        el('td', { class: 'num', text: fmt(dist(r.plx), 1) }),
        el('td', { class: 'num', text: s.n_files ? `${s.n_files} / ${s.n_nights}` : '' }),
        el('td', { class: 'num', text: n.n_files ? `${n.n_files} / ${n.n_nights}` : '' }),
        el('td', { class: 'wrap sets-cell' }, sets), el('td', { class: 'wrap' }, (r.planets || []).map(planetBadge)), el('td', { class: 'wrap' }, (r.signals || []).map(foundBadge)), el('td', { class: 'wrap' }, rotationBadges(r.rotation)), ...['CFHT', 'La Silla'].map((site) => visibilityCell(r.visibility, site)), el('td', {}, gaiaBadge(r.astro)),
        el('td', { class: 'num', title: 'renormalised unit weight error of Gaia DR4\'s five-parameter solution (above about 1.4: more than one star, or a companion pulling it)', text: r.astro && r.astro.ruwe ? fmt(r.astro.ruwe, 2) : '' }),
        el('td', { class: 'num', text: fmt(best(r), 2) }),
        el('td', { class: 'num', title: 'joint 95 % limit on a companion\'s mass, our velocities with Gaia DR4', text: r.joint && r.joint.m95 ? sig(r.joint.m95) : '' }),
        el('td', {}, r.joint && r.joint.says ? verdictPill(r.joint.says, r.joint.samples) : ''), el('td', {}, state), el('td', {}, rejectedPill(r.rejected)));
    });
    wrap.replaceChildren(el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body)));
  }
  drawSamples();
  drawTable();
}

// ── one object ────────────────────────────────────────────────────────────
const OPTS = { per: 'night', flavour: 'pca2d', hidden: new Set(), period: null, indicator: null, indset: null, whole: false, step: 0 };

function seriesOf(d, per, flavour) {
  const s = d.series || {};
  if (d.kind === 'archive') return s[`archive_${per}`];
  return s[`${flavour}_${per}`] || s[`delivered_${per}`];
}

function arrays(series, ycol = 'vrad', ecol = 'svrad') {
  const c = series.columns;
  const t = [], v = [], e = [], at = [];
  for (let i = 0; i < (c.rjd || []).length; i++) {
    const tt = c.rjd[i], vv = (c[ycol] || [])[i], ee = (c[ecol] || [])[i];
    if (tt === null || vv === null || vv === undefined) continue;
    t.push(tt); v.push(vv); e.push(ee === null || ee === undefined ? 0 : ee); at.push(i);
  }
  return { t, v, e, at };
}
const medianOf = (a) => { const q = a.slice().sort((x, y) => x - y); const n = q.length; return n ? (n % 2 ? q[(n - 1) / 2] : 0.5 * (q[n / 2 - 1] + q[n / 2])) : 0; };
// the range velocities are drawn in: twice that of their 3rd to 97th
//   percentiles, about its middle
function cutRange(values) {
  const q = values.filter((x) => Number.isFinite(x)).sort((x, y) => x - y);
  if (q.length < 4) return null;
  const at = (f) => { const i = f * (q.length - 1), k = Math.floor(i); return q[k] + (i - k) * ((q[k + 1] === undefined ? q[k] : q[k + 1]) - q[k]); };
  const low = at(0.03), high = at(0.97);
  return high > low ? [1.5 * low - 0.5 * high, 1.5 * high - 0.5 * low] : null;
}
// the points beyond that range, at its edges: triangles that say their value
function beyond(x, y, range, colour, name, unit = 'm/s') {
  if (!range) return null;
  const inset = 0.015 * (range[1] - range[0]);
  const far = y.map((v, i) => (v > range[1] || v < range[0] ? i : -1)).filter((i) => i >= 0);
  if (!far.length) return null;
  return { x: far.map((i) => x[i]), y: far.map((i) => (y[i] > range[1] ? range[1] - inset : range[0] + inset)), mode: 'markers', type: 'scatter', showlegend: false, name,
    marker: { size: 8, color: colour, symbol: far.map((i) => (y[i] > range[1] ? 'triangle-up' : 'triangle-down')) }, customdata: far.map((i) => y[i]),
    hovertemplate: `${name}: %{customdata:.1f} ${unit}, beyond the plot<extra></extra>` };
}
// what an instrument is called in the search of every dataset together, and
//   its dataset here (HARPS03 and HARPS15: the two eras of HARPS)
const baseLabel = (name) => name.replace(/_DACE$/, '').replace(/^(HARPS|ESPRESSO)\d\d/, '$1');
const secondEra = (name) => /^(HARPS15|ESPRESSO19)/.test(name);

function wmean(v, e) {
  let sw = 0, sv = 0;
  for (let i = 0; i < v.length; i++) { const w = e[i] > 0 ? 1 / (e[i] * e[i]) : 0; sw += w; sv += w * v[i]; }
  return sw > 0 ? sv / sw : v.reduce((a, b) => a + b, 0) / Math.max(1, v.length);
}

function rjdToDate(rjd) {
  return new Date((rjd + 2400000.5 - 2440587.5) * 86400000).toISOString().slice(0, 10);
}

// ── periodograms made in the page: the window, an indicator's ───────────
// a grid uniform in frequency from 1/pmax to 1/pmin, a fifth of 1/span apart
//   (five samples a peak), each power kept as the highest of its bin of log
//   period (what a plot can show): {x: periods, y: powers}
function scanned(t, pmin, pmax, power) {
  const span = Math.max(...t) - Math.min(...t);
  if (!(span > 0) || !(pmax > pmin)) return null;
  const fmin = 1 / pmax, fmax = 1 / pmin;
  const nf = Math.max(2, Math.min(60000, Math.ceil((fmax - fmin) * 5 * span) + 1));
  const step = (fmax - fmin) / (nf - 1);
  const NB = 1500, lo = Math.log(pmin), hi = Math.log(pmax);
  const best = new Float64Array(NB).fill(-1), at = new Float64Array(NB);
  for (let k = 0; k < nf; k++) {
    const f = fmin + k * step, p = power(2 * Math.PI * f);
    const b = Math.min(NB - 1, Math.max(0, Math.floor((Math.log(1 / f) - lo) / (hi - lo) * NB)));
    if (p > best[b]) { best[b] = p; at[b] = 1 / f; }
  }
  const x = [], y = [];
  for (let b = 0; b < NB; b++) if (best[b] >= 0) { x.push(at[b]); y.push(best[b]); }
  return { x, y, span, nf };
}
// the spectral window of some times: |sum of exp(2 pi i f t)|^2 / N^2, 1 at
//   a frequency every time shares a phase of (its peaks: the aliases any
//   signal gets, at f +- their frequency)
function windowOf(t, pmin, pmax) {
  if (t.length < 3) return null;
  const t0 = t.reduce((a, b) => a + b, 0) / t.length, tt = Float64Array.from(t, (x) => x - t0), n = tt.length;
  return scanned(t, pmin, pmax, (w) => { let c = 0, z = 0; for (let i = 0; i < n; i++) { const a = w * tt[i]; c += Math.cos(a); z += Math.sin(a); } return (c * c + z * z) / (n * n); });
}
// the generalised Lomb-Scargle periodogram, floating mean (Zechmeister &
//   Kürster 2009), weighted by the errors when there are some
function glsOf(t, y, e, pmin, pmax) {
  const n = t.length;
  if (n < 6) return null;
  const withErrors = e.some((v) => v > 0);
  let w = t.map((_, i) => (withErrors ? (e[i] > 0 ? 1 / (e[i] * e[i]) : 0) : 1));
  const sw = w.reduce((a, b) => a + b, 0);
  if (!(sw > 0)) return null;
  w = Float64Array.from(w, (v) => v / sw);
  const t0 = t.reduce((a, b) => a + b, 0) / n, tt = Float64Array.from(t, (x) => x - t0);
  let Y = 0; for (let i = 0; i < n; i++) Y += w[i] * y[i];
  const yy = Float64Array.from(y, (v) => v - Y);
  let YY = 0; for (let i = 0; i < n; i++) YY += w[i] * yy[i] * yy[i];
  if (!(YY > 0)) return null;
  const out = scanned(t, pmin, pmax, (om) => {
    let C = 0, S = 0, YC = 0, YS = 0, CC = 0, CS = 0;
    for (let i = 0; i < n; i++) {
      const c = Math.cos(om * tt[i]), z = Math.sin(om * tt[i]), wi = w[i];
      C += wi * c; S += wi * z; YC += wi * yy[i] * c; YS += wi * yy[i] * z; CC += wi * c * c; CS += wi * c * z;
    }
    const SS = 1 - CC - S * S; CC -= C * C; CS -= C * S;
    const D = CC * SS - CS * CS;
    return D > 0 ? (SS * YC * YC + CC * YS * YS - 2 * CS * YC * YS) / (YY * D) : 0;
  });
  if (!out) return null;
  // the power of a false alarm of alpha, M independent frequencies
  //   (Zechmeister & Kürster 2009, eq. 24-25)
  const M = Math.max(1, out.span * (1 / pmin - 1 / pmax));
  out.levels = [0.01, 0.001].map((a) => 1 - (1 - (1 - a) ** (1 / M)) ** (2 / (n - 3)));
  out.n = n;
  return out;
}
// the highest peaks of a periodogram, each a local maximum, apart by 2 %
function topPeaks(x, y, count, floor = 0) {
  const peaks = [];
  for (let i = 1; i < y.length - 1; i++) if (y[i] >= y[i - 1] && y[i] >= y[i + 1] && y[i] > floor) peaks.push(i);
  peaks.sort((a, b) => y[b] - y[a]);
  const kept = [];
  for (const i of peaks) { if (kept.every((j) => Math.abs(Math.log(x[i] / x[j])) > 0.02)) kept.push(i); if (kept.length >= count) break; }
  return kept;
}

async function showObject(name) {
  const view = $('view');
  view.replaceChildren(el('div', { class: 'loading', text: `${name}: decrypting...` }));
  const row = INDEX.objects.find((r) => r.object === name) || {};
  let data = CACHE[name];
  if (!data) {
    try { data = await decryptJSON(`data/${encodeURIComponent(name)}.bin`); CACHE[name] = data; } catch (err) {
      if (row.astro || row.visibility || row.rotation) { await showAstroOnly(name, row); return; }
      view.replaceChildren(el('div', { class: 'card' }, el('p', { text: `${name}: no page yet (${err.message}).` }),
        el('a', { href: '#/', text: '← all objects' })));
      return;
    }
  }
  let S = CACHE[`${name}.signals`] || null;
  if (!S) { try { S = await decryptJSON(`data/${encodeURIComponent(name)}.signals.bin`); CACHE[`${name}.signals`] = S; } catch (err) { S = null; } }
  const T = S && S.together;
  OPTS.hidden = new Set(); OPTS.period = null; OPTS.indicator = null; OPTS.indset = null; OPTS.step = 0;
  const star = data.star || {};
  const target = star.target || {};
  const survey = star.survey || {};
  const sets = data.datasets.filter((d) => d.series && Object.keys(d.series).length);
  const listed = star.census || {};
  const plx = target.plx || Object.values(survey).map((s) => s && s.plx).find(Boolean) || listed.plx;
  const nights = sets.reduce((n, d) => n + ((seriesOf(d, 'night', 'pca2d') || {}).stats || {}).nights || 0, 0);
  let first = Infinity, last = -Infinity;
  sets.forEach((d) => { const s = (seriesOf(d, 'night', 'pca2d') || {}).stats || {}; if (s.first) first = Math.min(first, s.first); if (s.last) last = Math.max(last, s.last); });
  const simbad = target.main || star.object;
  const tiles = el('div', { class: 'tiles' },
    tile('object', star.object, target.main && target.main !== star.object ? target.main : null),
    tile('spectral type', star.spt || target.sp_type), tile('Teff (APERO)', star.teff ? `${fmt(star.teff, 0)} K` : null),
    star.census ? tile('mass', listed.mass ? `${fmt(listed.mass, 3)} M☉` : 'brown dwarf', `${listed.members.join(' + ')} (Kirkpatrick et al. 2024)`) : null,
    tile('distance', plx ? `${fmt(dist(plx), 2)} pc` : null, plx ? `parallax ${fmt(plx, 2)} mas` : null),
    tile('published planets', (row.planets || []).length || 'none', (row.planets || []).map((p) => `${p.name.split(' ').pop()} ${sig(p.period, 3)} d`).join(', ')),
    tile('datasets', sets.length, sets.map((d) => d.label).join(', ')),
    tile('nights (all)', nights, Number.isFinite(first) ? `${rjdToDate(first)} → ${rjdToDate(last)}` : null),
    tile('TIC', target.tic), tile('position', target.ra ? `${fmt(target.ra, 4)} ${fmt(target.dec, 4)}` : null, 'degrees, J2000'),
    rejectedTile(row.rejected));

  const rvPlot = el('div', { class: 'plot', id: 'rv_plot' });
  const pgPlot = el('div', { class: 'plot short', id: 'pg_plot' });
  const foldPlot = el('div', { class: 'plot short', id: 'fold_plot' });
  const indPlot = el('div', { class: 'plot short', id: 'ind_plot' });
  const indRv = el('div', { class: 'plot short', id: 'ind_rv' });

  const toggle = (label, key, value) => el('button', { type: 'button', class: `button ${OPTS[key] === value ? 'on' : ''}`, text: label,
    onclick: () => { OPTS[key] = value; drawAll(); syncButtons(); } });
  const buttons = el('span', { class: 'row' });
  function syncButtons() {
    buttons.replaceChildren(toggle('per night', 'per', 'night'), toggle('per exposure', 'per', 'exposure'),
      el('span', { class: 'hint', text: '· our LBL:' }), toggle('after PCA2D', 'flavour', 'pca2d'), toggle('as delivered', 'flavour', 'delivered'),
      el('span', { class: 'hint', text: '· shown:' }), toggle('2 × (p97 − p3)', 'whole', false), toggle('whole range', 'whole', true));
  }
  syncButtons();
  const legend = el('span', { class: 'row' });

  const pgSelect = el('select', { onchange: () => { OPTS.step = 0; drawPeriodogram(); } });
  // the photometric periods go here, once read (showPhotometry); the
  //   visibility of the year near the top (showVisibility)
  const photSlot = el('div', { style: 'display: contents' });
  const visSlot = el('div', { style: 'display: contents' });
  const notesSlot = el('div', { style: 'display: contents' });
  const gpSlot = el('div', { style: 'display: contents' });
  const stepRow = el('span', { class: 'row' });
  const foldSaid = el('p', { class: 'hint' });
  // the window of the nights under the periodogram, the periodogram of the
  //   indicator chosen, the fold of each instrument alone
  const winPlot = el('div', { class: 'plot win', id: 'win_plot' });
  const winSaid = el('p', { class: 'hint' });
  const indPg = el('div', { class: 'plot short', id: 'ind_pg' });
  const indPgSaid = el('p', { class: 'hint' });
  const eachGrid = el('div', { class: 'fold-grid' });
  const dtempPlot = el('div', { class: 'plot', id: 'dtemp_pg' });
  const dtempSaid = el('p', { class: 'hint' });
  const crxTime = el('div', { class: 'plot', id: 'crx_time' });
  const crxTimeSaid = el('p', { class: 'hint' });
  const crxPg = el('div', { class: 'plot', id: 'crx_pg' });
  const crxPgSaid = el('p', { class: 'hint' });
  const eachSaid = el('p', { class: 'hint' });
  pgSelect.append(el('option', { value: '__all', text: 'every dataset together' }));
  sets.forEach((d, i) => pgSelect.append(el('option', { value: String(i), text: d.label })));
  const periodInput = el('input', { type: 'number', step: 'any', min: '0', placeholder: 'period (d)',
    onchange: (e) => { OPTS.period = Number(e.target.value) || null; drawFold(); } });

  const indSet = el('select', { onchange: () => { OPTS.indset = Number(indSet.value); fillIndicators(); drawIndicator(); } });
  sets.forEach((d, i) => indSet.append(el('option', { value: String(i), text: d.label })));
  const indCol = el('select', { onchange: () => { OPTS.indicator = indCol.value; drawIndicator(); } });

  // our LBL datasets that have both: the distributions side by side
  const both = sets.filter((d) => d.series.pca2d_night && d.series.delivered_night);
  const histPlots = both.map((d) => [d, el('div', { class: 'plot hist', id: `hist_${d.label}` }), el('p', { class: 'hint' })]);
  const table = datasetsTable(data, star.object);
  const problems = data.datasets.filter((d) => d.state === 'failed' || !d.series || !Object.keys(d.series).length);

  view.replaceChildren(el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), el('span', { text: star.object }),
      simbad ? el('a', { class: 'hint', href: `https://simbad.cds.unistra.fr/simbad/sim-id?Ident=${encodeURIComponent(simbad)}`, target: '_blank', text: 'SIMBAD' }) : null], tiles),
    notesSlot,
    visSlot,
    planetsCard(row, (p) => { OPTS.period = p; periodInput.value = sig(p, 7); drawFold(); foldPlot.scrollIntoView({ behavior: 'smooth', block: 'center' }); }),
    ...(row.analyses || []).map(analysisCard),
    card('s12', ['Radial velocities', el('span', { class: 'hint', text: 'each dataset less its median; hollow: more likely an outlier than not; triangles: beyond the plot; click a name in the legend to hide it' }), buttons], rvPlot, legend),
    T ? signalsCard(T, S, (p) => { pgSelect.value = '__all'; OPTS.period = p; periodInput.value = sig(p, 7); drawPeriodogram(); drawFold(); foldPlot.scrollIntoView({ behavior: 'smooth', block: 'center' }); }) : null,
    card('s6', ['Periodogram', pgSelect, stepRow, el('span', { class: 'hint', text: `${S ? 'what ln L gains with a sinusoid, the nights a mixture of good ones and outliers (koloa\'s, an offset and a jitter for each instrument); dashed: 1 % and 0.1 % false alarm, from shuffled nights; every dataset together, one below the other: the data, then less each signal found in turn (green triangle: the one taken off next); click a peak to fold at it' : 'GLS of the nightly velocities (that of the mixture model is being made); dashed: 1 % and 0.1 % false alarm'}${(row.planets || []).length ? '; vertical: the published periods, dotted: their one-day aliases' : ''}` })], pgPlot, winPlot, winSaid),
    card('s6', ['Folded', periodInput, el('span', { class: 'hint', text: 'at the period typed, else the highest peak' })], foldPlot, foldSaid),
    card('s12', ['Periodogram of DTEMP', el('span', { class: 'hint', text: 'LBL\'s temperature indicator (Artigau et al. 2024), night by night, each instrument that has it in its own plot: GLS from 1.1 d to three times its span; dashed: 1 % and 0.1 % false alarm (analytic); dotted green: the signals of the velocities; white: the published planets; pink: the rotation periods' })], dtempPlot, dtempSaid),
    card('s6', ['CRX against time', el('span', { class: 'hint', text: 'LBL\'s chromatic index: the slope of each night\'s velocity against ln(wavelength), in m/s per unit of ln λ; activity moves the velocity differently with wavelength, a companion does not; each instrument in its own plot; squares: season means; triangles: beyond the plot' })], crxTime, crxTimeSaid),
    card('s6', ['Periodogram of CRX', el('span', { class: 'hint', text: 'GLS of the nightly CRX, from 1.1 d to three times its span; dashed: 1 % and 0.1 % false alarm (analytic); dotted green: the signals of the velocities; white: the published planets; pink: the rotation periods' })], crxPg, crxPgSaid),
    card('s12', ['Folded, each signal and each instrument', el('span', { class: 'hint', text: 'each instrument in its own plot so that none hides another; with the search, a row for each of its signals, the other signals taken off' })], eachGrid, eachSaid),
    gpSlot,
    photSlot,
    both.length ? card('s12', ['Velocities as delivered and after PCA2D', el('span', { class: 'hint', text: 'the distribution of the velocities of each instrument about their median, both in the same bins; per night or per exposure as chosen above' })],
      el('div', { class: 'hists' }, histPlots.map(([d, plot, said]) => el('div', {}, el('div', { class: 'label', text: d.label }), plot, said)))) : null,
    card('s4', ['Indicator against time', indSet, indCol], indPlot),
    card('s4', ['Indicator against velocity'], indRv),
    card('s4', ['Periodogram of the indicator'], indPg, indPgSaid),
    card('s12', ['Datasets', el('span', { class: 'hint', text: 'numbers of the nightly series (after PCA2D for our LBL when it ran); the tables are in the GitHub repository' })], table),
    problems.length ? card('s12', ['Not measured'], el('ul', {}, problems.map((d) => el('li', {},
      el('strong', { text: d.label + ': ' }), el('span', { class: 'why', text: d.why || d.state || 'no table' }))))) : null));

  function colourOf(i) { return COLOURS[i % COLOURS.length]; }

  // what the search of the signals says of a dataset's nights
  function foundOf(d, s) {
    if (!S) return null;
    const flavour = d.kind === 'archive' ? 'archive' : (s === d.series[`pca2d_${OPTS.per}`] ? 'pca2d' : 'delivered');
    return S.datasets.find((q) => q.label === d.label && q.flavour === flavour) || null;
  }
  // a dataset's velocities less their median, that of each of its eras
  function levelled(d, s) {
    const { t, v, e, at } = arrays(s);
    const found = foundOf(d, s);
    const eras = (found && found.eras) || [{ first: -Infinity }];
    const era = t.map((x) => { let k = 0; eras.forEach((q, i) => { if (i && x >= q.first - 0.5) k = i; }); return k; });
    const mid = eras.map((_, k) => medianOf(v.filter((_2, i) => era[i] === k)));
    const bad = OPTS.per === 'night' && found && found.outlier ? at.map((i) => found.outlier[i] > 0.5) : t.map(() => false);
    return { t, y: v.map((x, i) => x - mid[era[i]]), e, bad, era };
  }
  function drawRV() {
    const traces = [], more = [], all = [];
    const shown = sets.map((d, i) => [d, i, seriesOf(d, OPTS.per, OPTS.flavour)]).filter((q) => q[2]).map(([d, i, s]) => [d, i, s, levelled(d, s)]).filter((q) => q[3].t.length);
    for (const [d, , , q] of shown) if (!OPTS.hidden.has(d.label)) all.push(...q.y);
    const range = OPTS.whole ? null : cutRange(all);
    for (const [d, i, s, q] of shown) {
      const flavour = d.kind === 'LBL' ? (s === (d.series[`pca2d_${OPTS.per}`]) ? ' (PCA2D)' : ' (delivered)') : '';
      traces.push({ x: q.t, y: q.y, error_y: { type: 'data', array: q.e, visible: true, thickness: 1, width: 0, color: colourOf(i) },
        mode: 'markers', type: 'scatter', name: d.label + flavour, marker: { size: 5, color: colourOf(i), symbol: q.bad.map((b) => (b ? 'circle-open' : 'circle')) },
        visible: OPTS.hidden.has(d.label) ? 'legendonly' : true,
        text: q.t.map((x, k) => rjdToDate(x) + (q.bad[k] ? ', an outlier' : '')), hovertemplate: `${d.label}<br>%{text}<br>rjd %{x:.4f}<br>%{y:.2f} m/s<extra></extra>` });
      if (!OPTS.hidden.has(d.label)) { const far = beyond(q.t, q.y, range, colourOf(i), d.label); if (far) more.push(far); }
    }
    const n = more.reduce((k, q) => k + q.x.length, 0);
    Plotly.react(rvPlot, [...traces, ...more], layout({ xaxis: { title: { text: 'BJD - 2400000', font: { size: 10 } } },
      yaxis: Object.assign({ title: { text: 'velocity - median (m/s)', font: { size: 10 } } }, range ? { range, autorange: false } : { autorange: true }) }), PLOT_CONFIG);
    legend.replaceChildren(el('span', { class: 'hint', text: range ? `drawn over ${sig(range[1] - range[0])} m/s, twice the range of the 3rd to the 97th percentiles; ${n} ${n === 1 ? 'point' : 'points'} beyond` : 'every point drawn' }));
    rvPlot.removeAllListeners && rvPlot.removeAllListeners('plotly_legendclick');
    rvPlot.on('plotly_legendclick', (ev) => {
      const label = shown[ev.curveNumber][0].label;
      if (OPTS.hidden.has(label)) OPTS.hidden.delete(label); else OPTS.hidden.add(label);
      drawRV(); drawFold();
      return false;
    });
  }

  function currentPeriodogram() {
    if (pgSelect.value === '__all') return T ? T.steps[Math.min(OPTS.step, T.steps.length - 1)] : (S ? null : data.together);
    const d = sets[Number(pgSelect.value)];
    const s = seriesOf(d, 'night', OPTS.flavour);
    if (!S) return s && s.periodogram;
    const flavour = d.kind === 'archive' ? 'archive' : (s === d.series.pca2d_night ? 'pca2d' : 'delivered');
    const found = S.datasets.find((q) => q.label === d.label && q.flavour === flavour);
    return found && found.periodogram;
  }

  // the periodograms of the search one below the other: the data, then
  //   less each signal found (a Keplerian, or a trend) in turn
  function drawStack() {
    const steps = T.steps, n = steps.length, gap = 0.035, h = (1 - gap * (n - 1)) / n;
    const tall = Math.max(260, 34 + 118 * n);
    pgPlot.style.height = `${tall}px`;
    const traces = [], shapes = [], notes = [];
    const published = (row.planets || []).filter((p) => p.period);
    const lo = Math.min(...steps.map((q) => q.period[0])), hi = Math.max(...steps.map((q) => q.period[q.period.length - 1]));
    const layoutAxes = {};
    steps.forEach((pg, k) => {
      const ya = k ? `y${k + 1}` : 'y', key = k ? `yaxis${k + 1}` : 'yaxis';
      const top = 1 - k * (h + gap);
      layoutAxes[key] = { domain: [top - h, top], rangemode: 'tozero', title: { text: 'ln L', font: { size: 9 } }, tickfont: { size: 9 }, gridcolor: 'rgba(200,220,255,0.08)' };
      const chosen = OPTS.step === k;
      traces.push({ x: pg.period, y: pg.power, type: 'scatter', mode: 'lines', xaxis: 'x', yaxis: ya, line: { width: 1, color: chosen ? '#62c2ff' : '#4d8fc4' }, showlegend: false,
        customdata: pg.period.map(() => k), hovertemplate: `${k ? `less ${k}` : 'the data'}<br>P %{x:.4f} d<br>ln L +%{y:.1f}<extra></extra>` });
      (pg.levels || []).forEach((y) => shapes.push({ type: 'line', xref: 'paper', x0: 0, x1: 1, yref: ya, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
      const found = T.signals[k];
      if (found && !found.trend) {
        const j = pg.period.reduce((b, x, i) => (Math.abs(Math.log(x / found.period)) < Math.abs(Math.log(pg.period[b] / found.period)) ? i : b), 0);
        traces.push({ x: [found.period], y: [pg.power[j]], xaxis: 'x', yaxis: ya, type: 'scatter', mode: 'markers', showlegend: false, marker: { symbol: 'triangle-down', size: 9, color: '#6ce2ad' },
          customdata: [k], hovertemplate: `signal ${k + 1}: ${sig(found.period, 6)} d, K ${sig(found.k)} m/s<extra></extra>` });
      }
      const what = found ? (found.trend ? `→ ${k + 1}: a trend` : `→ ${k + 1}: ${sig(found.period, 5)} d, ${READ[found.reading] ? READ[found.reading][0] : found.reading}`) : `highest ${sig(pg.best, 5)} d, false alarm ${sig(pg.fap, 2)}: nothing more`;
      notes.push({ text: `${k ? `less ${k}` : 'the data'}: ${what}`, showarrow: false, xref: 'paper', yref: `${ya} domain`, x: 1, y: 1, xanchor: 'right', yanchor: 'top', font: { size: 10, color: found ? '#6ce2ad' : '#a8b4ca' } });
    });
    for (const p of published) {
      if (p.period < lo || p.period > hi) continue;
      shapes.push({ type: 'line', xref: 'x', yref: 'paper', x0: p.period, x1: p.period, y0: 0, y1: 1, line: { width: 1, color: 'rgba(232,238,248,0.45)' } });
      notes.push({ text: p.name.split(' ').pop(), showarrow: false, x: Math.log10(p.period), y: 1, yref: 'paper', xanchor: 'left', yanchor: 'top', font: { size: 10 } });
    }
    Plotly.react(pgPlot, traces, layout(Object.assign({ height: tall, shapes, annotations: notes, hovermode: 'closest', margin: { l: 44, r: 8, t: 6, b: 32 },
      xaxis: { type: 'log', anchor: n > 1 ? `y${n}` : 'y', title: { text: 'period (d)', font: { size: 10 } }, gridcolor: 'rgba(200,220,255,0.08)' } }, layoutAxes)), PLOT_CONFIG);
    pgPlot.removeAllListeners && pgPlot.removeAllListeners('plotly_click');
    pgPlot.on('plotly_click', (ev) => { const q = ev.points[0]; OPTS.step = q.customdata || 0; OPTS.period = q.x; periodInput.value = fmt(OPTS.period, 5); drawStack(); drawFold(); });
    if (!OPTS.period) drawFold();
    drawWindow(lo, hi, 44);
  }

  function drawPeriodogram() {
    stepRow.replaceChildren();
    if (T && pgSelect.value === '__all' && T.steps.length > 1) { drawStack(); return; }
    pgPlot.style.height = '';
    const pg = currentPeriodogram();
    if (pgPlot.layout && pgPlot.layout.height) Plotly.purge(pgPlot);
    if (!pg) { Plotly.react(pgPlot, [], layout({ annotations: [{ text: 'too few nights', showarrow: false, xref: 'paper', yref: 'paper', x: 0.5, y: 0.5 }] }), PLOT_CONFIG); drawWindow(null, null); return; }
    const shapes = ((S ? pg.levels : pg.fap) || []).map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
    const names = [];
    const published = (row.planets || []).filter((p) => p.period);
    const inside = (p) => p >= pg.period[0] && p <= pg.period[pg.period.length - 1];
    for (const p of published) {
      const at = (x, dash, colour) => shapes.push({ type: 'line', yref: 'paper', x0: x, x1: x, y0: 0, y1: 1, line: { dash, width: 1, color: colour } });
      if (inside(p.period)) {
        at(p.period, 'solid', 'rgba(232,238,248,0.7)');
        names.push({ text: p.name.split(' ').pop(), showarrow: false, x: Math.log10(p.period), y: 1, yref: 'paper', xanchor: 'left', yanchor: 'top', font: { size: 10 } });
      }
      // with many planets the aliases would fill the plot
      if (published.length <= 3) dayAliases(p.period).filter(inside).forEach((x) => at(x, 'dot', 'rgba(232,238,248,0.45)'));
    }
    Plotly.react(pgPlot, [{ x: pg.period, y: pg.power, type: 'scatter', mode: 'lines', line: { width: 1, color: '#62c2ff' },
      hovertemplate: `P %{x:.4f} d<br>${S ? 'ln L +%{y:.1f}' : 'power %{y:.3f}'}<extra></extra>` }],
    layout({ shapes, xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } },
      yaxis: { rangemode: 'tozero', title: { text: S ? 'gain of ln L' : 'GLS power', font: { size: 10 } } },
      annotations: [...names, { text: `highest: ${sig(pg.best, 5)} d${S ? `, false alarm ${sig(pg.fap, 2)}` : ''}`, showarrow: false, xref: 'paper', yref: 'paper', x: 1, y: 1, xanchor: 'right', yanchor: 'top', font: { size: 10 } }] }), PLOT_CONFIG);
    pgPlot.removeAllListeners && pgPlot.removeAllListeners('plotly_click');
    pgPlot.on('plotly_click', (ev) => { OPTS.period = ev.points[0].x; periodInput.value = fmt(OPTS.period, 5); drawFold(); });
    if (!OPTS.period) drawFold();
    drawWindow(pg.period[0], pg.period[pg.period.length - 1], 52);
  }

  // the nights of the periodogram shown: those of the search together, or
  //   of the one dataset chosen
  function nightsShown() {
    if (pgSelect.value === '__all') {
      if (T) return T.nights.rjd.slice();
      const t = [];
      sets.forEach((d) => { const s = seriesOf(d, 'night', OPTS.flavour); if (s) t.push(...arrays(s).t); });
      return t;
    }
    const s = seriesOf(sets[Number(pgSelect.value)], 'night', OPTS.flavour);
    return s ? arrays(s).t : [];
  }
  // their window, over the periodogram's range of periods (left: its
  //   margin, so that both axes line up)
  function drawWindow(pmin, pmax, left = 52) {
    const t = nightsShown();
    const W = pmin && pmax ? windowOf(t, pmin, pmax) : null;
    if (!W) {
      Plotly.react(winPlot, [], layout({ annotations: [{ text: 'too few nights', showarrow: false, xref: 'paper', yref: 'paper', x: 0.5, y: 0.5 }] }), PLOT_CONFIG);
      winSaid.textContent = '';
      return;
    }
    // its highest peaks short of the span (beyond, every window tends to 1)
    const top = topPeaks(W.x, W.y, 6, 0.05).filter((i) => W.x[i] < W.span / 3).slice(0, 3);
    const marks = top.map((i) => ({ text: `${sig(W.x[i], 4)} d`, x: Math.log10(W.x[i]), y: W.y[i], showarrow: false, yanchor: 'bottom', font: { size: 9 } }));
    Plotly.react(winPlot, [{ x: W.x, y: W.y, type: 'scatter', mode: 'lines', line: { width: 1, color: '#a8b4ca' }, hovertemplate: 'P %{x:.4f} d<br>window %{y:.3f}<extra></extra>' }],
      layout({ margin: { l: left, r: 8, t: 4, b: 30 }, annotations: marks,
        xaxis: { type: 'log', range: [Math.log10(pmin), Math.log10(pmax)], title: { text: 'period (d)', font: { size: 10 } } },
        yaxis: { range: [0, 1.08], title: { text: 'window', font: { size: 10 } } } }), PLOT_CONFIG);
    winSaid.textContent = `the spectral window of these ${t.length} nights, |Σ exp(2πift)|² / N²: a signal of frequency f also shows at f ± the frequency of each of its peaks (a day, a month, a year; the highest marked)`;
  }

  function drawFold() {
    const pg = currentPeriodogram();
    // by default the first signal that has a period, else the highest peak of
    //   what is left; at a step chosen, its own peak
    const first = T && pgSelect.value === '__all' && !OPTS.step ? T.signals.find((q) => !q.trend) || (T.signals.length ? { period: T.steps[T.steps.length - 1].best } : null) : null;
    const period = OPTS.period || (first && first.period) || (pg && pg.best);
    foldSaid.textContent = '';
    if (!period) { Plotly.react(foldPlot, [], layout(), PLOT_CONFIG); if (T) drawSignalGrid(null); else drawEach([], '', '', null, ''); return; }
    if (T && pgSelect.value === '__all') { foldTogether(period); return; }
    const traces = [], more = [], all = [];
    const shown = [];
    sets.forEach((d, i) => {
      if (OPTS.hidden.has(d.label) || (pgSelect.value !== '__all' && Number(pgSelect.value) !== i)) return;
      const s = seriesOf(d, OPTS.per, OPTS.flavour);
      if (!s) return;
      const q = levelled(d, s);
      if (q.t.length) { shown.push([d, i, q]); all.push(...q.y); }
    });
    const range = OPTS.whole ? null : cutRange(all);
    for (const [d, i, q] of shown) {
      const phase = q.t.map((x) => ((x / period) % 1 + 1) % 1);
      traces.push({ x: phase, y: q.y, error_y: { type: 'data', array: q.e, visible: true, thickness: 1, width: 0, color: colourOf(i) },
        mode: 'markers', type: 'scatter', name: d.label, marker: { size: 5, color: colourOf(i), symbol: q.bad.map((b) => (b ? 'circle-open' : 'circle')) }, showlegend: false,
        hovertemplate: `${d.label}<br>phase %{x:.3f}<br>%{y:.2f} m/s<extra></extra>` });
      const far = beyond(phase, q.y, range, colourOf(i), d.label); if (far) more.push(far);
    }
    Plotly.react(foldPlot, [...traces, ...more], layout({ xaxis: { range: [0, 1], title: { text: `phase at P = ${fmt(period, 5)} d`, font: { size: 10 } } },
      yaxis: Object.assign({ title: { text: 'velocity - median (m/s)', font: { size: 10 } } }, range ? { range, autorange: false } : { autorange: true }) }), PLOT_CONFIG);
    // every dataset shown, each in its own plot, whichever the fold above
    const groups = [];
    sets.forEach((d, i) => {
      if (OPTS.hidden.has(d.label)) return;
      const s = seriesOf(d, OPTS.per, OPTS.flavour);
      if (!s) return;
      const q = levelled(d, s);
      if (!q.t.length) return;
      groups.push({ name: d.label, colour: colourOf(i), x: q.t.map((x) => ((x / period) % 1 + 1) % 1), y: q.y, e: q.e, hollow: q.bad,
        w: q.e.map((v, k) => (q.bad[k] || !(v > 0) ? 0 : 1 / (v * v))), text: q.t.map(rjdToDate) });
    });
    if (T) drawSignalGrid(period);
    else drawEach(groups, `phase at P = ${fmt(period, 5)} d`, 'velocity - median (m/s)', null, OPTS.per === 'night' ? 'nights' : 'exposures');
  }

  // the fold of each instrument alone, all on one scale of velocity, with
  //   its means by tenth of phase (and the signal, when the period is one)
  function drawEach(groups, xtitle, ytitle, curve, unit) {
    if (eachGrid.dataset.mode !== 'each') { clearGrid(); eachGrid.dataset.mode = 'each'; }
    const all = groups.flatMap((g) => g.y);
    let range = OPTS.whole ? null : cutRange(all);
    if (!range && all.length) { const lo = Math.min(...all), hi = Math.max(...all), pad = 0.05 * (hi - lo || 1); range = [lo - pad, hi + pad]; }
    while (eachGrid.children.length > groups.length) { const node = eachGrid.lastChild; Plotly.purge(node); node.remove(); }
    while (eachGrid.children.length < groups.length) eachGrid.append(el('div', { class: 'plot each' }));
    groups.forEach((g, k) => {
      const node = eachGrid.children[k];
      const traces = [{ x: g.x, y: g.y, error_y: { type: 'data', array: g.e, visible: true, thickness: 1, width: 0, color: g.colour }, mode: 'markers', type: 'scatter',
        marker: { size: 5, color: g.colour, symbol: g.hollow.map((b) => (b ? 'circle-open' : 'circle')) }, text: g.text, hovertemplate: `${g.name}, %{text}<br>phase %{x:.3f}<br>%{y:.2f} m/s<extra></extra>` }];
      const far = beyond(g.x, g.y, range, g.colour, g.name);
      if (far) traces.push(far);
      const bins = Array.from({ length: 10 }, () => [0, 0, 0]);
      g.y.forEach((v, n) => { const b = bins[Math.min(9, Math.floor(10 * g.x[n]))]; b[0] += g.w[n]; b[1] += g.w[n] * v; b[2]++; });
      const full = bins.map((b, i) => [b, (i + 0.5) / 10]).filter(([b]) => b[2] > 1 && b[0] > 0);
      traces.push({ x: full.map((q) => q[1]), y: full.map(([b]) => b[1] / b[0]), error_y: { type: 'data', array: full.map(([b]) => 1 / Math.sqrt(b[0])), thickness: 1.5, width: 0, color: INK },
        mode: 'markers', type: 'scatter', marker: { size: 7, symbol: 'square', color: INK, line: { width: 1, color: '#0c1626' } }, hovertemplate: 'mean %{y:.2f} m/s<extra></extra>' });
      if (curve) traces.push({ x: curve.x, y: curve.y, mode: 'lines', type: 'scatter', line: { width: 1.5, color: INK }, hoverinfo: 'skip' });
      Plotly.react(node, traces, layout({ showlegend: false, margin: { l: 44, r: 6, t: 18, b: 30 },
        annotations: [{ text: `<span style="color:${g.colour}">●</span> ${g.name}: ${g.x.length} ${unit}`, xref: 'paper', yref: 'paper', x: 0, y: 1, xanchor: 'left', yanchor: 'bottom', showarrow: false, font: { size: 10 } }],
        xaxis: { range: [0, 1], title: { text: xtitle, font: { size: 10 } } }, yaxis: { range, autorange: false, title: { text: ytitle, font: { size: 10 } } } }), PLOT_CONFIG);
    });
    eachSaid.textContent = groups.length ? `each on the same scale of velocity; white squares: its mean by tenth of phase${curve ? '; line: the signal' : ''}; hollow: an outlier; triangles: beyond the plot` : 'nothing to fold';
  }

  // the nights of the search, at a period: the other signals taken off, the
  //   signal's own sinusoid when the period is one of them, means by tenth
  //   of phase
  function foldTogether(period) {
    const N = T.nights;
    const k = signalAt(period);
    const P = k < 0 ? period : T.signals[k].period;
    const wave = (q, t) => { if (!q.trend) return q.k * Math.cos(2 * Math.PI * ((t - T.tref) / q.period - q.phase)); const x = (t - T.tref) / T.span; return q.poly[0] * x + q.poly[1] * x * x; };
    const off = T.signals.filter((_, j) => j !== k);
    const y = N.rjd.map((t, i) => N.rv[i] - off.reduce((sum, q) => sum + wave(q, t), 0));
    const phase = N.rjd.map((t) => { const x = (t - T.tref) / P - (k < 0 ? 0 : T.signals[k].phase); return ((x % 1) + 1) % 1; });
    const range = OPTS.whole ? null : cutRange(y);
    const traces = [], more = [];
    T.names.forEach((inst, j) => {
      const i = sets.findIndex((d) => (inst.endsWith('_DACE') ? d.label === baseLabel(inst) || d.label === inst.replace('_DACE', '') : d.kind === 'LBL' && d.label === baseLabel(inst)));
      const m = i >= 0 ? i : sets.findIndex((d) => d.label === inst);
      if (m >= 0 && OPTS.hidden.has(sets[m].label)) return;
      const colour = m >= 0 ? colourOf(m) : INK;
      const at = N.inst.map((q, n) => (q === j ? n : -1)).filter((n) => n >= 0);
      const shape = secondEra(inst) && m >= 0 && sets[m].kind === 'LBL' ? 'diamond' : 'circle';
      traces.push({ x: at.map((n) => phase[n]), y: at.map((n) => y[n]), error_y: { type: 'data', array: at.map((n) => N.err[n]), thickness: 1, width: 0, color: colour }, mode: 'markers', type: 'scatter', name: inst,
        marker: { size: 5, color: colour, symbol: at.map((n) => (N.outlier[n] > 0.5 ? `${shape}-open` : shape)) }, text: at.map((n) => rjdToDate(N.rjd[n])), hovertemplate: `${inst}, %{text}<br>phase %{x:.3f}<br>%{y:.2f} m/s<extra></extra>` });
      const far = beyond(at.map((n) => phase[n]), at.map((n) => y[n]), range, colour, inst); if (far) more.push(far);
    });
    const bins = Array.from({ length: 10 }, () => [0, 0, 0]);
    y.forEach((v, n) => { const j = T.jitter[N.inst[n]], w = (1 - N.outlier[n]) / (N.err[n] ** 2 + j * j); const b = bins[Math.min(9, Math.floor(10 * phase[n]))]; b[0] += w; b[1] += w * v; b[2]++; });
    const full = bins.map((b, i) => [b, (i + 0.5) / 10]).filter(([b]) => b[2] > 1 && b[0] > 0);
    traces.push({ x: full.map((q) => q[1]), y: full.map(([b]) => b[1] / b[0]), error_y: { type: 'data', array: full.map(([b]) => 1 / Math.sqrt(b[0])), thickness: 1.5, width: 0, color: INK }, mode: 'markers', type: 'scatter', name: 'mean by tenth', marker: { size: 8, symbol: 'square', color: INK, line: { width: 1, color: '#0c1626' } }, hovertemplate: 'mean %{y:.2f} m/s<extra></extra>' });
    if (k >= 0) { const x = Array.from({ length: 101 }, (_, i) => i / 100); traces.push({ x, y: x.map((f) => T.signals[k].k * Math.cos(2 * Math.PI * f)), mode: 'lines', type: 'scatter', name: 'the signal', line: { width: 2, color: INK }, hoverinfo: 'skip' }); }
    foldSaid.textContent = `the ${T.n} nights of the search, the same spectra never twice${off.length ? `; the ${off.length === 1 ? 'other signal' : `${off.length} other signals`} taken off` : ''}; hollow: an outlier`;
    Plotly.react(foldPlot, [...traces, ...more], layout({ xaxis: { range: [0, 1], title: { text: `phase at P = ${sig(P, 7)} d`, font: { size: 10 } } },
      yaxis: Object.assign({ title: { text: 'velocity (m/s)', font: { size: 10 } } }, range ? { range, autorange: false } : { autorange: true }) }), PLOT_CONFIG);
    drawSignalGrid(period);
  }

  // the search's signal at a period, if any: within 0.2 % or three of its
  //   errors (a published period clicked is seldom the one found exactly)
  function signalAt(period) {
    let best = -1, gap = Infinity;
    T.signals.forEach((q, j) => {
      if (q.trend || !q.period) return;
      const d = Math.abs(q.period - period);
      if (d <= Math.max(2e-3 * q.period, 3 * (q.error || 0)) && d < gap) { best = j; gap = d; }
    });
    return best;
  }
  function waveOf(q, t) {
    if (!q.trend) return q.k * Math.cos(2 * Math.PI * ((t - T.tref) / q.period - q.phase));
    const x = (t - T.tref) / T.span;
    return q.poly[0] * x + q.poly[1] * x * x;
  }
  // the dataset of the page an instrument of the search is (-1: none)
  function setOf(inst) {
    const i = sets.findIndex((d) => (inst.endsWith('_DACE') ? d.label === baseLabel(inst) || d.label === inst.replace('_DACE', '') : d.kind === 'LBL' && d.label === baseLabel(inst)));
    return i >= 0 ? i : sets.findIndex((d) => d.label === inst);
  }
  function clearGrid() {
    for (const node of [...eachGrid.children]) if (node.classList.contains('js-plotly-plot')) Plotly.purge(node);
    eachGrid.replaceChildren();
    eachGrid.style.gridTemplateColumns = '';
    eachGrid.classList.remove('signals');
    eachGrid.dataset.mode = '';
    eachGrid.dataset.key = '';
  }

  // every signal of the search (rows) and every instrument (columns): the
  //   nights of the instrument folded at the signal's period, every other
  //   signal taken off; first a row for the period folded above when it is
  //   none of them (asked 2026-12-16)
  function drawSignalGrid(typed) {
    const N = T.nights;
    const typedAt = typed ? signalAt(typed) : -1;
    const rows = [];
    if (typed && typedAt < 0) rows.push({ k: -1, P: typed, phase: 0, title: `at ${sig(typed, 6)} d, the period folded above (none of the signals): every signal taken off` });
    T.signals.forEach((q, k) => {
      if (q.trend || !q.period) return;
      rows.push({ k, P: q.period, phase: q.phase, title: `s${k + 1}: ${sig(q.period, 6)} d, K ${fmt(q.k, 2)} m/s${q.reading ? `, ${q.reading}` : ''}${q.planet ? `, ${q.planet}` : ''}${k === typedAt ? ' (the fold above)' : ''}` });
    });
    const cols = T.names.map((inst, j) => {
      const m = setOf(inst);
      return { inst, j, m, colour: m >= 0 ? colourOf(m) : INK, at: N.inst.map((q, n) => (q === j ? n : -1)).filter((n) => n >= 0) };
    }).filter((c) => c.at.length && !(c.m >= 0 && OPTS.hidden.has(sets[c.m].label)));
    if (!rows.length || !cols.length) { clearGrid(); eachGrid.dataset.mode = 'signals'; eachSaid.textContent = 'nothing to fold'; return; }
    // the plots are made again only when the rows or the columns change
    //   (destroying a plot whose redraw is pending makes Plotly throw)
    const key = rows.map((r) => `${r.k}:${r.P}`).join('|') + '#' + cols.map((c) => c.inst).join('|');
    if (eachGrid.dataset.mode !== 'signals' || eachGrid.dataset.key !== key) {
      clearGrid();
      eachGrid.dataset.mode = 'signals';
      eachGrid.dataset.key = key;
      eachGrid.classList.add('signals');
      eachGrid.style.gridTemplateColumns = `repeat(${cols.length}, minmax(190px, 1fr))`;
      rows.forEach(() => { eachGrid.append(el('div', { class: 'fold-row-title' })); cols.forEach(() => eachGrid.append(el('div', { class: 'plot each sg' }))); });
    }
    const titles = eachGrid.querySelectorAll('.fold-row-title'), nodes = eachGrid.querySelectorAll('.plot.each.sg');
    const curveX = Array.from({ length: 101 }, (_, i) => i / 100);
    rows.forEach((r, ri) => {
      const y = N.rjd.map((t, n) => N.rv[n] - T.signals.reduce((sum, q, j) => (j === r.k ? sum : sum + waveOf(q, t)), 0));
      const phase = N.rjd.map((t) => { const x = (t - T.tref) / r.P - r.phase; return ((x % 1) + 1) % 1; });
      const values = cols.flatMap((c) => c.at.map((n) => y[n]));
      let range = OPTS.whole ? null : cutRange(values);
      if (!range && values.length) { const lo = Math.min(...values), hi = Math.max(...values), pad = 0.05 * (hi - lo || 1); range = [lo - pad, hi + pad]; }
      titles[ri].textContent = r.title;
      const last = ri === rows.length - 1;
      cols.forEach((c, ci) => {
        const node = nodes[ri * cols.length + ci];
        const x = c.at.map((n) => phase[n]), v = c.at.map((n) => y[n]);
        const shape = secondEra(c.inst) && c.m >= 0 && sets[c.m].kind === 'LBL' ? 'diamond' : 'circle';
        const traces = [{ x, y: v, error_y: { type: 'data', array: c.at.map((n) => N.err[n]), visible: true, thickness: 1, width: 0, color: c.colour }, mode: 'markers', type: 'scatter',
          marker: { size: 4, color: c.colour, symbol: c.at.map((n) => (N.outlier[n] > 0.5 ? `${shape}-open` : shape)) }, text: c.at.map((n) => rjdToDate(N.rjd[n])),
          hovertemplate: `${c.inst}, %{text}<br>phase %{x:.3f}<br>%{y:.2f} m/s<extra></extra>` }];
        const far = beyond(x, v, range, c.colour, c.inst);
        if (far) traces.push(far);
        // means by tenth of phase, weighted as the search weighs the nights
        const bins = Array.from({ length: 10 }, () => [0, 0, 0]);
        c.at.forEach((n, p) => { const w = (1 - N.outlier[n]) / (N.err[n] ** 2 + T.jitter[c.j] ** 2); const b = bins[Math.min(9, Math.floor(10 * x[p]))]; b[0] += w; b[1] += w * v[p]; b[2]++; });
        const full = bins.map((b, i) => [b, (i + 0.5) / 10]).filter(([b]) => b[2] > 1 && b[0] > 0);
        traces.push({ x: full.map((q) => q[1]), y: full.map(([b]) => b[1] / b[0]), error_y: { type: 'data', array: full.map(([b]) => 1 / Math.sqrt(b[0])), thickness: 1.5, width: 0, color: INK },
          mode: 'markers', type: 'scatter', marker: { size: 6, symbol: 'square', color: INK, line: { width: 1, color: '#0c1626' } }, hovertemplate: 'mean %{y:.2f} m/s<extra></extra>' });
        if (r.k >= 0) traces.push({ x: curveX, y: curveX.map((f) => T.signals[r.k].k * Math.cos(2 * Math.PI * f)), mode: 'lines', type: 'scatter', line: { width: 1.5, color: INK }, hoverinfo: 'skip' });
        Plotly.react(node, traces, layout({ showlegend: false, margin: { l: ci ? 30 : 40, r: 4, t: 14, b: last ? 30 : 14 },
          annotations: [{ text: `<span style="color:${c.colour}">●</span> ${c.inst}: ${c.at.length} night${c.at.length > 1 ? 's' : ''}`, xref: 'paper', yref: 'paper', x: 0, y: 1, xanchor: 'left', yanchor: 'bottom', showarrow: false, font: { size: 10 } }],
          xaxis: Object.assign({ range: [0, 1], showticklabels: last }, last ? { title: { text: 'phase (0: largest velocity)', font: { size: 10 } } } : {}),
          yaxis: Object.assign({ range, autorange: false }, ci ? {} : { title: { text: 'm/s', font: { size: 10 } } }) }), PLOT_CONFIG);
      });
    });
    eachSaid.textContent = `the ${T.n} nights of the search; rows: ${rows[0].k < 0 ? 'the period folded above, then ' : ''}each signal, the others taken off; columns: each instrument; one scale of velocity per row; white squares: means by tenth of phase, weighted as the search weighs; line: the signal; hollow: an outlier; diamonds: a second era; triangles: beyond the plot`;
  }

  function fillIndicators() {
    const d = sets[OPTS.indset || 0];
    if (!d) return;
    const s = seriesOf(d, OPTS.per, OPTS.flavour) || {};
    // d3v is not an indicator of activity (the user, 2026-12-15)
    const cols = Object.keys(s.columns || {}).filter((c) => !['rjd', 'vrad', 'svrad', 'd3v'].includes(c) && !/^s[A-Z]|^s(d2v|d3v|dW|fwhm|bis|contrast|rhk|halpha|dlw)$|^sig_|^svrad_/.test(c));
    indCol.replaceChildren(...cols.map((c) => el('option', { value: c, text: c })));
    if (!cols.includes(OPTS.indicator)) OPTS.indicator = cols.find((c) => /^DTEMP\d+$/.test(c)) || cols[0] || null;
    indCol.value = OPTS.indicator || '';
  }

  function errorColumn(cols, name) {
    for (const c of [`s${name}`, `sig_${name}`, `s${name.replace(/^vrad/, 'vrad')}`, name.replace(/^vrad/, 'svrad')]) if (c in cols && c !== name) return c;
    return null;
  }

  function drawIndicator() {
    const d = sets[OPTS.indset || 0];
    const name = OPTS.indicator;
    if (!d || !name) { Plotly.react(indPlot, [], layout(), PLOT_CONFIG); Plotly.react(indRv, [], layout(), PLOT_CONFIG); drawIndicatorPg(); return; }
    const s = seriesOf(d, OPTS.per, OPTS.flavour);
    const ecol = errorColumn(s.columns, name);
    const a = arrays(s, name, ecol || '__none');
    const rv = arrays(s);
    const colour = colourOf(OPTS.indset || 0);
    Plotly.react(indPlot, [{ x: a.t, y: a.v, error_y: { type: 'data', array: a.e, visible: !!ecol, thickness: 1, width: 0, color: colour },
      mode: 'markers', type: 'scatter', marker: { size: 5, color: colour }, hovertemplate: `%{x:.4f}<br>${name} %{y:.4g}<extra></extra>` }],
    layout({ xaxis: { title: { text: 'BJD - 2400000', font: { size: 10 } } }, yaxis: { title: { text: name, font: { size: 10 } } } }), PLOT_CONFIG);
    const byT = new Map(rv.t.map((t, i) => [t, rv.v[i]]));
    const xs = [], ys = [];
    a.t.forEach((t, i) => { if (byT.has(t)) { xs.push(a.v[i]); ys.push(byT.get(t)); } });
    const m = ys.length ? ys.reduce((p, q) => p + q, 0) / ys.length : 0;
    Plotly.react(indRv, [{ x: xs, y: ys.map((y) => y - m), mode: 'markers', type: 'scatter', marker: { size: 5, color: colour },
      hovertemplate: `${name} %{x:.4g}<br>%{y:.2f} m/s<extra></extra>` }],
    layout({ xaxis: { title: { text: name, font: { size: 10 } } }, yaxis: { title: { text: 'velocity - mean (m/s)', font: { size: 10 } } } }), PLOT_CONFIG);
    drawIndicatorPg();
  }

  // the GLS periodogram of the indicator, from 1.1 d to three times its
  //   span, with the signals of the velocities and the published planets
  function drawIndicatorPg() {
    const d = sets[OPTS.indset || 0], name = OPTS.indicator;
    const none = (text) => { Plotly.react(indPg, [], layout({ annotations: text ? [{ text, showarrow: false, xref: 'paper', yref: 'paper', x: 0.5, y: 0.5 }] : [] }), PLOT_CONFIG); indPgSaid.textContent = ''; };
    if (!d || !name) { none(); return; }
    const s = seriesOf(d, OPTS.per, OPTS.flavour);
    const ecol = errorColumn(s.columns, name);
    const a = arrays(s, name, ecol || '__none');
    const span = a.t.length ? Math.max(...a.t) - Math.min(...a.t) : 0;
    const pmin = 1.1, pmax = Math.max(10, 3 * span);
    const g = span > 3 ? glsOf(a.t, a.v, a.e, pmin, pmax) : null;
    if (!g) { none('too few points'); return; }
    const shapes = g.levels.map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
    const notes = [];
    const at = (x, colour, dash, label) => {
      if (!(x >= pmin && x <= pmax)) return;
      shapes.push({ type: 'line', yref: 'paper', x0: x, x1: x, y0: 0, y1: 1, line: { width: 1, dash, color: colour } });
      notes.push({ text: label, showarrow: false, x: Math.log10(x), y: 1, yref: 'paper', xanchor: 'left', yanchor: 'top', font: { size: 9 } });
    };
    (T ? T.signals : []).forEach((q, k) => { if (!q.trend) at(q.period, '#6ce2ad', 'dot', `s${k + 1}`); });
    (row.planets || []).forEach((p) => { if (p.period) at(p.period, 'rgba(232,238,248,0.6)', 'solid', p.name.split(' ').pop()); });
    const top = topPeaks(g.x, g.y, 1)[0];
    if (top !== undefined) notes.push({ text: `highest: ${sig(g.x[top], 5)} d`, showarrow: false, xref: 'paper', yref: 'paper', x: 1, y: 1, xanchor: 'right', yanchor: 'top', font: { size: 10 } });
    Plotly.react(indPg, [{ x: g.x, y: g.y, type: 'scatter', mode: 'lines', line: { width: 1, color: colourOf(OPTS.indset || 0) }, hovertemplate: `${name}<br>P %{x:.4f} d<br>power %{y:.3f}<extra></extra>` }],
      layout({ shapes, annotations: notes, margin: { l: 44, r: 8, t: 6, b: 32 }, xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } },
        yaxis: { rangemode: 'tozero', title: { text: `GLS power, ${name}`, font: { size: 10 } } } }), PLOT_CONFIG);
    indPgSaid.textContent = `${d.label}, ${g.n} ${OPTS.per === 'night' ? 'nights' : 'exposures'}, ${ecol ? `weighted by ${ecol}` : 'equal weights'}; dashed: 1 % and 0.1 % false alarm (analytic, Zechmeister & Kürster 2009); dotted green: the signals of the velocities${(row.planets || []).length ? '; white: the published planets' : ''}`;
  }

  function drawHistograms() {
    const median = medianOf;
    for (const [d, plot, said] of histPlots) {
      const held = [['delivered', 'as delivered', LIMITS.astrometry[0]], ['pca2d', 'after PCA2D', LIMITS.joint[0]]].map(([flavour, title, colour]) => {
        const { v } = arrays(d.series[`${flavour}_${OPTS.per}`]);
        const m = median(v);
        return { title, colour, v: v.map((x) => x - m), stats: d.series[`${flavour}_${OPTS.per}`].stats };
      });
      // the same bins for both: the range of the bulk (what lies beyond is
      //   counted in the last ones), half the smaller robust scatter wide
      const robust = held.map((h) => 1.4826 * median(h.v.map(Math.abs)));
      const reach = Math.max(4 * Math.max(...robust), 1);
      const size = Math.max(Math.min(...robust.filter((x) => x > 0), reach) / 2, reach / 40);
      const n = Math.ceil(reach / size), edge = n * size;
      const x = Array.from({ length: 2 * n }, (_, i) => -edge + (i + 0.5) * size);
      let out = 0;
      const traces = held.map((h) => {
        const y = new Array(2 * n).fill(0);
        h.v.forEach((one) => { if (Math.abs(one) > edge) out++; y[Math.min(2 * n - 1, Math.max(0, Math.floor((one + edge) / size)))]++; });
        return { type: 'scatter', mode: 'lines', x, y, name: h.title, line: { shape: 'hvh', width: 2, color: h.colour }, fill: 'tozeroy', fillcolor: `rgba(${[1, 3, 5].map((i) => parseInt(h.colour.slice(i, i + 2), 16)).join(',')},0.18)`, hovertemplate: `${h.title}<br>%{x:.1f} m/s: %{y}<extra></extra>` };
      });
      Plotly.react(plot, traces, layout({ margin: { l: 34, r: 6, t: 6, b: 32 }, xaxis: { range: [-edge, edge], title: { text: 'velocity - median (m/s)', font: { size: 10 } } },
        yaxis: { rangemode: 'tozero', title: { text: OPTS.per === 'night' ? 'nights' : 'exposures', font: { size: 10 } } } }), PLOT_CONFIG);
      said.textContent = held.map((h, i) => `${h.title}: ${h.v.length} points, rms ${fmt(h.stats.rms, 2)}, robust ${fmt(robust[i], 2)}, median error ${fmt(h.stats.median_err, 2)} m/s`).join(' · ')
        + (out ? ` · ${out} beyond the plot, in its end bins` : '');
    }
  }

  // the nightly series of one column (DTEMP, CRX) of every dataset that
  //   has it: the dataset, its index, the column, its times, values, errors
  function columnOf(find) {
    const got = [];
    sets.forEach((d, i) => {
      const s = seriesOf(d, 'night', OPTS.flavour);
      const col = s && find(Object.keys(s.columns || {}));
      if (!col) return;
      const a = arrays(s, col, errorColumn(s.columns, col) || '__none');
      if (a.t.length) got.push({ d, i, col, a });
    });
    return got;
  }
  function emptyPlot(plot, said, text) {
    plot.style.height = '60px';
    Plotly.react(plot, [], layout({ margin: { l: 8, r: 8, t: 4, b: 4 }, xaxis: { visible: false }, yaxis: { visible: false },
      annotations: [{ text, showarrow: false, xref: 'paper', yref: 'paper', x: 0.5, y: 0.5 }] }), PLOT_CONFIG);
    said.textContent = '';
  }
  const isDtemp = (cols) => cols.find((c) => /^DTEMP\d+$/.test(c));
  const isCrx = (cols) => cols.find((c) => c === 'CRX');

  // a column of every dataset against time, one below the other: the
  //   nights, the means of each season (nights less than 60 d apart), the
  //   range that of the velocities (twice the 3rd to 97th percentiles)
  function drawStackedSeries(plot, said, find, unit, empty) {
    const got = columnOf(find).filter((q) => q.a.t.length >= 3);
    if (!got.length) { emptyPlot(plot, said, empty); return; }
    const n = got.length, gap = 0.12, h = (1 - gap * (n - 1)) / n;
    plot.style.height = `${Math.max(230, 60 + 165 * n)}px`;
    const traces = [], notes = [], axes = {};
    let far = 0;
    got.forEach(({ d, i, col, a }, k) => {
      const ya = k ? `y${k + 1}` : 'y', top = 1 - k * (h + gap), colour = colourOf(i);
      const m = medianOf(a.v), v = a.v.map((x) => x - m);
      const range = cutRange(v);
      axes[k ? `yaxis${k + 1}` : 'yaxis'] = Object.assign({ domain: [top - h, top], title: { text: unit, font: { size: 9 } }, tickfont: { size: 9 }, gridcolor: 'rgba(200,220,255,0.08)', zeroline: true, zerolinecolor: 'rgba(200,220,255,0.25)' },
        range ? { range, autorange: false } : {});
      traces.push({ x: a.t, y: v, error_y: { type: 'data', array: a.e, thickness: 0.6, width: 0, color: colour }, mode: 'markers', type: 'scatter', xaxis: 'x', yaxis: ya, showlegend: false,
        marker: { size: 3, color: colour, opacity: 0.55 }, hovertemplate: `${d.label} ${col}<br>%{x:.3f}<br>%{y:.2f} ${unit} (less the median)<extra></extra>` });
      const out = beyond(a.t, v, range, colour, `${d.label} ${col}`, unit);
      if (out) { out.xaxis = 'x'; out.yaxis = ya; traces.push(out); far += out.x.length; }
      // the seasons: weighted means, the error the larger of the formal one
      //   and the scatter of the nights
      const order = a.t.map((_, j) => j).sort((p, q) => a.t[p] - a.t[q]);
      const groups = [];
      order.forEach((j) => { const g = groups[groups.length - 1]; if (g && a.t[j] - a.t[g[g.length - 1]] < 60) g.push(j); else groups.push([j]); });
      const sx = [], sy = [], se = [];
      groups.filter((g) => g.length >= 3).forEach((g) => {
        const w = g.map((j) => (a.e[j] > 0 ? 1 / (a.e[j] * a.e[j]) : 1));
        const sw = w.reduce((p, q) => p + q, 0);
        const mean = g.reduce((p, j, q) => p + w[q] * v[j], 0) / sw;
        const rms = Math.sqrt(g.reduce((p, j) => p + (v[j] - mean) ** 2, 0) / g.length);
        sx.push(g.reduce((p, j) => p + a.t[j], 0) / g.length); sy.push(mean); se.push(Math.max(1 / Math.sqrt(sw), rms / Math.sqrt(g.length)));
      });
      traces.push({ x: sx, y: sy, error_y: { type: 'data', array: se, thickness: 1.5, width: 0, color: INK }, mode: 'lines+markers', type: 'scatter', xaxis: 'x', yaxis: ya, showlegend: false,
        line: { width: 1, color: INK }, marker: { size: 7, symbol: 'square', color: colour, line: { width: 1, color: INK } }, hovertemplate: `${d.label} season mean<br>%{x:.0f}<br>%{y:.2f} ${unit}<extra></extra>` });
      notes.push({ text: `${d.label} ${col}, ${a.t.length} nights, ${sx.length} seasons, median ${sig(m, 3)} ${unit}`, showarrow: false, xref: 'paper', yref: `${ya} domain`, x: 0, y: 1.01, xanchor: 'left', yanchor: 'bottom', font: { size: 10 } });
    });
    Plotly.react(plot, traces, layout(Object.assign({ annotations: notes, hovermode: 'closest', margin: { l: 44, r: 8, t: 22, b: 32 },
      xaxis: { anchor: n > 1 ? `y${n}` : 'y', title: { text: 'BJD - 2400000', font: { size: 10 } }, gridcolor: 'rgba(200,220,255,0.08)' } }, axes)), PLOT_CONFIG);
    said.textContent = `${OPTS.flavour === 'pca2d' ? 'after PCA2D' : 'as delivered'} (as chosen above), each dataset less its median${far ? `; ${far} night${far > 1 ? 's' : ''} beyond the plot` : ''}`;
  }

  // the GLS of a column of every dataset that has it, one below the other
  function drawStackedPg(plot, said, find, what, empty) {
    const got = [];
    columnOf(find).forEach(({ d, i, col, a }) => {
      const span = Math.max(...a.t) - Math.min(...a.t);
      const g = span > 3 ? glsOf(a.t, a.v, a.e, 1.1, Math.max(10, 3 * span)) : null;
      if (g) got.push({ d, i, col, g });
    });
    if (!got.length) { emptyPlot(plot, said, empty); return; }
    const n = got.length, gap = 0.12, h = (1 - gap * (n - 1)) / n;
    const hi = Math.max(...got.map((q) => q.g.x[q.g.x.length - 1]));
    plot.style.height = `${Math.max(230, 60 + 165 * n)}px`;
    const traces = [], shapes = [], notes = [], axes = {};
    const marks = [];
    (T ? T.signals : []).forEach((q, k) => { if (!q.trend) marks.push([q.period, '#6ce2ad', 'dot', `s${k + 1}`]); });
    (row.planets || []).forEach((p) => { if (p.period) marks.push([p.period, 'rgba(232,238,248,0.6)', 'solid', p.name.split(' ').pop()]); });
    groupPeriods((row.rotation || []).filter((q) => !q.doubt)).forEach((q) => marks.push([q.period, '#ff7a90', 'dash', 'rot']));
    got.forEach(({ d, i, col, g }, k) => {
      const ya = k ? `y${k + 1}` : 'y', top = 1 - k * (h + gap);
      axes[k ? `yaxis${k + 1}` : 'yaxis'] = { domain: [top - h, top], rangemode: 'tozero', title: { text: 'power', font: { size: 9 } }, tickfont: { size: 9 }, gridcolor: 'rgba(200,220,255,0.08)' };
      traces.push({ x: g.x, y: g.y, type: 'scatter', mode: 'lines', xaxis: 'x', yaxis: ya, line: { width: 1, color: colourOf(i) }, showlegend: false, hovertemplate: `${d.label} ${col}<br>P %{x:.4f} d<br>power %{y:.3f}<extra></extra>` });
      g.levels.forEach((y) => shapes.push({ type: 'line', xref: 'paper', x0: 0, x1: 1, yref: ya, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
      marks.forEach(([x, colour, dash, label]) => {
        if (x < 1.1 || x > hi) return;
        shapes.push({ type: 'line', xref: 'x', yref: `${ya} domain`, x0: x, x1: x, y0: 0, y1: 1, line: { width: 1, dash, color: colour } });
        if (!k) notes.push({ text: label, showarrow: false, x: Math.log10(x), xref: 'x', y: 1, yref: `${ya} domain`, xanchor: 'left', yanchor: 'top', font: { size: 9 } });
      });
      // the highest peak, and the longest periods when the power rises to
      //   them above it (a trend or a cycle longer than the data)
      const best = topPeaks(g.x, g.y, 1)[0], last = g.y.length - 1;
      const above = (y) => (y > g.levels[0] ? ', above 1 % false alarm' : '');
      const said1 = best === undefined ? '' : `peak ${sig(g.x[best], 4)} d (${fmt(g.y[best], 2)}${above(g.y[best])})`;
      const end = (best === undefined || g.y[last] > g.y[best]) ? `rises to ${sig(g.x[last], 3)} d (${fmt(g.y[last], 2)}${above(g.y[last])})` : '';
      notes.push({ text: `${d.label} ${col}, ${g.n} nights · ${[said1, end].filter(Boolean).join(' · ')}`,
        showarrow: false, xref: 'paper', yref: `${ya} domain`, x: 0, y: 1.01, xanchor: 'left', yanchor: 'bottom', font: { size: 10 } });
    });
    Plotly.react(plot, traces, layout(Object.assign({ shapes, annotations: notes, hovermode: 'closest', margin: { l: 44, r: 8, t: 22, b: 32 },
      xaxis: { type: 'log', range: [Math.log10(1.1), Math.log10(hi)], anchor: n > 1 ? `y${n}` : 'y', title: { text: 'period (d)', font: { size: 10 } }, gridcolor: 'rgba(200,220,255,0.08)' } }, axes)), PLOT_CONFIG);
    said.textContent = `${OPTS.flavour === 'pca2d' ? 'after PCA2D' : 'as delivered'} (as chosen above); weighted by the errors of ${what}`;
  }
  function drawDtemp() {
    drawStackedPg(dtempPlot, dtempSaid, isDtemp, 'DTEMP', 'no DTEMP for this star yet: rali measures it run by run (Dec 15-16)');
  }
  // CRX (asked 2026-12-16, after GJ 905's 5172 d signal: its CRX follows
  //   the velocity season by season)
  function drawCrx() {
    const empty = 'no CRX: only LBL\'s tables have it (not the archives\' velocities)';
    drawStackedSeries(crxTime, crxTimeSaid, isCrx, 'm/s per ln λ', empty);
    drawStackedPg(crxPg, crxPgSaid, isCrx, 'CRX', empty);
  }

  function drawAll() { drawHistograms(); drawRV(); drawPeriodogram(); drawFold(); drawDtemp(); drawCrx(); fillIndicators(); drawIndicator(); }
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  OPTS.indset = 0;
  drawAll();
  const grid = view.firstElementChild;
  showNotes(name, notesSlot, S, T);
  await showVisibility(name, visSlot);
  await showGP(name, gpSlot, T);
  await showPhotometry(name, row, photSlot, T);
  await showAstro(name, row, grid);
  await showJoint(name, data, grid, (label) => {
    const i = sets.findIndex((d) => d.label === label || (d.kind === 'LBL' && d.label === baseLabel(label)));
    return i < 0 ? null : colourOf(i);
  });
  await showRecovery(name, grid);
}

// the signals of the velocities, one after the other, and what each can be
function signalsCard(T, S, fold) {
  const last = T.steps[T.steps.length - 1];
  const title = ['Signals of the velocities', el('span', { class: 'hint', text: `${T.n} nights of ${T.names.join(', ')} together, ${sig(T.span, 4)} d; one after the other, each under a false-alarm probability of 1 %; a signal is not a planet` })];
  const said = el('p', { class: 'hint', text: `${T.signals.length ? 'What they leave: ' : 'None. '}highest peak ${sig(last.best, 5)} d, false alarm ${sig(last.fap, 2)}. Jitters: ${T.names.map((n, i) => `${n} ${sig(T.jitter[i])}`).join(', ')} m/s; share of outliers ${fmt(100 * T.share, 1)} %.${S.rotation.length ? ` Rotation published: ${[...new Set(S.rotation.map((r) => sig(r.period)))].join(', ')} d.` : ''}` });
  if (!T.signals.length) return card('s12', title, said);
  const head = el('tr', {}, ['period (d)', 'T conj. (BJD)', 'K (m/s)', 'm sin i (M⊕)', 'e', 'gain of ln L', 'false alarm', 'can be', 'what stands for and against it', 'each instrument alone (m/s)', ''].map((h) => el('th', { text: h })));
  const body = T.signals.map((q) => el('tr', {}, el('td', { class: 'num', text: q.trend ? 'a trend' : `${sig(q.period, 7)} ± ${sig(q.error, 2)}` }),
    el('td', { class: 'num', title: 'inferior conjunction: the companion between us and the star, its velocity falling through zero; the one nearest the middle of the data', text: q.t_conj ? `${fmt(q.t_conj, 4)} ± ${sig(q.t_conj_error, 2)}` : '' }),
    el('td', { class: 'num', text: q.trend ? `${sig(q.seen)} over the data` : `${sig(q.k)} ± ${sig(q.k_error, 2)}` }),
    el('td', { class: 'num', title: 'from K, the star\'s mass taken as exact', text: q.msini_error ? `${sig(q.msini)} ± ${sig(q.msini_error, 2)}` : sig(q.msini) }),
    el('td', { class: 'num', title: q.e_fitted ? 'fitted' : 'circular orbit, not fitted (yet)', text: q.trend ? '' : (q.e_fitted ? sig(q.e, 2) : '0 (fixed)') }),
    el('td', { class: 'num', text: fmt(q.gain, 1) }), el('td', { class: 'num', text: sig(q.fap, 2) }),
    el('td', {}, readPill(q.reading)), el('td', { class: 'wrap' }, q.notes.length ? el('ul', { class: 'notes tight' }, q.notes.map((n) => el('li', { text: n.text }))) : el('span', { class: 'hint', text: 'nothing known at this period' })),
    el('td', { class: 'mono' }, q.instruments.map((i) => el('div', { text: `${i.name} ${sig(i.k)} ± ${sig(i.k_error, 2)}` }))),
    el('td', {}, q.trend ? '' : el('button', { type: 'button', class: 'button', text: 'fold', onclick: () => fold(q.period) }))));
  return card('s12', title, el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body))), said);
}

// ── completeness: injection and recovery ──────────────────────────────────
// the share found, one hue from the page's ground (none) to light (all); the
//   four ranges of period are ordered: steps of the same hue
const SHARE_SCALE = [[0, '#0c1626'], [0.25, '#1d4a87'], [0.5, '#3987e5'], [0.75, '#7fb5f2'], [1, '#dcecfd']];
const RANGES = [[1, 10, '#2f6fc4', 'solid'], [10, 100, '#5b9bea', 'dash'], [100, 1000, '#93c1f5', 'dashdot'], [1000, 10000, '#cfe4fc', 'dot']];
const KINDS = { joint: 'velocities with Gaia', velocities: 'velocities alone', gaia: 'Gaia alone' };
const KIND_LIMIT = { joint: 'joint', velocities: 'velocities', gaia: 'astrometry' };
const centresOf = (edges) => edges.slice(1).map((b, i) => Math.sqrt(b * edges[i]));
let SHARES = null;
async function shares() {
  if (!SHARES) SHARES = await decryptJSON('data/completeness.bin');
  return SHARES;
}
// the mean map (0 to 1) of some stars, for one kind of data
function meanMap(stars, kind, C) {
  const np = C.p_edges.length - 1, nm = C.m_edges.length - 1;
  const out = Array.from({ length: np }, () => new Array(nm).fill(0));
  for (const s of stars) for (let i = 0; i < np; i++) for (let j = 0; j < nm; j++) out[i][j] += s.found[kind][i][j] / 100 / stars.length;
  return out;
}
// the share found against the mass, over a range of periods (uniform in log P)
function rangeCurve(map, C, lo, hi) {
  let width = 0;
  const out = new Array(C.m_edges.length - 1).fill(0);
  map.forEach((row, i) => {
    const a = Math.max(C.p_edges[i], lo), b = Math.min(C.p_edges[i + 1], hi);
    if (b <= a * 1.0001) return;
    const w = Math.log(b / a);
    width += w; row.forEach((v, j) => { out[j] += w * v; });
  });
  return out.map((v) => v / width);
}
// the mass from which a share is found (read between the cells, made to grow)
function massAt(curve, masses, level) {
  const up = []; let top = 0;
  for (const v of curve) { top = Math.max(top, v); up.push(top); }
  const down = curve.slice(); for (let i = down.length - 2; i >= 0; i--) down[i] = Math.min(down[i], down[i + 1]);
  const mid = up.map((v, i) => 0.5 * (v + down[i]));
  const j = mid.findIndex((v) => v >= level);
  if (j < 0) return null;
  if (j === 0) return masses[0];
  return masses[j - 1] * (masses[j] / masses[j - 1]) ** ((level - mid[j - 1]) / (mid[j] - mid[j - 1]));
}
function shareAt(curve, masses, m) {
  const j = masses.findIndex((x) => x >= m);
  if (j <= 0) return j < 0 ? curve[curve.length - 1] : curve[0];
  return curve[j - 1] + (curve[j] - curve[j - 1]) * Math.log(m / masses[j - 1]) / Math.log(masses[j] / masses[j - 1]);
}
function drawShareMap(node, map, C, planets, more = []) {
  const p = centresOf(C.p_edges), m = centresOf(C.m_edges);
  const z = m.map((_, j) => map.map((row) => row[j]));
  const traces = [{ type: 'heatmap', x: p.map(Math.log10), y: m.map(Math.log10), z, zmin: 0, zmax: 1, colorscale: SHARE_SCALE, colorbar: { thickness: 10, len: 1, tickformat: '.0%', tickfont: { size: 10 }, outlinewidth: 0 },
    text: m.map((mm) => p.map((pp) => `${sig(pp)} d, ${sig(mm)} M⊕`)), hovertemplate: '%{text}<br>%{z:.0%} found<extra></extra>' }];
  for (const [level, dash] of [[0.1, 'dot'], [0.5, 'solid'], [0.9, 'dash']]) {
    const at = p.map((_, i) => massAt(map[i], m, level));
    traces.push({ type: 'scatter', mode: 'lines', x: p.map(Math.log10), y: at.map((v) => (v === null ? null : Math.log10(v))), name: `${level * 100} % found`, line: { width: level === 0.5 ? 2 : 1, dash, color: '#ffb454' },
      hovertemplate: `${level * 100} % found: %{customdata} M⊕<extra></extra>`, customdata: at.map((v) => sig(v)) });
  }
  if (planets.length) {
    traces.push({ type: 'scatter', mode: 'markers', name: 'published planets', x: planets.map((q) => Math.log10(q.period)), y: planets.map((q) => Math.log10(q.mass)), text: planets.map((q) => `${q.name}: ${sig(q.period, 4)} d, ${sig(q.mass)} M⊕`),
      marker: { symbol: 'diamond', size: 8, color: INK, line: { width: 1.5, color: '#0c1626' } }, hovertemplate: '%{text}<extra></extra>' });
  }
  const ticks = (a, b) => { const v = []; for (let i = Math.ceil(a); i <= Math.floor(b); i++) v.push(i); return { tickvals: v, ticktext: v.map((i) => sig(10 ** i)) }; };
  const lp = C.p_edges.map(Math.log10), lm = C.m_edges.map(Math.log10);
  Plotly.react(node, [...traces, ...more], layout({ xaxis: Object.assign({ range: [lp[0], lp[lp.length - 1]], title: { text: 'period (d)', font: { size: 10 } } }, ticks(lp[0], lp[lp.length - 1])),
    yaxis: Object.assign({ range: [lm[0], lm[lm.length - 1]], title: { text: 'companion mass (M⊕)', font: { size: 10 } } }, ticks(lm[0], lm[lm.length - 1])) }), PLOT_CONFIG);
}
function drawCurves(node, map, C) {
  const m = centresOf(C.m_edges);
  const traces = RANGES.map(([lo, hi, color, dash]) => ({ type: 'scatter', mode: 'lines+markers', x: m, y: rangeCurve(map, C, lo, hi), name: `${lo === 1 ? C.p_edges[0] : lo} to ${hi} d`,
    line: { width: 2, color, dash }, marker: { size: 5, color }, hovertemplate: `${lo} to ${hi} d<br>%{x:.3~g} M⊕: %{y:.0%} found<extra></extra>` }));
  Plotly.react(node, traces, layout({ hovermode: 'closest', shapes: [0.5, 0.9].map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { width: 1, dash: 'dot', color: 'rgba(232,238,248,0.3)' } })),
    xaxis: { type: 'log', title: { text: 'mass injected (M⊕)', font: { size: 10 } } }, yaxis: { range: [-0.02, 1.03], tickformat: '.0%', title: { text: 'share found', font: { size: 10 } } } }), PLOT_CONFIG);
}
const planetsOf = (rows) => rows.flatMap((r) => (r.planets || []).filter((p) => p.period && p.mass_mjup).map((p) => ({ name: p.name, period: p.period, mass: p.mass_mjup * INDEX.mearth_per_mjup })));

let COMP = { sample: 'all', kind: 'joint' };
async function showCompleteness() {
  const view = $('view');
  view.replaceChildren(el('div', { class: 'loading', text: 'completeness: decrypting...' }));
  let C;
  try { C = await shares(); } catch (err) { view.replaceChildren(el('div', { class: 'card' }, el('p', { text: `No completeness yet (${err.message}).` }), el('a', { href: '#/', text: '← all objects' }))); return; }
  const bar = el('span', { class: 'row' });
  const tiles = el('div', { class: 'tiles' });
  const mapPlot = el('div', { class: 'plot tall' }), curvePlot = el('div', { class: 'plot tall' }), kindPlot = el('div', { class: 'plot' });
  const statWrap = el('div', { class: 'table-wrap' }), starWrap = el('div', { class: 'table-wrap' });
  const mapTitle = el('span', { class: 'hint' }), curveTitle = el('span', { class: 'hint' });
  view.replaceChildren(el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), 'Completeness', bar], tiles,
      el('p', { class: 'hint', text: `Injection and recovery: in the real data of each star, companions of random orientation (eccentricities after Kipping 2013) are added to the velocities and to Gaia DR4's transits together, then looked for blindly from 1.1 d to three times the span. Found: above a ${C.fap * 100} % false-alarm level measured on that star, and at the right period. The signals the data hold already are taken off first: this is the completeness for a further companion.` })),
    card('s7', ['Completeness', mapTitle], mapPlot),
    card('s5', ['Injection and recovery', curveTitle], curvePlot),
    card('s7', ['In numbers', el('span', { class: 'hint', text: 'averages over the stars of the sample; periods uniform in log within each range' })], statWrap),
    card('s5', ['What each brings', el('span', { class: 'hint', text: 'the mass from which half of the companions are found, averaged over the sample' })], kindPlot),
    card('s12', ['Star by star', el('span', { class: 'hint', text: 'the mass (M⊕) from which half of the companions are found, velocities with Gaia; the signals found blindly in the real data, before any injection' })], starWrap)));
  const m = centresOf(C.m_edges), p = centresOf(C.p_edges);
  const button = (text, key, value) => el('button', { type: 'button', class: `button ${COMP[key] === value ? 'on' : ''}`, text, onclick: () => { COMP[key] = value; draw(); } });
  function draw() {
    const keep = { all: () => true, census: (s) => s.census, nights: (s) => s.nights }[COMP.sample];
    const stars = C.stars.filter(keep);
    bar.replaceChildren(...Object.entries(SAMPLES).map(([key, [name]]) => button(name, 'sample', key)), el('span', { class: 'hint', text: '· data:' }), ...Object.entries(KINDS).map(([key, name]) => button(name, 'kind', key)));
    if (!stars.length) { tiles.replaceChildren(tile('stars', 0)); return; }
    const map = meanMap(stars, COMP.kind, C);
    const rows = stars.map((s) => INDEX.objects.find((r) => r.object === s.object) || {});
    const planets = planetsOf(rows);
    const signals = stars.reduce((n, s) => n + s.taken.length, 0), known = new Set(stars.flatMap((s) => s.taken.map((t) => t.planet).filter(Boolean)));
    tiles.replaceChildren(tile('stars', stars.length, `of ${INDEX.objects.filter((r) => r.published).length} published; the others follow`), tile('nights of velocities', stars.reduce((n, s) => n + s.n_rv, 0)),
      tile('Gaia transits', stars.reduce((n, s) => n + s.n_gaia, 0)), tile('companions injected', stars.reduce((n, s) => n + s.injections, 0).toLocaleString('en')),
      tile('signals found blindly', signals, `${known.size} are published planets`), tile('published planets', planets.length, 'of these stars, with a mass'));
    mapTitle.textContent = `${KINDS[COMP.kind]}, mean of ${stars.length} stars; diamonds: their published planets`;
    curveTitle.textContent = `share found against the mass, by range of period; ${KINDS[COMP.kind]}`;
    drawShareMap(mapPlot, map, C, planets);
    drawCurves(curvePlot, map, C);
    const masses = [1, 3, 10, 30, 100, 318];
    const head = el('tr', {}, ['period (d)', '50 % found from', '90 % found from', ...masses.map((x) => `${x} M⊕`)].map((h) => el('th', { text: h })));
    const body = RANGES.map(([lo, hi]) => { const c = rangeCurve(map, C, lo, hi); const a = massAt(c, m, 0.5), b = massAt(c, m, 0.9);
      return el('tr', {}, el('td', { class: 'mono', text: `${lo === 1 ? C.p_edges[0] : lo} to ${hi}` }), el('td', { class: 'num', text: a ? `${sig(a)} M⊕` : 'not reached' }), el('td', { class: 'num', text: b ? `${sig(b)} M⊕` : 'not reached' }),
        ...masses.map((x) => { const s = shareAt(c, m, x); return el('td', { class: 'num', title: `the equivalent of ${fmt(s * stars.length, 1)} stars searched completely`, text: `${fmt(100 * s, 0)} % (${fmt(s * stars.length, 1)} ★)` }); })); });
    statWrap.replaceChildren(el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body)), el('p', { class: 'hint', text: '(★: the number of stars searched completely it amounts to; 318 M⊕ is Jupiter)' }));
    const lines = Object.keys(KINDS).map((kind) => { const one = meanMap(stars, kind, C); const y = p.map((_, i) => massAt(one[i], m, 0.5));
      return { type: 'scatter', mode: 'lines+markers', x: p, y, name: KINDS[kind], line: { width: 2, color: LIMITS[KIND_LIMIT[kind]][0] }, marker: { size: 5, color: LIMITS[KIND_LIMIT[kind]][0] }, hovertemplate: `${KINDS[kind]}<br>%{x:.3~g} d: half found from %{y:.3~g} M⊕<extra></extra>` }; });
    Plotly.react(kindPlot, lines, layout({ hovermode: 'closest', xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } }, yaxis: { type: 'log', title: { text: 'mass, half found (M⊕)', font: { size: 10 } } } }), PLOT_CONFIG);
    const at = [3, 30, 300, 3000].map((q) => C.p_edges.findIndex((e, i) => e <= q && q < C.p_edges[i + 1]));
    const sHead = el('tr', {}, ['object', 'host (M☉)', 'nights', 'transits', '3 d', '30 d', '300 d', '3000 d', 'signals found blindly (d)'].map((h) => el('th', { text: h })));
    starWrap.replaceChildren(el('table', { class: 'data' }, el('thead', {}, sHead), el('tbody', {}, stars.map((s) => el('tr', {}, el('td', {}, el('a', { href: `#/o/${encodeURIComponent(s.object)}`, text: s.object })), el('td', { class: 'num', text: fmt(s.mass, 3) }),
      el('td', { class: 'num', text: s.n_rv }), el('td', { class: 'num', text: s.n_gaia }), ...at.map((i) => el('td', { class: 'num', text: s.mass_at.joint['0.5'][i] === null ? '' : sig(s.mass_at.joint['0.5'][i]) })), el('td', {}, s.taken.map(signalBadge)))))));
  }
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  draw();
}
// ── the constraints of the sample as a whole (constraints.py) ─────────────
const pc = (x) => sig(100 * x, 2);
const RATE_TEXT = (r, k) => (!r ? 'no constraint' : k ? `${pc(r['0.5'])} %` : `< ${pc(r['0.95'])} %`);
// what goes under it: the 16 to 84 % of a rate, N, the companions found
const RATE_SUB = (r, k, n) => `${r && k ? `${pc(r['0.16'])} to ${pc(r['0.84'])} · ` : ''}N ${sig(n, 2)} · ${k || 'none'} found`;
const LOG_AXIS = { type: 'log', dtick: 1 };
const MARKS = [[17.1, 'Neptune'], [95.2, 'Saturn'], [317.8, 'Jupiter'], [4131, '13 MJup']];
let CONS = { sample: 'all', kind: 'best', count: 'published', limit: 'gaia', at: 9 };
async function showConstraints() {
  // the colours of the limits' page (LIMITS is defined further down)
  const LIMIT_KINDS = { gaia: ['Gaia alone', LIMITS.astrometry[0]], joint: ['velocities with Gaia', LIMITS.joint[0]] };
  const KIND_COLOUR = { gaia: LIMITS.astrometry[0], joint: LIMITS.joint[0] };
  const view = $('view');
  view.replaceChildren(el('div', { class: 'loading', text: 'constraints: decrypting...' }));
  let C = CACHE['*constraints'];
  if (!C) { try { C = await decryptJSON('data/constraints.bin'); CACHE['*constraints'] = C; } catch (err) { view.replaceChildren(el('div', { class: 'card' }, el('p', { text: `No constraints yet (${err.message}).` }), el('a', { href: '#/', text: '← all objects' }))); return; } }
  const bar = el('span', { class: 'row' }), tiles = el('div', { class: 'tiles' });
  const mapPlot = el('div', { class: 'plot tall' }), limitPlot = el('div', { class: 'plot tall' }), starPlot = el('div', { class: 'plot tall' });
  const rateWrap = el('div', { class: 'table-wrap' }), starWrap = el('div', { class: 'table-wrap' });
  const mapTitle = el('span', { class: 'hint' }), rateBar = el('span', { class: 'row' }), limitBar = el('span', { class: 'row' }), starBar = el('span', { class: 'row' });
  view.replaceChildren(el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), 'Constraints', bar], tiles,
      el('p', { class: 'hint', text: `The sample as a whole. Each star's completeness (injection and recovery: companions of random orientation, eccentricities after Kipping 2013, added to its real data, then looked for blindly at a ${100 * C.fap} % false alarm measured on the star; found when at the right period, in the data and in the same data shuffled, so that a signal they hold under the level does not make light companions found; outliers weighed by a mixture of good points and outliers, nights and Gaia transits alike) is summed: in each cell of period and mass, the number of stars searched completely, N. A star with velocities brings that of velocities with Gaia, the others that of Gaia DR4 alone. The companions found in a box (published planets our data see; signals nothing known explains, with a mass; one a period and a star) give the rate, companions a star, with a uniform prior: Gamma(k + 1, N), its median and 16 to 84 %, or its 95 % bound when none is found (3.0 / N). Masses of the velocities are m sin i.` })),
    card('s7', ['Stars searched completely', mapTitle], mapPlot),
    card('s5', ['Rates of occurrence', rateBar], rateWrap),
    card('s7', ['Limits of each star, over the sample', limitBar], limitPlot),
    card('s5', ['Each star', starBar], starPlot),
    card('s12', ['Star by star', el('span', { class: 'hint', text: 'the mass (M⊕) from which half the companions are found, best data of each star; the 95 % limit of Gaia alone (MCMC); the companions found' })], starWrap)));
  const button = (text, key, value, title) => el('button', { type: 'button', title, class: `button ${CONS[key] === value ? 'on' : ''}`, text, onclick: () => { CONS[key] = value; draw(); } });
  const lp = C.p_edges.map(Math.log10), lm = C.m_edges.map(Math.log10);
  const ticks = (a, b) => { const v = []; for (let i = Math.ceil(a); i <= Math.floor(b); i++) v.push(i); return { tickvals: v, ticktext: v.map((i) => sig(10 ** i)) }; };
  const pAxis = Object.assign({ range: [lp[0], lp[lp.length - 1]], title: { text: 'period (d)', font: { size: 10 } } }, ticks(lp[0], lp[lp.length - 1]));
  const mAxis = Object.assign({ range: [lm[0], lm[lm.length - 1]], title: { text: 'companion mass (M⊕)', font: { size: 10 } } }, ticks(lm[0], lm[lm.length - 1]));
  function draw() {
    const S = C.samples[CONS.sample];
    if (!S.kinds[CONS.kind]) CONS.kind = Object.keys(S.kinds)[0];
    const K = S.kinds[CONS.kind];
    bar.replaceChildren(...Object.entries(C.samples).map(([key, one]) => button(one.said, 'sample', key, `${one.stars} stars`)), el('span', { class: 'hint', text: '· data:' }),
      ...Object.entries(C.kinds).filter(([key]) => S.kinds[key]).map(([key, name]) => button(name, 'kind', key, `${S.kinds[key].stars} stars`)));
    if (!K) { tiles.replaceChildren(tile('stars', 0)); return; }
    const inBox = K.boxes.flatMap((b) => b.found);
    const giants = K.boxes.find((b) => b.pmin === 100 && b.mmin === 100), far = K.boxes.find((b) => b.pmin === 1000 && b.mmin === 1000);
    const counted = (b) => (CONS.count === 'published' ? b.published : b.published + b.unexplained);
    const rateOf = (b) => (CONS.count === 'published' ? b.rate : b.rate_all);
    tiles.replaceChildren(tile('targets', C.targets, 'in the sample: < 0.15 M☉, 20 pc'), tile('with a completeness', S.stars, `${(S.kinds.gaia || {}).stars || 0} from Gaia, ${(S.kinds.joint || {}).stars || 0} with velocities`),
      tile('companions in the grid', inBox.length, `${inBox.filter((q) => q.reading === 'published').length} published, ${inBox.filter((q) => q.reading !== 'published').length} unexplained`),
      giants ? tile('0.3 to 3 MJup, 100 to 1000 d', RATE_TEXT(rateOf(giants), counted(giants)), RATE_SUB(rateOf(giants), counted(giants), giants.n)) : null,
      far ? tile('3 to 31 MJup, 1000 to 10000 d', RATE_TEXT(rateOf(far), counted(far)), RATE_SUB(rateOf(far), counted(far), far.n)) : null);
    // the map: N in each cell, the companions found
    mapTitle.textContent = `${C.kinds[CONS.kind]}, ${K.stars} stars; lines: N = 1 (dotted), 10, 100 (dashed); diamonds: published planets our data see, circles: unexplained`;
    const z = C.m.map((_, j) => K.neff.map((row) => row[j]));
    const top = Math.max(1, ...K.neff.flat());
    const traces = [{ type: 'heatmap', x: C.p.map(Math.log10), y: C.m.map(Math.log10), z, zmin: 0, zmax: top, colorscale: SHARE_SCALE, colorbar: { thickness: 10, len: 1, tickfont: { size: 10 }, outlinewidth: 0, title: { text: 'N', font: { size: 10 } } },
      text: C.m.map((mm) => C.p.map((pp) => `${sig(pp)} d, ${sig(mm)} M⊕`)), hovertemplate: '%{text}<br>N = %{z:.3~g} stars<extra></extra>' },
    ...[[1, 'dot', 1], [10, 'solid', 1.5], [100, 'dash', 1]].map(([n, dash, width]) => ({ type: 'contour', x: C.p.map(Math.log10), y: C.m.map(Math.log10), z, showscale: false,
      contours: { coloring: 'none', start: n, end: n, size: 1, showlabels: false }, line: { width, color: '#ffb454', dash }, hoverinfo: 'skip' }))];
    for (const [reading, symbol, colour] of [['published', 'diamond', INK], ['unexplained', 'circle', '#ffb454']]) {
      const q = C.companions.filter((c) => c.reading === reading && inBox.some((f) => f.object === c.object && f.period === c.period));
      traces.push({ type: 'scatter', mode: 'markers', name: reading, x: q.map((c) => Math.log10(c.period)), y: q.map((c) => Math.log10(c.mass)), customdata: q.map((c) => c.object),
        text: q.map((c) => `${c.object}${c.planet ? ` (${c.planet})` : ''}: ${sig(c.period, 4)} d, ${sig(c.mass)} M⊕${c.msini ? ' (m sin i)' : ''}`),
        marker: { symbol, size: 8, color: colour, line: { width: 1.5, color: '#0c1626' } }, hovertemplate: '%{text}<extra></extra>' });
    }
    Plotly.react(mapPlot, traces, layout({ xaxis: pAxis, yaxis: mAxis, showlegend: false }), PLOT_CONFIG);
    mapPlot.removeAllListeners && mapPlot.removeAllListeners('plotly_click');
    mapPlot.on('plotly_click', (ev) => { const p = ev.points[0]; if (p.customdata) location.hash = `#/o/${encodeURIComponent(p.customdata)}`; });
    // the rates, a box a cell
    rateBar.replaceChildren(el('span', { class: 'hint', text: 'counted:' }), button('published planets', 'count', 'published', 'the planets published that our data see'), button('and unexplained signals', 'count', 'all', 'with the signals nothing known explains: candidates, or false'));
    const head = el('tr', {}, el('th', { text: 'M⊕ \\ days' }), ...C.p_boxes.map(([a, b]) => el('th', { text: `${sig(a)} to ${sig(b)}` })));
    const rows = C.m_boxes.slice().reverse().map(([m0, m1]) => el('tr', {}, el('td', { class: 'mono', text: `${sig(m0)} to ${sig(m1)}`, title: `${sig(m0 / C.mearth_per_mjup, 2)} to ${sig(m1 / C.mearth_per_mjup, 2)} MJup` }),
      ...C.p_boxes.map(([p0]) => { const b = K.boxes.find((q) => q.pmin === p0 && q.mmin === m0); const k = counted(b);
        return el('td', { class: 'num', title: b.found.map((f) => `${f.object}: ${sig(f.period, 4)} d, ${sig(f.mass)} M⊕, ${f.reading}`).join('\n') || 'none found' },
          el('div', { text: RATE_TEXT(rateOf(b), k) }), el('div', { class: 'hint', text: RATE_SUB(rateOf(b), k, b.n) })); })));
    rateWrap.replaceChildren(el('table', { class: 'data rates' }, el('thead', {}, head), el('tbody', {}, rows)),
      el('p', { class: 'hint', text: `Companions a star, in each box (uniform in log P and log M within it). N: stars searched completely; with none found, the 95 % bound; with some, the median, and 16 to 84 % under it; no constraint under ${C.n_min} stars. ${C.kinds[CONS.kind]}. Hover a box for its companions.` }));
    // the limits' spread
    limitBar.replaceChildren(el('span', { class: 'hint', text: '95 % limit of each star (MCMC): median, 25 to 75 % and 10 to 90 % of the stars;' }), ...Object.entries(LIMIT_KINDS).map(([key, [name]]) => button(name, 'limit', key)));
    const L = S.limits[CONS.limit], colour = LIMIT_KINDS[CONS.limit][1];
    const band = (lo, hi, alpha, name) => [{ type: 'scatter', mode: 'lines', x: C.p, y: L[lo], line: { width: 0 }, hoverinfo: 'skip', showlegend: false, connectgaps: false },
      { type: 'scatter', mode: 'lines', x: C.p, y: L[hi], fill: 'tonexty', fillcolor: colour + alpha, line: { width: 0 }, name, hoverinfo: 'skip', connectgaps: false }];
    const lt = [...band('0.1', '0.9', '33', '10 to 90 %'), ...band('0.25', '0.75', '66', '25 to 75 %'),
      { type: 'scatter', mode: 'lines+markers', x: C.p, y: L['0.5'], name: 'median', line: { width: 2, color: colour }, marker: { size: 4, color: colour }, customdata: L.count,
        hovertemplate: '%{x:.3~g} d: median %{y:.3~g} M⊕, %{customdata} stars<extra></extra>' }];
    Plotly.react(limitPlot, lt, layout({ hovermode: 'closest', xaxis: Object.assign({ title: { text: 'period (d)', font: { size: 10 } } }, LOG_AXIS), yaxis: Object.assign({ title: { text: 'mass, 95 % limit (M⊕)', font: { size: 10 } } }, LOG_AXIS),
      shapes: MARKS.map(([m]) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: m, y1: m, line: { width: 1, dash: 'dot', color: 'rgba(232,238,248,0.35)' } })),
      annotations: MARKS.map(([m, name]) => ({ xref: 'paper', x: 1, y: Math.log10(m), text: name, showarrow: false, xanchor: 'right', yanchor: 'bottom', font: { size: 9, color: '#a8b4ca' } })) }), PLOT_CONFIG);
    // each star: the mass half found at one period against its distance
    const at = CONS.at;
    starBar.replaceChildren(el('span', { class: 'hint', text: 'half found from, against the distance; at' }), ...[1, 5, 9, 13].map((i) => button(`${sig(C.p[i], 2)} d`, 'at', i)));
    const mine = C.stars.filter((r) => (CONS.sample !== 'near' || (r.plx || 0) >= 100) && (CONS.sample !== 'velocities' || r.kinds.includes('joint')));
    const pts = [['joint', 'velocities with Gaia'], ['gaia', 'Gaia alone']].map(([key, name]) => {
      const q = mine.filter((r) => (key === 'joint') === r.kinds.includes('joint') && r.half.best && r.half.best[at] !== null && r.plx);
      return { type: 'scatter', mode: 'markers', name, x: q.map((r) => 1000 / r.plx), y: q.map((r) => r.half.best[at]), customdata: q.map((r) => r.object),
        text: q.map((r) => `${r.object}: ${sig(1000 / r.plx)} pc, ${sig(r.mass)} M☉, half found from ${sig(r.half.best[at])} M⊕`), marker: { size: 6, color: KIND_COLOUR[key], line: { width: 1, color: '#0c1626' } }, hovertemplate: '%{text}<extra></extra>' };
    });
    Plotly.react(starPlot, pts, layout({ hovermode: 'closest', xaxis: { title: { text: 'distance (pc)', font: { size: 10 } } }, yaxis: Object.assign({ title: { text: `mass half found at ${sig(C.p[at], 2)} d (M⊕)`, font: { size: 10 } } }, LOG_AXIS),
      shapes: MARKS.map(([m]) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: m, y1: m, line: { width: 1, dash: 'dot', color: 'rgba(232,238,248,0.35)' } })) }), PLOT_CONFIG);
    starPlot.removeAllListeners && starPlot.removeAllListeners('plotly_click');
    starPlot.on('plotly_click', (ev) => { const p = ev.points[0]; if (p.customdata) location.hash = `#/o/${encodeURIComponent(p.customdata)}`; });
    // star by star
    const cols = [1, 5, 9, 13];
    const own = (r) => C.companions.filter((c) => c.object === r.object);
    const value = (x) => (x === null || x === undefined ? '' : x === 'inf' ? 'none' : sig(x));
    const sHead = el('tr', {}, ['object', 'host (M☉)', 'd (pc)', 'data', 'transits', 'nights', ...cols.map((i) => `half, ${sig(C.p[i], 2)} d`), ...cols.map((i) => `95 % Gaia, ${sig(C.p[i], 2)} d`), 'companions found'].map((h) => el('th', { text: h })));
    starWrap.replaceChildren(el('table', { class: 'data' }, el('thead', {}, sHead), el('tbody', {}, mine.map((r) => el('tr', {},
      el('td', {}, el('a', { href: `#/o/${encodeURIComponent(r.object)}`, text: r.object })), el('td', { class: 'num', text: fmt(r.mass, 3) }), el('td', { class: 'num', text: r.plx ? fmt(1000 / r.plx, 2) : '' }),
      el('td', { text: r.kinds.includes('joint') ? 'velocities with Gaia' : 'Gaia alone' }), el('td', { class: 'num', text: r.transits || '' }), el('td', { class: 'num', text: r.nights || '' }),
      ...cols.map((i) => el('td', { class: 'num', text: r.half.best ? value(r.half.best[i]) : '' })), ...cols.map((i) => el('td', { class: 'num', text: r.limits.gaia ? value(r.limits.gaia[i]) : '' })),
      el('td', {}, own(r).map((c) => el('span', { class: `badge ${c.reading === 'published' ? 'planet' : 'odd'}`, title: `${c.reading}; ${c.sources.join(', ')}`, text: `${sig(c.period, 4)} d, ${sig(c.mass)} M⊕` }))))))));
  }
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  draw();
}
function signalBadge(t) {
  const from = { joint: 'velocities and Gaia', velocities: 'velocities', gaia: 'Gaia' }[t.kind];
  return el('span', { class: `badge ${t.planet ? 'planet' : ''}`, title: `${from}: ln L +${fmt(t.gain, 1)}, level ${fmt(t.level, 1)}${t.planet ? `; ${t.planet}, published` : '; no published planet at this period: activity, an alias, a trend, or a candidate'}`,
    text: `${sig(t.period, 4)}${t.planet ? ` (${t.planet.split(' ').pop()})` : ''}` });
}
async function showRecovery(name, grid) {
  if (!INDEX.completeness) return;
  let C;
  try { C = await shares(); } catch (err) { return; }
  const s = C.stars.find((q) => q.object === name);
  if (!s || !grid || !grid.isConnected) return;
  const mapPlot = el('div', { class: 'plot' }), curvePlot = el('div', { class: 'plot' });
  grid.append(
    card('s7', ['Completeness of this star', el('span', { class: 'hint', text: `velocities with Gaia DR4: ${s.injections.toLocaleString('en')} companions injected; dash-dot: half found with Gaia alone and with the velocities alone` }), el('a', { class: 'hint', href: '#/completeness', text: 'the whole sample' })], mapPlot,
      el('p', { class: 'hint' }, 'signals found blindly in the real data, taken off before the injections: ', ...(s.taken.length ? s.taken.map(signalBadge) : ['none']))),
    card('s5', ['Injection and recovery', el('span', { class: 'hint', text: `share found against the mass, by range of period; a short period above the level comes out at its one-day alias ${fmt(100 * s.alias, 0)} % of the time` })], curvePlot));
  const map = s.found.joint.map((row) => row.map((v) => v / 100));
  const p = centresOf(C.p_edges);
  const extra = ['velocities', 'gaia'].map((kind) => ({ type: 'scatter', mode: 'lines', name: `${KINDS[kind]}, half`, x: p.map(Math.log10), y: s.mass_at[kind]['0.5'].map((v) => (v === null ? null : Math.log10(v))),
    line: { width: 1.5, color: kind === 'gaia' ? '#c98500' : LIMITS.velocities[0], dash: 'dashdot' }, hoverinfo: 'skip' }));
  drawShareMap(mapPlot, map, C, planetsOf([INDEX.objects.find((r) => r.object === name) || {}]), extra);
  drawCurves(curvePlot, map, C);
}

// ── Gaia DR4 alone ─────────────────────────────────────────────────────────
// the epoch astrometry of a target as gaia-gui analyses it: the single star,
//   the models compared, the periodogram, and the orbit when there is one
// ── the GP periodogram of the velocities (gpgram.py) ──────────────────────
const GP_KIND = { coherent: ['coherent: as a planet', 'good'], 'quasi-periodic': ['quasi-periodic: as activity', 'warn'], duplicate: ['duplicate (half the frequency)', ''], unclear: ['unclear', ''] };
// the share of the scatter in the first oscillator: every step light enough
//   to be read on the dark background (the user, 2026-12-15: purple on dark
//   blue could not be read)
const FRACTION_SCALE = [[0, '#8fb8ff'], [0.25, '#4fd1c5'], [0.5, '#a3e635'], [0.75, '#ffd166'], [1, '#ff7a90']];
async function showGP(name, slot, T) {
  let G = CACHE[`${name}.gp`];
  if (!G) { try { G = await decryptJSON(`data/${encodeURIComponent(name)}.gp.bin`); CACHE[`${name}.gp`] = G; } catch (err) { return; } }
  if (!slot.isConnected) return;
  const steps = G.steps || [{ removed: [], peaks: G.peaks, plot: G.plot }];
  const grid = el('div', { class: 'gp-grid' });
  const label = (k) => (k ? `less ${steps[k].removed.map((q) => (q.period ? `${sig(q.period, 5)} d` : 'the trend')).join(', ')}` : 'the data');
  const head = el('tr', {}, ['', 'period (d)', 'Δ ln L', 'A₁ (m/s)', 'A₂ (m/s)', 'lifetime (d)', 'share in the first', 'reading', 'what it says'].map((h) => el('th', { text: h })));
  const body = steps.flatMap((st, k) => st.peaks.slice(0, k ? 3 : 4).map((q, i) => { const [word, cls] = GP_KIND[q.kind] || [q.kind, ''];
    return el('tr', {}, el('td', { class: 'hint', text: i ? '' : label(k) }), el('td', { class: 'num', text: sig(q.period, 6) }), el('td', { class: 'num', text: fmt(q.dlnl, 1) }),
      el('td', { class: 'num', text: fmt(q.a1, 2) }), el('td', { class: 'num', text: fmt(q.a2, 2) }), el('td', { class: 'num', text: sig(q.life, 3) }), el('td', { class: 'num', text: `${fmt(100 * q.fraction, 0)} %` }),
      el('td', {}, el('span', { class: `pill ${cls}`, text: word })), el('td', { class: 'wrap', text: q.said })); }));
  put(slot, card('s12', ['GP periodogram', el('span', { class: 'hint', text: `Daspute et al. (2026): at each frequency a Gaussian process of two damped oscillators (at the frequency and twice it, one lifetime), what ln L gains over offsets and jitters; ${G.nights} nights of ${G.names.join(', ')} (${G.outliers_left} outliers of the mixture left out); one below the other: the data, then less each signal of the search in turn; dots: the GP, coloured by the share of the scatter in its first oscillator; grey line: the mixture's periodogram of the same step; dashed: their 1 % and 0.1 % levels (Δ ln L ${G.levels['1%']}, ${G.levels['0.1%']}); green dotted: the signal taken off next` })],
    grid, scrollBox(el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body)))));
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  // a figure a step, two a row (the user: one long strip was too wide for
  //   its height), all on one range of period
  const all = steps.flatMap((st) => st.plot.period);
  const range = [Math.log10(Math.min(...all)), Math.log10(Math.max(...all))];
  const xaxis = { type: 'log', range, title: { text: 'period (d)', font: { size: 10 } }, gridcolor: 'rgba(200,220,255,0.10)' };
  const figure = (title) => { const box = el('div', { class: 'plot gp' }); grid.append(el('div', {}, el('div', { class: 'hint', text: title }), box)); return box; };
  steps.forEach((st, k) => {
    const P = st.plot, top = st.peaks[0];
    const box = figure(`${label(k)}: highest ${sig(top.period, 5)} d, Δ ln L ${fmt(top.dlnl, 1)} (${(GP_KIND[top.kind] || [top.kind])[0]})`);
    const mix = T && T.steps && T.steps[k];
    const traces = [];
    if (mix) traces.push({ x: mix.period, y: mix.power, type: 'scatter', mode: 'lines', name: 'mixture', line: { width: 1, color: 'rgba(232,238,248,0.45)' }, hovertemplate: 'mixture: P %{x:.5~g} d, ln L +%{y:.1f}<extra></extra>' });
    traces.push({ x: P.period, y: P.dlnl, type: 'scatter', mode: 'markers', name: 'GP', customdata: P.period.map((_, i) => [P.a1[i], P.a2[i], P.life[i], P.fraction[i]]),
      marker: { size: 5, color: P.fraction, cmin: 0, cmax: 1.1, colorscale: FRACTION_SCALE, showscale: k === 0, colorbar: { thickness: 8, len: 0.9, tickfont: { size: 9 }, title: { text: 'first', font: { size: 9 } } } },
      hovertemplate: 'P %{x:.5~g} d<br>Δ ln L %{y:.1f}<br>A₁ %{customdata[0]:.2f}, A₂ %{customdata[1]:.2f} m/s<br>lifetime %{customdata[2]:.3~g} d<br>first: %{customdata[3]:.0%}<extra></extra>' });
    const shapes = [G.levels['1%'], G.levels['0.1%']].map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
    const next = steps[k + 1] && steps[k + 1].removed[k];
    if (next && next.period) shapes.push({ type: 'line', x0: next.period, x1: next.period, yref: 'paper', y0: 0, y1: 1, line: { width: 1, dash: 'dot', color: '#6ce2ad' } });
    Plotly.react(box, traces, layout({ showlegend: false, hovermode: 'closest', margin: { l: 40, r: 8, t: 4, b: 30 }, shapes, xaxis, yaxis: { rangemode: 'tozero', title: { text: 'Δ ln L', font: { size: 10 } } } }), PLOT_CONFIG);
  });
  const P0 = steps[0].plot;
  const life = figure('the data: the lifetime of the process at each period; dashed the span, dotted ten spans (coherent above)');
  Plotly.react(life, [{ x: P0.period, y: P0.life, type: 'scatter', mode: 'markers', marker: { size: 4, color: P0.fraction, cmin: 0, cmax: 1.1, colorscale: FRACTION_SCALE }, hovertemplate: 'P %{x:.5~g} d<br>lifetime %{y:.3~g} d<extra></extra>' }],
    layout({ showlegend: false, hovermode: 'closest', margin: { l: 40, r: 8, t: 4, b: 30 }, xaxis, yaxis: { type: 'log', dtick: 1, title: { text: 'lifetime (d)', font: { size: 10 } } },
      shapes: [[G.span, 'dash'], [10 * G.span, 'dot']].map(([y, dash]) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash, width: 1, color: 'rgba(232,238,248,0.6)' } })) }), PLOT_CONFIG);
}

// ── when a target can be observed in a year (visibility.py) ───────────────
const SITE_COLOUR = { CFHT: '#ff7a90', 'La Silla': '#ffb454' };
function visibilityCell(v, site) {
  const q = (v || {})[site];
  if (!q) return el('td', {});
  return el('td', { class: 'num', title: `${site}: ${q.nights} nights of the year with an hour at least above airmass 2 in the dark; ${q.window}; at most ${q.most} h a night`,
    text: q.nights ? `${q.nights}` : 'never' });
}
async function showVisibility(name, slot) {
  let V = CACHE['*visibility'];
  if (!V) { try { V = await decryptJSON('data/visibility.bin'); CACHE['*visibility'] = V; } catch (err) { return; } }
  const mine = V.objects[name];
  if (!mine || !slot.isConnected) return;
  const plot = el('div', { class: 'plot short' });
  const said = V.sites.map((site) => { const q = mine[site]; return `${site}: ${q.nights ? `${q.nights} nights with ${V.min_hours} h at least (${q.window}), at most ${q.most} h on the night of ${q.best}` : 'never above airmass ' + V.airmass}`; }).join(' · ');
  put(slot, card('s12', [`Visibility in ${V.year}`, el('span', { class: 'hint', text: `the hours of each night above airmass ${V.airmass} (30° high) with the Sun below ${V.sun}°; dotted: the dark hours of the night; dates of the evenings` })], plot, el('p', { class: 'hint', text: said })));
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  const traces = [];
  for (const site of V.sites) {
    // every night drawn (Plotly simplifies a line that is nearly straight
    //   into a few chords: corners a month apart, the user saw, 2026-12-15)
    traces.push({ x: V.dates, y: V.dark[site], type: 'scatter', mode: 'lines', name: `${site}, dark hours`, showlegend: false, line: { width: 1, dash: 'dot', color: SITE_COLOUR[site], simplify: false }, hoverinfo: 'skip' });
    traces.push({ x: V.dates, y: mine[site].hours, type: 'scatter', mode: 'lines', name: site, line: { width: 2, color: SITE_COLOUR[site], simplify: false }, fill: 'tozeroy', fillcolor: SITE_COLOUR[site] + '22', customdata: V.dark[site], hovertemplate: `${site}: %{y:.1f} h of %{customdata:.1f} h of dark<extra></extra>` });
  }
  Plotly.react(plot, traces, layout({ hovermode: 'x unified', margin: { l: 40, r: 8, t: 6, b: 28 }, xaxis: { type: 'date', tickformat: '%b', hoverformat: 'the night of %d %b %Y' }, yaxis: { rangemode: 'tozero', title: { text: 'hours', font: { size: 10 } } } }), PLOT_CONFIG);
}

// ── the photometric periods (photometry.py) ───────────────────────────────
// a badge a period (within 5 %), its sources in its title; measured in the
//   light curves here: blue
const MEASURED = /^(TESS|K2|Kepler|ZTF|Gaia (G|BP|RP)$)/;
function groupPeriods(list) {
  const out = [];
  for (const q of list || []) {
    const g = out.find((x) => Math.abs(x.period - q.period) < 0.05 * q.period);
    if (g) g.items.push(q); else out.push({ period: q.period, items: [q] });
  }
  return out;
}
function rotationBadges(list) {
  return groupPeriods(list).map((g) => el('span', { class: `badge ${g.items.every((q) => q.doubt) ? 'odd' : g.items.some((q) => MEASURED.test(q.source)) ? 'lbl' : ''}`,
    title: g.items.map((q) => `${sig(q.period, 4)} d: ${q.source}${q.doubt ? ' (doubtful: TESS\'s drifts)' : ''}`).join('\n'), text: sig(g.period, 3) + (g.items.every((q) => q.doubt) ? '?' : '') }));
}
// what a periodogram has at a period, its half and its double: the highest
//   point within 3 %, against its 1 % level
function peakNear(pg, period, level, unit) {
  if (!pg || !pg.period) return 'not searched';
  let best = null;
  for (const [factor, word] of [[1, ''], [0.5, ' (half the period)'], [2, ' (twice the period)']]) {
    const at = period * factor;
    if (at < pg.period[0] || at > pg.period[pg.period.length - 1]) continue;
    pg.period.forEach((x, i) => { if (Math.abs(x / at - 1) < 0.03 && pg.power[i] !== null && (!best || pg.power[i] > best.power)) best = { period: x, power: pg.power[i], word }; });
  }
  if (!best) return 'out of the periods searched';
  if (level && best.power >= level) return `a peak: ${unit} ${fmt(best.power, 1)} at ${sig(best.period, 4)} d${best.word}, over the 1 % level (${fmt(level, 1)})`;
  if (level && best.power >= 0.6 * level) return `a bump: ${unit} ${fmt(best.power, 1)} at ${sig(best.period, 4)} d${best.word}, under the 1 % level (${fmt(level, 1)})`;
  return `no peak (${unit} ${fmt(best.power, 1)} at most within 3 %${level ? `; 1 % level ${fmt(level, 1)}` : ''})`;
}
async function showPhotometry(name, row, slot, T) {
  if (!Array.isArray(row.rotation)) return;
  let P = CACHE[`${name}.phot`];
  if (!P) { try { P = await decryptJSON(`data/${encodeURIComponent(name)}.phot.bin`); CACHE[`${name}.phot`] = P; } catch (err) { return; } }
  let A = CACHE[`${name}.astro`];
  if (!A && row.astro) { try { A = await decryptJSON(`data/${encodeURIComponent(name)}.astro.bin`); CACHE[`${name}.astro`] = A; } catch (err) { A = null; } }
  if (!slot.isConnected) return;
  const tess = P.tess || {}, k2 = P.k2 || {}, z = P.ztf || {};
  const panels = [];
  if (tess.stacked) panels.push({ name: `TESS, mean of ${tess.sectors} sector${tess.sectors > 1 ? 's' : ''}`, pg: tess.stacked, colour: '#62c2ff', unit: 'power' });
  if (k2.stacked) panels.push({ name: `${k2.mission || 'K2'}, mean of ${k2.sectors}`, pg: k2.stacked, colour: '#4fd1c5', unit: 'power' });
  for (const band of ['zg', 'zr']) if (z[band] && z[band].periodogram) panels.push({ name: `ZTF ${band[1]}, ${z[band].n} points, false alarm ${sig(z[band].fap, 2)}`, pg: z[band].periodogram, colour: band === 'zg' ? '#6ce2ad' : '#ff7a90', unit: 'power' });
  const gp = P.gaia || {};
  for (const band of ['g', 'bp', 'rp']) if (gp[band] && gp[band].periodogram) panels.push({ name: `Gaia DR4 ${band.toUpperCase()}, ${gp[band].n} transits, false alarm ${sig(gp[band].fap, 2)}`, pg: gp[band].periodogram, colour: { g: '#93c5fd', bp: '#62c2ff', rp: '#fda4af' }[band], unit: 'power' });
  const rv = T && T.steps && T.steps[0], gaia = A && A.periodogram;
  const gaiaLevel = A && A.peak && A.peak.levels ? A.peak.levels['1%'] : null;
  if (rv) panels.push({ name: 'radial velocities, every dataset (the data)', pg: rv, colour: '#b48cff', levels: rv.levels, unit: 'ln L' });
  if (gaia) panels.push({ name: 'Gaia DR4 astrometry (single star)', pg: gaia, colour: LIMITS.astrometry[0], levels: gaiaLevel ? [gaiaLevel] : [], unit: 'Δχ²' });
  const groups = groupPeriods(P.periods);
  // what is said of each period
  const head = el('tr', {}, ['period (d)', 'from', 'the velocities', 'their signals', 'Gaia DR4'].map((h) => el('th', { text: h })));
  const body = groups.map((g) => {
    const mine = (T ? T.signals : []).filter((q) => !q.trend && [1, 0.5, 1 / 3, 2].some((f) => Math.abs(q.period / (g.period * f) - 1) < 0.05));
    return el('tr', {}, el('td', { class: 'num', text: sig(g.period, 4) }),
      el('td', { class: 'wrap' }, g.items.map((q) => el('div', { text: `${sig(q.period, 4)} d, ${q.source}${q.how ? ` (${q.how})` : ''}` }))),
      el('td', { class: 'wrap', text: rv ? peakNear(rv, g.period, rv.levels && rv.levels[0], 'ln L') : 'no velocities' }),
      el('td', { class: 'wrap', text: T ? (mine.length ? mine.map((q) => `${sig(q.period, 5)} d (${READ[q.reading] ? READ[q.reading][0] : q.reading})`).join(', ') : 'none there') : '' }),
      el('td', { class: 'wrap', text: gaia ? peakNear(gaia, g.period, gaiaLevel, 'Δχ²') : 'no epochs' }));
  });
  const looked = [['TESS', tess.why || (tess.sectors ? `${tess.sectors} sectors, the period in ${tess.seen || 0} (${tess.significant || 0} with a peak under 0.1 % false alarm)` : '')],
    [k2.mission || 'Kepler/K2', k2.why || (k2.sectors ? `${k2.sectors} parts, the period in ${k2.seen || 0}` : '')],
    ['ZTF', z.why || ['zg', 'zr'].filter((b) => z[b]).map((b) => `${b[1]}: ${z[b].n} points over ${fmt(z[b].span, 0)} d, best ${sig(z[b].period, 5)} d, false alarm ${sig(z[b].fap, 2)}`).join('; ')],
    ['Gaia DR4', gp.why || ['g', 'bp', 'rp'].filter((b) => gp[b]).map((b) => `${b.toUpperCase()}: ${gp[b].n} transits over ${fmt(gp[b].span, 0)} d, best ${sig(gp[b].period, 5)} d, false alarm ${sig(gp[b].fap, 2)}`).join('; ')]];
  const pgPlot = el('div', { class: 'plot' }), foldWrap = el('div', { class: 'folds' });
  const parts = (tess.parts || []).concat((k2.parts || []).map((q) => Object.assign({ k2: true }, q)));
  const partTable = parts.length ? scrollBox(el('table', { class: 'data' }, el('thead', {}, el('tr', {}, ['sector', 'points', 'best (d)', 'false alarm', 'amplitude (ppt)', 'outliers'].map((h) => el('th', { text: h })))),
    el('tbody', {}, parts.map((q) => el('tr', {}, el('td', { text: q.name }), el('td', { class: 'num', text: q.n }), el('td', { class: 'num', text: sig(q.period, 5) }), el('td', { class: 'num', text: sig(q.fap, 2) }), el('td', { class: 'num', text: fmt(q.amp, 2) }), el('td', { class: 'num', text: `${fmt(100 * q.outliers, 1)} %` })))))) : null;
  put(slot,
    card('s12', ['Photometric periods', el('span', { class: 'hint', text: `the literature (VizieR's catalogues, SIMBAD, CARMENES), TESS, Kepler/K2, ZTF, Gaia DR4's epoch photometry; each light curve weighed by a mixture of good points and outliers (flares), then Lomb-Scargle; TIC ${P.tic || 'unknown'}; made ${(P.made || '').slice(0, 16).replace('T', ' ')}` })],
      groups.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, body))) : el('p', { class: 'hint', text: 'No period: none published, none found in the light curves.' }),
      el('ul', { class: 'notes' }, looked.filter(([, t]) => t).map(([k, t]) => el('li', {}, el('strong', { text: `${k}: ` }), el('span', { text: t })))), partTable),
    panels.length ? card('s7', ['Periodograms, one below the other', el('span', { class: 'hint', text: 'the light curves, then the velocities and Gaia; vertical: the periods of the table (solid) and their halves (dotted); dashed: 1 % false alarm' })], pgPlot) : null,
    card('s5', ['Light curves, folded', el('span', { class: 'hint', text: 'at the period each found; squares: mean in bins of phase' })], foldWrap));
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  if (panels.length) {
    const n = panels.length, gap = 0.04, h = (1 - gap * (n - 1)) / n, tall = Math.max(260, 40 + 110 * n);
    pgPlot.style.height = `${tall}px`;
    const traces = [], shapes = [], notes = [], axes = {};
    panels.forEach((q, k) => {
      const ya = k ? `y${k + 1}` : 'y', top = 1 - k * (h + gap);
      axes[k ? `yaxis${k + 1}` : 'yaxis'] = { domain: [top - h, top], rangemode: 'tozero', title: { text: q.unit, font: { size: 9 } }, tickfont: { size: 9 }, gridcolor: 'rgba(200,220,255,0.08)' };
      traces.push({ x: q.pg.period, y: q.pg.power, xaxis: 'x', yaxis: ya, type: 'scatter', mode: 'lines', line: { width: 1, color: q.colour }, showlegend: false, connectgaps: false, hovertemplate: `${q.name}<br>P %{x:.4~g} d<br>%{y:.3~g}<extra></extra>` });
      (q.levels || []).slice(0, 1).forEach((y) => shapes.push({ type: 'line', xref: 'paper', x0: 0, x1: 1, yref: ya, y0: y, y1: y, line: { dash: 'dash', width: 1, color: '#ffb454' } }));
      notes.push({ text: q.name, showarrow: false, xref: 'paper', yref: `${ya} domain`, x: 1, y: 1, xanchor: 'right', yanchor: 'top', font: { size: 10, color: q.colour } });
    });
    groups.forEach((g, i) => {
      shapes.push({ type: 'line', xref: 'x', yref: 'paper', x0: g.period, x1: g.period, y0: 0, y1: 1, line: { width: 1, color: 'rgba(232,238,248,0.55)' } });
      if (i === 0) shapes.push({ type: 'line', xref: 'x', yref: 'paper', x0: g.period / 2, x1: g.period / 2, y0: 0, y1: 1, line: { width: 1, dash: 'dot', color: 'rgba(232,238,248,0.4)' } });
    });
    Plotly.react(pgPlot, traces, layout(Object.assign({ height: tall, shapes, annotations: notes, hovermode: 'closest', margin: { l: 44, r: 8, t: 6, b: 32 },
      xaxis: { type: 'log', anchor: n > 1 ? `y${n}` : 'y', title: { text: 'period (d)', font: { size: 10 } }, gridcolor: 'rgba(200,220,255,0.08)' } }, axes)), PLOT_CONFIG);
  }
  const folds = [];
  if (tess.fold) folds.push(['TESS', tess.period, tess.fold, '#62c2ff']);
  if (k2.fold) folds.push([k2.mission || 'K2', k2.period, k2.fold, '#4fd1c5']);
  for (const band of ['zg', 'zr']) if (z[band] && z[band].fold) folds.push([`ZTF ${band[1]}`, z[band].period, z[band].fold, band === 'zg' ? '#6ce2ad' : '#ff7a90']);
  for (const band of ['g', 'rp']) if (gp[band] && gp[band].fold && gp[band].fap < 0.01) folds.push([`Gaia ${band.toUpperCase()}`, gp[band].period, gp[band].fold, band === 'g' ? '#93c5fd' : '#fda4af']);
  if (!folds.length) { foldWrap.append(el('p', { class: 'hint', text: 'No light curve.' })); return; }
  for (const [what, period, F, colour] of folds) {
    const plot = el('div', { class: 'plot short' });
    foldWrap.append(el('div', {}, el('div', { class: 'hint', text: `${what} at ${sig(period, 5)} d` }), plot));
    const centres = F.bins.map((_, i) => (i + 0.5) / F.bins.length);
    Plotly.react(plot, [{ x: F.phase, y: F.y, type: 'scatter', mode: 'markers', marker: { size: 3, color: colour, opacity: 0.45 }, hoverinfo: 'skip', showlegend: false },
      { x: centres, y: F.bins, type: 'scatter', mode: 'markers', marker: { symbol: 'square', size: 6, color: INK }, showlegend: false, hovertemplate: 'phase %{x:.2f}<br>%{y:.2f} ppt<extra></extra>' }],
    layout({ margin: { l: 40, r: 6, t: 4, b: 30 }, xaxis: { range: [0, 1], title: { text: 'phase', font: { size: 10 } } },
      yaxis: { title: { text: 'flux (ppt)', font: { size: 10 } }, range: (() => { const v = F.bins.filter((x) => x !== null); if (!v.length) return undefined; const lo = Math.min(...v), hi = Math.max(...v), pad = Math.max(3 * (hi - lo), 1); return [lo - pad, hi + pad]; })() } }), PLOT_CONFIG);
  }
}

async function showAstroOnly(name, row) {
  const view = $('view');
  const c = row.census || {};
  const grid = el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), el('span', { text: name }), el('a', { class: 'hint', href: `https://simbad.cds.unistra.fr/simbad/sim-id?Ident=${encodeURIComponent(c.name || name)}`, target: '_blank', text: 'SIMBAD' })],
      el('div', { class: 'tiles' }, tile('object', name, c.name && c.name !== name ? c.name : null), tile('spectral type', row.spt), tile('mass', c.mass ? `${fmt(c.mass, 3)} M☉` : 'brown dwarf', `${(c.members || []).join(' + ')} (Kirkpatrick et al. 2024)`),
        tile('distance', dist(row.plx) ? `${fmt(dist(row.plx), 2)} pc` : null), tile('velocities', row.stage && row.stage !== 'nothing' ? 'to come' : 'none', row.stage && row.stage !== 'nothing' ? 'being measured' : 'no spectra of ours nor public velocities'), rejectedTile(row.rejected))));
  const visSlot = el('div', { style: 'display: contents' }), photSlot = el('div', { style: 'display: contents' });
  const notesSlot = el('div', { style: 'display: contents' });
  grid.append(notesSlot, visSlot);
  showNotes(name, notesSlot, null, null);
  put(grid, planetsCard(row, null));
  grid.append(photSlot);
  view.replaceChildren(grid);
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  await showVisibility(name, visSlot);
  await showPhotometry(name, row, photSlot, null);
  await showAstro(name, row, grid);
}

async function showAstro(name, row, grid) {
  if (!row.astro) return;
  let A = CACHE[`${name}.astro`];
  if (!A) { try { A = await decryptJSON(`data/${encodeURIComponent(name)}.astro.bin`); CACHE[`${name}.astro`] = A; } catch (err) { return; } }
  if (!grid.isConnected || !A.params) return;
  const acc = A.acceleration || {}, O = A.orbit, p = A.params;
  const pm = (v, d = 3) => `${fmt(v.value, d)} ± ${fmt(v.error, d)}`;
  const tiles = el('div', { class: 'tiles' },
    tile('Gaia DR4', A.source_id, A.origin), tile('transits', A.transits, `${A.ccds} CCDs over ${fmt(A.baseline_d, 0)} d`), tile('G', fmt(A.g_mag, 2)),
    tile('parallax', `${pm(p.parallax)} mas`, 'from the epochs'), tile('proper motion', `${fmt(p.pmra.value, 2)}, ${fmt(p.pmdec.value, 2)}`, 'mas/yr'),
    tile('jitter', `${fmt(A.jitter, 3)} mas`, `per transit; its error ${fmt(A.transit_error, 3)}`), tile('RUWE', A.ruwe ? fmt(A.ruwe, 2) : null, 'of Gaia DR4'),
    tile('highest peak', `${sig(A.peak.period, 4)} d`, `false alarm ${sig(A.peak.fap, 2)}`),
    tile('acceleration', `${sig(acc.total)} ± ${sig(acc.error, 2)}`, `mas/yr²: ${fmt(acc.sigma, 1)} σ; below ${sig(acc.below)} at 95 %`), tile('host mass', A.host_msun ? `${sig(A.host_msun)} M☉` : 'none', A.host_note));
  const verdict = O ? el('span', { class: 'pill warn', text: `an orbit at ${sig(O.signals[0].elements.P.best, 4)} d` }) : (acc.sigma >= 3 ? el('span', { class: 'pill warn', text: `an acceleration, ${fmt(acc.sigma, 1)} σ` }) : el('span', { class: 'pill', text: 'a single star fits' }));
  const pdfs = Object.entries(A.pdfs || {}).map(([what, file]) => el('button', { type: 'button', class: 'button', text: `${what.replace('_', ' ')} PDF`, onclick: () => openReport(file) }));
  const says = [];
  for (const b of A.beside || []) says.push(b.pull === null ? `${b.name} is its companion in the census, which does not say how far it is.` : `${b.name}${b.mass ? ` (${sig(b.mass)} M☉)` : ''} is ${sig(b.sep)}″ away (${fmt(b.au, 0)} au): it can accelerate this one by ${sig(b.pull, 2)} mas/yr² at most.`);
  if (A.blend) says.push(A.blend.text ? `Blendometer: ${A.blend.text}.` : `Blendometer: ${A.blend.why}.`);
  for (const c of A.gaia.candidates) says.push(`Gaia's list of exoplanet candidates: ${[c.id, c.confirmed, c.known, c.comments].filter(Boolean).join(', ')}.`);
  for (const o of A.gaia.orbits) says.push(`Gaia's own solution: ${o.type}${o.orbits.map((q) => `, P ${sig(q.P, 4)} d, e ${sig(q.e, 2)}`).join('')}.`);
  if (!says.length) says.push('No known star beside it, nothing in Gaia\'s own lists of candidates and orbits of several components.');
  says.push(`An orbit: ${A.said}.`);
  const WORDS = { '6p': 'single star', acc: '+ acceleration', jerk: '+ acceleration and jerk' };
  const models = el('table', { class: 'data' }, el('thead', {}, el('tr', {}, ['model', 'parameters', 'jitter (mas)', 'Δχ²', 'ΔBIC', 'significance'].map((h) => el('th', { text: h })))),
    el('tbody', {}, A.models.map((m) => el('tr', {}, el('td', { text: WORDS[m.model] || m.model }), el('td', { class: 'num', text: m.n_params }), el('td', { class: 'num', text: fmt(m.jitter, 3) }), el('td', { class: 'num', text: m.dchi2 ? fmt(m.dchi2, 1) : '' }), el('td', { class: 'num', text: m.dbic ? fmt(m.dbic, 1) : '' }), el('td', { class: 'num', text: m.sigma ? `${fmt(m.sigma, 1)} σ` : '' })))));
  const residPlot = el('div', { class: 'plot short' }), pgPlot = el('div', { class: 'plot short' }), limitPlot = el('div', { class: 'plot' });
  const skyPlot = el('div', { class: 'plot' }), foldPlot = el('div', { class: 'plot' }), radecPlot = el('div', { class: 'plot' });
  const orbitCards = [];
  if (O) {
    const E = O.signals[0].elements, M = (O.mcmc && O.mcmc.stats) || {};
    const rows = [['P', 'period', 'd'], ['e', 'eccentricity', ''], ['a0', 'orbit of the photocentre', 'mas'], ['i', 'inclination', '°'], ['Mc', 'companion, if dark', 'M♃'], ['a_rel', 'relative semi-major axis', 'au'], ['Omega', 'node', '°'], ['omega', 'periastron', '°'], ['T_peri', 'time of periastron', 'yr']];
    const span = (q, k) => (q ? `${sig(q[k], k === 'best' && q.best > 2000 && q.best < 2100 ? 7 : 4)}${q.lo !== undefined ? ` (${sig(q.lo, q.lo > 2000 && q.lo < 2100 ? 7 : 4)} to ${sig(q.hi, q.hi > 2000 && q.hi < 2100 ? 7 : 4)})` : ''}` : '');
    const table = el('table', { class: 'data' }, el('thead', {}, el('tr', {}, ['element', 'best fit (68 %)', 'MCMC, median (68 %)'].map((h) => el('th', { text: h })))),
      el('tbody', {}, rows.filter(([k]) => E[k]).map(([k, word, unit]) => el('tr', {}, el('td', { text: `${word}${unit ? ` (${unit})` : ''}` }), el('td', { class: 'num', text: span(E[k], 'best') }), el('td', { class: 'num', text: span(M[k], 'median') })))));
    orbitCards.push(
      card('s4', ['The orbit on the sky', el('span', { class: 'hint', text: 'the photocentre about its centre; bars: the transits along their scans; hollow: outliers' })], skyPlot),
      card('s8', ['The orbit, folded', el('span', { class: 'hint', text: `along the scans at ${sig(E.P.best, 5)} d, the star's motion taken off; crosses: the orbit at each transit, whose scan has its own direction` })], foldPlot),
      card('s5', ['Elements', el('span', { class: 'hint', text: O.mcmc && O.mcmc.n_eff ? `${fmt(O.mcmc.n_eff, 0)} effective samples` : '' })], el('div', { class: 'table-wrap' }, table),
        el('p', { class: 'hint', text: `ΔBIC ${fmt(O.stats.dbic, 1)} against the single star; jitter ${fmt(O.stats.jitter_single, 3)} → ${fmt(O.stats.jitter_orbit, 3)} mas; O−C ${fmt(O.stats.oc_rms, 3)} mas, χ²/ν ${fmt(O.stats.oc_chi2_red, 2)}; ${O.outliers} outlier transits. What it leaves: highest peak ${sig(O.rest.best, 4)} d, false alarm ${sig(O.rest.fap, 2)}. ${O.signals[0].note || ''}` })),
      card('s7', ['Folded in right ascension and declination', el('span', { class: 'hint', text: 'the transits whose scan sees each direction (projection above 0.25): the orbit plus what is left over the projection' })], radecPlot));
  }
  put(grid,
    card('s12', ['Gaia DR4 alone', verdict, el('span', { class: 'hint', text: `the epoch astrometry analysed as gaia-gui does it; made ${A.made.slice(0, 16).replace('T', ' ')}` }), ...pdfs], tiles, scrollBox(el('ul', { class: 'notes' }, says.map((line) => el('li', {}, el('span', { text: line }))))), el('div', { class: 'table-wrap' }, models)),
    ...orbitCards,
    card('s6', ['Residuals of the single star', el('span', { class: 'hint', text: `along the scan, a point a transit; with an acceleration${O ? '; the orbit is in them' : ''}` })], residPlot),
    card('s6', ['Gaia\'s periodogram', el('span', { class: 'hint', text: `Δχ² of a circular orbit; dashed: 1 % and 0.1 % false alarm${O ? '; thin: what the orbit leaves' : ''}` })], pgPlot),
    A.limits && A.limits.astrometry ? card('s12', ['Companion mass limits, Gaia alone', el('span', { class: 'hint', text: '95 %: a companion above the line would have been seen; dashed: from the acceleration' })], limitPlot)
      : (A.limits && A.limits.why ? card('s12', 'Companion mass limits', el('p', { class: 'hint', text: `None: ${A.limits.why}.` })) : null));
  const R = A.residuals;
  const colour = LIMITS.astrometry[0];
  Plotly.react(residPlot, [{ x: R.t, y: R.resid, error_y: { type: 'data', array: R.err, thickness: 1, width: 0, color: colour }, mode: 'markers', type: 'scatter', marker: { size: 5, color: colour }, hovertemplate: '%{x:.3f}<br>%{y:.3f} mas<extra></extra>' }],
    layout({ showlegend: false, xaxis: { title: { text: 'epoch (yr)', font: { size: 10 } } }, yaxis: { title: { text: 'residual along the scan (mas)', font: { size: 10 } } } }), PLOT_CONFIG);
  const lines = [{ x: A.periodogram.period, y: A.periodogram.power, type: 'scatter', mode: 'lines', name: 'single star', line: { width: 1, color: colour }, hovertemplate: 'P %{x:.4~g} d<br>Δχ² %{y:.1f}<extra></extra>' }];
  if (O) lines.push({ x: O.rest.period, y: O.rest.power, type: 'scatter', mode: 'lines', name: 'what the orbit leaves', line: { width: 1, color: 'rgba(232,238,248,0.45)' }, hovertemplate: 'left: P %{x:.4~g} d<br>Δχ² %{y:.1f}<extra></extra>' });
  Plotly.react(pgPlot, lines, layout({ showlegend: !!O, shapes: Object.values(A.peak.levels || {}).map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash: 'dash', width: 1, color: 'rgba(232,238,248,0.45)' } })),
    xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } }, yaxis: { title: { text: 'Δχ² of an orbit', font: { size: 10 } }, rangemode: 'tozero' } }), PLOT_CONFIG);
  if (A.limits && A.limits.astrometry) {
    const earth = INDEX.mearth_per_mjup;
    drawLimits(limitPlot, { limits: { joint: [], velocities: [], astrometry: A.limits.astrometry, acceleration: A.limits.acceleration }, planets: row.planets || [], mearth_per_mjup: earth, kima: [],
      orbit: O ? { period: O.signals[0].elements.P.best, elements: O.signals[0].elements } : {} }, (mj) => (mj === null || mj === undefined ? null : mj * earth));
  }
  if (O) drawOrbit(O.signals[0], skyPlot, foldPlot, radecPlot);
}

function drawOrbit(Q, skyPlot, foldPlot, radecPlot) {
  const X = Q.transits, n = X.t.length;
  const bad = X.outlier.map((p) => p > 0.5);
  const blue = LIMITS.joint[0], amber = LIMITS.astrometry[0];
  // on the sky: each transit at the orbit, moved along its scan by what is left
  const mx = Q.dra.map((v, i) => v + X.oc[i] * X.sin[i]), my = Q.ddec.map((v, i) => v + X.oc[i] * X.cos[i]);
  const bx = [], by = [];
  for (let i = 0; i < n; i++) { bx.push(mx[i] - X.err[i] * X.sin[i], mx[i] + X.err[i] * X.sin[i], null); by.push(my[i] - X.err[i] * X.cos[i], my[i] + X.err[i] * X.cos[i], null); }
  Plotly.react(skyPlot, [
    { x: bx, y: by, mode: 'lines', type: 'scatter', line: { width: 1, color: 'rgba(98,194,255,0.35)' }, hoverinfo: 'skip', showlegend: false },
    { x: Q.curve.dra, y: Q.curve.ddec, mode: 'lines', type: 'scatter', line: { width: 2, color: INK }, hoverinfo: 'skip', showlegend: false },
    { x: mx, y: my, mode: 'markers', type: 'scatter', showlegend: false, marker: { size: 6, symbol: bad.map((b) => (b ? 'circle-open' : 'circle')), color: X.t, colorscale: SHARE_SCALE.slice(1).map(([, c], i, all) => [i / (all.length - 1), c]), colorbar: { thickness: 8, len: 0.9, tickfont: { size: 10 }, outlinewidth: 0 } }, hovertemplate: 'epoch %{marker.color:.2f}<br>%{x:.3f}, %{y:.3f} mas<extra></extra>' },
    { x: [0], y: [0], mode: 'markers', type: 'scatter', showlegend: false, marker: { symbol: 'cross-thin', size: 8, line: { width: 1.5, color: INK } }, hoverinfo: 'skip' }],
  layout({ xaxis: { autorange: 'reversed', title: { text: 'Δα* (mas)', font: { size: 10 } } }, yaxis: { scaleanchor: 'x', title: { text: 'Δδ (mas)', font: { size: 10 } } } }), PLOT_CONFIG);
  Plotly.react(foldPlot, [
    { x: Q.phase, y: Q.al, error_y: { type: 'data', array: X.err, thickness: 1, width: 0, color: blue }, mode: 'markers', type: 'scatter', name: 'transits', marker: { size: 6, color: blue, symbol: bad.map((b) => (b ? 'circle-open' : 'circle')) }, text: X.t.map((t) => fmt(t, 2)), hovertemplate: 'epoch %{text}<br>phase %{x:.3f}<br>%{y:.3f} mas<extra></extra>' },
    { x: Q.phase, y: Q.model, mode: 'markers', type: 'scatter', name: 'the orbit', marker: { size: 7, symbol: 'x-thin', line: { width: 1.5, color: amber } }, hovertemplate: 'the orbit %{y:.3f} mas<extra></extra>' }],
  layout({ xaxis: { range: [0, 1], title: { text: `phase (mean anomaly) at P = ${sig(Q.elements.P.best, 5)} d`, font: { size: 10 } } }, yaxis: { title: { text: 'along the scan (mas)', font: { size: 10 } } } }), PLOT_CONFIG);
  const along = (own, proj, curve, name, colour, axis) => {
    const at = proj.map((q, i) => (Math.abs(q) >= 0.25 ? i : -1)).filter((i) => i >= 0);
    return [{ x: at.map((i) => Q.phase[i]), y: at.map((i) => own[i] + X.oc[i] / proj[i]), error_y: { type: 'data', array: at.map((i) => X.err[i] / Math.abs(proj[i])), thickness: 1, width: 0, color: colour }, mode: 'markers', type: 'scatter', name, yaxis: axis,
      marker: { size: 5, color: colour, symbol: at.map((i) => (bad[i] ? 'circle-open' : 'circle')) }, hovertemplate: `${name}<br>phase %{x:.3f}<br>%{y:.3f} mas<extra></extra>` },
    { x: Q.curve.phase, y: curve, mode: 'lines', type: 'scatter', line: { width: 2, color: INK }, showlegend: false, hoverinfo: 'skip', yaxis: axis }];
  };
  const base = layout({});
  Plotly.react(radecPlot, [...along(Q.dra, X.sin, Q.curve.dra, 'Δα*', blue, 'y'), ...along(Q.ddec, X.cos, Q.curve.ddec, 'Δδ', amber, 'y2')],
    layout({ xaxis: { range: [0, 1], anchor: 'y2', title: { text: 'phase (mean anomaly)', font: { size: 10 } } }, yaxis: { domain: [0.52, 1], title: { text: 'Δα* (mas)', font: { size: 10 } } },
      yaxis2: Object.assign({}, base.yaxis, { domain: [0, 0.48], title: { text: 'Δδ (mas)', font: { size: 10 } } }) }), PLOT_CONFIG);
}

// ── every detection ───────────────────────────────────────────────────────
const INST_COLOUR = { SPIRou: '#ff7a90', NIRPS: '#ffb454', HARPS: '#62c2ff', 'HARPS-N': '#4fd1c5', ESPRESSO: '#6ce2ad', CARMENES: '#b48cff', HIRES: '#f5e663', Gaia: '#3987e5' };
const instColour = (name) => INST_COLOUR[Object.keys(INST_COLOUR).filter((k) => name.startsWith(k)).sort((a, b) => b.length - a.length)[0]] || '#93c5fd';
const svg = (tag, attrs, ...kids) => { const n = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); n.append(...kids); return n; };
// a small fold: the nights (or transits), outliers hollow, the signal; drawn
//   in twice the range of the 3rd to 97th percentiles
function foldThumb(d, w, h) {
  const F = d.fold;
  const gaia = !!F.model;
  const range = cutRange(F.y) || [Math.min(...F.y), Math.max(...F.y)];
  if (!gaia) { range[0] = Math.min(range[0], -1.2 * F.k); range[1] = Math.max(range[1], 1.2 * F.k); }
  const X = (p) => 2 + p * (w - 4), Y = (v) => 2 + (h - 4) * (1 - (Math.min(range[1], Math.max(range[0], v)) - range[0]) / (range[1] - range[0]));
  const kids = [svg('line', { x1: 0, x2: w, y1: Y(0), y2: Y(0), stroke: 'rgba(200,220,255,0.15)' })];
  F.phase.forEach((p, i) => {
    const c = gaia ? INST_COLOUR.Gaia : instColour(d.names[F.inst[i]] || '');
    kids.push(svg('line', { x1: X(p), x2: X(p), y1: Y(F.y[i] - F.err[i]), y2: Y(F.y[i] + F.err[i]), stroke: c, 'stroke-width': 0.6, opacity: 0.45 }));
    kids.push(svg('circle', { cx: X(p), cy: Y(F.y[i]), r: 1.6, fill: F.bad[i] ? 'none' : c, stroke: c, 'stroke-width': 0.8 }));
    if (gaia) kids.push(svg('path', { d: `M${X(p) - 2},${Y(F.model[i])}h4`, stroke: '#c98500', 'stroke-width': 1.2 }));
  });
  if (!gaia) kids.push(svg('path', { d: Array.from({ length: 61 }, (_, i) => `${i ? 'L' : 'M'}${X(i / 60).toFixed(1)},${Y(F.k * Math.cos(2 * Math.PI * i / 60)).toFixed(1)}`).join(''), fill: 'none', stroke: INK, 'stroke-width': 1.4 }));
  return svg('svg', { viewBox: `0 0 ${w} ${h}`, width: w, height: h, class: 'thumb' }, ...kids);
}

let DET = { reading: 'all', source: 'all', key: 'fap', up: true };
async function showDetections() {
  const view = $('view');
  view.replaceChildren(el('div', { class: 'loading', text: 'detections: decrypting...' }));
  let D = CACHE['*detections'];
  if (!D) { try { D = await decryptJSON('data/detections.bin'); CACHE['*detections'] = D; } catch (err) { view.replaceChildren(el('div', { class: 'card' }, el('p', { text: `No detections yet (${err.message}).` }), el('a', { href: '#/', text: '← all objects' }))); return; } }
  const tiles = el('div', { class: 'tiles' }), bar = el('span', { class: 'row' }), count = el('span', { class: 'hint' });
  const plot = el('div', { class: 'plot tall' }), wrap = el('div', { class: 'table-wrap' }), gallery = el('div', { class: 'folds' }), known = el('div', { class: 'table-wrap low' });
  const all = D.detections, earth = INDEX.mearth_per_mjup;
  const found = D.planets.filter((p) => p.seen.length), searched = D.planets.filter((p) => p.searched);
  const number = (kind) => all.filter((d) => d.reading === kind).length;
  tiles.append(tile('detections', all.length, `on ${new Set(all.map((d) => d.object)).size} stars`), tile('unexplained', number('unexplained'), 'nothing known makes them: to be looked at'),
    tile('published planets found', `${found.length} / ${searched.length}`, 'of those whose star was searched'), tile('stars searched', D.searched.velocities, `velocities; Gaia: ${D.searched.gaia}, both: ${D.searched.kima}`),
    tile('by chance', fmt(D.fap * (D.searched.velocities + D.searched.gaia), 1), `expected at ${100 * D.fap} % a search (and some more for each dataset alone)`));
  view.replaceChildren(el('div', { class: 'grid' },
    card('s12', [el('a', { href: '#/', text: '← all objects' }), 'Detections'], tiles,
      el('p', { class: 'hint', text: 'Every signal that chance does not make, at 1 % a search: in the velocities (the periodogram of a mixture of good nights and outliers, every instrument together, then each dataset alone), in the astrometry of Gaia DR4 (an orbit, an acceleration from 3 σ), in both (kima). What each can be is read from what is known of the star; none is a claim of a planet.' })),
    card('s7', ['Period and mass', el('span', { class: 'hint', text: 'm sin i for the velocities, the mass of a dark companion for Gaia\'s orbits and kima; line: the mass from which half of the companions are found (the sample\'s mean)' })], plot),
    card('s5', ['Published planets of the sample', el('span', { class: 'hint', text: 'and what we see of each' })], known),
    card('s12', ['The list', bar, count], wrap),
    card('s12', ['Folded', el('span', { class: 'hint', text: 'the signals of the list above that have a period; hollow: outliers; amber dashes: Gaia\'s orbit at each transit; a click opens the star' }), ...Object.entries(INST_COLOUR).map(([name, c]) => el('span', { class: 'hint' }, el('span', { class: 'legend-dot', style: `background:${c}` }), name))], gallery)));
  // the planets published
  known.append(el('table', { class: 'data' }, el('thead', {}, el('tr', {}, ['planet', 'period (d)', 'K (m/s)', 'mass (M⊕)', 'seen here'].map((h) => el('th', { text: h })))), el('tbody', {}, D.planets.map((p) => el('tr', {},
    el('td', {}, el('a', { href: `#/o/${encodeURIComponent(p.object)}`, text: p.name })), el('td', { class: 'num', text: sig(p.period, 5) }), el('td', { class: 'num', text: sig(p.k) }), el('td', { class: 'num', text: p.mass_mjup ? sig(p.mass_mjup * earth) : '' }),
    el('td', {}, p.seen.length ? el('span', { class: 'pill good', text: p.seen.map((s) => `${sig(s.period, 4)} d${s.k ? `, ${sig(s.k)} m/s` : ''}`)[0] }) : p.alias.length ? el('span', { class: 'pill warn', text: `at its alias, ${sig(p.alias[0], 4)} d` }) : el('span', { class: 'hint', text: p.searched ? (p.transits && !p.k ? 'no (known by its transits)' : 'no') : 'not searched', title: 'no velocities, too few nights, or still being measured' })))))));
  const SOURCES = [...new Set(all.map((d) => d.source))];
  const columns = [['object', 'object'], ['mass', 'host (M☉)'], ['source', 'from'], ['period', 'period (d)'], ['tc', 'T conj. (BJD)'], ['k', 'K (m/s)'], ['m', 'mass (M⊕)'], ['e', 'e'], ['g', 'a₀ (mas), |g| (mas/yr²)'], ['fap', 'false alarm'], ['reading', 'can be'], ['notes', 'what is known'], ['data', 'data']];
  const massOf = (d) => (d.mass_mjup ? d.mass_mjup * earth : d.msini);
  const strength = (d) => (d.fap !== null && d.fap !== undefined ? d.fap : d.sigma ? 10 ** (-0.217 * d.sigma * d.sigma) : 1e-4);
  const value = { m: (d) => massOf(d) || Infinity, g: (d) => -(d.a0 || d.acceleration || 0), fap: strength, notes: (d) => d.notes.length, period: (d) => (d.trend || !d.period ? Infinity : d.period), tc: (d) => d.t_conj || Infinity, e: (d) => (d.e === null || d.e === undefined ? Infinity : d.e), k: (d) => -(d.k || 0), mass: (d) => d.mass || 0 };
  function draw() {
    const button = (text, key, v) => el('button', { type: 'button', class: `button ${DET[key] === v ? 'on' : ''}`, text, onclick: () => { DET[key] = v; draw(); } });
    bar.replaceChildren(button('all', 'reading', 'all'), ...D.readings.filter(number).map((k) => button(`${READ[k][0]} ${number(k)}`, 'reading', k)), el('span', { class: 'hint', text: '· from:' }), button('all', 'source', 'all'), ...SOURCES.map((q) => button(q, 'source', q)));
    const get = value[DET.key] || ((d) => String(d[DET.key] || ''));
    const list = all.filter((d) => (DET.reading === 'all' || d.reading === DET.reading) && (DET.source === 'all' || d.source === DET.source)).sort((a, b) => { const x = get(a), y = get(b); const c = typeof x === 'number' ? x - y : x.localeCompare(y); return (DET.up ? c : -c) || strength(a) - strength(b); });
    count.textContent = `${list.length} shown`;
    const head = el('tr', {}, columns.map(([key, name]) => el('th', { class: DET.key === key ? (DET.up ? 'sorted up' : 'sorted') : null, text: name, onclick: () => { DET.up = DET.key === key ? !DET.up : true; DET.key = key; draw(); } })));
    wrap.replaceChildren(el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, list.map((d) => el('tr', {},
      el('td', {}, el('a', { href: `#/o/${encodeURIComponent(d.object)}`, text: d.object })), el('td', { class: 'num', text: d.mass ? fmt(d.mass, 3) : 'BD' }), el('td', { text: `${d.source}${d.what ? `, ${d.what}` : ''}` }),
      el('td', { class: 'num', text: d.trend || !d.period ? (d.what === 'acceleration' ? '' : 'trend') : `${sig(d.period, 6)}${d.error ? ` ± ${sig(d.error, 2)}` : ''}` }),
      el('td', { class: 'num', title: 'inferior conjunction, the one nearest the middle of the data', text: d.t_conj ? `${fmt(d.t_conj, 4)} ± ${sig(d.t_conj_error, 2)}` : '' }),
      el('td', { class: 'num', text: d.k ? `${sig(d.k)}${d.k_error && !d.trend ? ` ± ${sig(d.k_error, 2)}` : ''}` : '' }),
      el('td', { class: 'num', text: massOf(d) ? `${sig(massOf(d))}${d.msini_error ? ` ± ${sig(d.msini_error, 2)}` : ''}${d.mass_mjup ? '' : ' (m sin i)'}` : '' }),
      el('td', { class: 'num', title: d.e_fitted ? 'fitted' : 'circular, not fitted (yet)', text: d.e === null || d.e === undefined ? '' : (d.e_fitted ? sig(d.e, 2) : '0 (fixed)') }), el('td', { class: 'num', text: d.a0 ? sig(d.a0) : d.acceleration ? `${sig(d.acceleration)} ± ${sig(d.acceleration_error, 2)}` : '' }),
      el('td', { class: 'num', text: d.fap !== null && d.fap !== undefined ? sig(d.fap, 2) : d.sigma ? `${fmt(d.sigma, 1)} σ` : '' }), el('td', {}, readPill(d.reading, d.planet)),
      el('td', { class: 'why wrap' }, d.notes.map((n) => n.text).join('; ') || 'nothing'), el('td', { class: 'wrap', text: `${d.data}${d.nights ? ` (${d.nights})` : ''}` }))))));
    gallery.replaceChildren(...list.filter((d) => d.fold).map((d) => el('a', { class: 'fold', href: `#/o/${encodeURIComponent(d.object)}`, title: d.notes.map((n) => n.text).join('; ') }, el('div', { class: 'row' }, el('strong', { text: d.object }), el('span', { class: 'mono', text: `${sig(d.period, 5)} d` }), readPill(d.reading)),
      foldThumb(d, 232, 92), el('div', { class: 'hint', text: d.fold.model ? `Gaia, a₀ ${sig(d.a0)} mas` : `K ${sig(d.k)} m/s${d.planet ? `, ${d.planet}` : ''}` }))));
  }
  if (!window.Plotly) await new Promise((ok) => window.addEventListener('load', ok, { once: true }));
  draw();
  // period and mass: a shape a reading, the colour says the published ones
  const groups = [['unexplained', 'circle', '#ffb454'], ['published', 'circle', '#6ce2ad'], ['others', 'circle-open', '#a8b4ca']];
  const traces = groups.map(([kind, symbol, colour]) => { const at = all.filter((d) => massOf(d) && d.period && !d.trend && (kind === 'others' ? !['unexplained', 'published'].includes(d.reading) : d.reading === kind));
    return { type: 'scatter', mode: 'markers', name: kind === 'others' ? 'rotation, activity, season, binaries...' : `${READ[kind][0]}, found here`, x: at.map((d) => d.period), y: at.map(massOf), text: at.map((d) => `${d.object}, ${d.source}: ${READ[d.reading][0]}`), marker: { size: 8, symbol, color: colour, line: { width: 1.5, color: symbol === 'circle' ? '#0c1626' : colour } }, hovertemplate: '%{text}<br>%{x:.5~g} d, %{y:.3~g} M⊕<extra></extra>' }; });
  const pub = D.planets.filter((p) => p.period && p.mass_mjup);
  traces.push({ type: 'scatter', mode: 'markers', name: 'published', x: pub.map((p) => p.period), y: pub.map((p) => p.mass_mjup * earth), text: pub.map((p) => p.name), marker: { size: 11, symbol: 'diamond-open', color: INK, line: { width: 1.5 } }, hovertemplate: '%{text}, published<br>%{x:.5~g} d, %{y:.3~g} M⊕<extra></extra>' });
  try { const C = await shares(); if (C.stars.length) { const map = meanMap(C.stars, 'joint', C), m = centresOf(C.m_edges), p = centresOf(C.p_edges); traces.push({ type: 'scatter', mode: 'lines', name: 'half found', x: p, y: p.map((_, i) => massAt(map[i], m, 0.5)), line: { width: 2, color: '#3987e5' }, hoverinfo: 'skip' }); } } catch (err) { /* none yet */ }
  if (!plot.isConnected) return;
  Plotly.react(plot, traces, layout({ hovermode: 'closest', xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } }, yaxis: { type: 'log', title: { text: 'mass or m sin i (M⊕)', font: { size: 10 } } } }), PLOT_CONFIG);
}

// ── the velocities with Gaia DR4 ──────────────────────────────────────────
// the three limits (validated for colour-blind readers on this dark surface);
//   the orbits are told apart by their shape, in the text's own colour
const LIMITS = { joint: ['#3987e5', 'joint'], astrometry: ['#c98500', 'Gaia alone'], velocities: ['#d55181', 'velocities alone'] };
const INK = '#e8eef8';

async function showJoint(name, star, grid, colourOf) {
  const row = INDEX.objects.find((r) => r.object === name) || {};
  if (!row.joint) return;
  let J = CACHE[`${name}.joint`];
  if (!J) {
    try { J = await decryptJSON(`data/${encodeURIComponent(name)}.joint.bin`); CACHE[`${name}.joint`] = J; } catch (err) { return; }
  }
  if (!grid.isConnected) return;
  if (J.why) {
    grid.append(card('s12', 'With Gaia DR4', el('p', { class: 'hint', text: `No joint analysis: ${J.why}.` })));
    return;
  }
  const earth = J.mearth_per_mjup;
  const mass = (mj) => (mj === null || mj === undefined ? null : mj * earth);
  const acc = J.acceleration;
  const tiles = el('div', { class: 'tiles' },
    tile('Gaia transits', J.transits, `over ${fmt(J.baseline_d, 0)} d`),
    tile('parallax', `${fmt(J.parallax.value, 3)} mas`, `± ${fmt(J.parallax.error, 3)}, from the epochs`),
    tile('Gaia jitter', `${fmt(J.jitter_mas, 3)} mas`, 'per transit'),
    tile('RUWE', J.ruwe ? fmt(J.ruwe, 2) : null, 'Gaia DR4'),
    tile('host mass used', `${fmt(J.host_msun, 3)} M☉`, J.host_note),
    acc ? tile('acceleration', `${fmt(acc.total, 3)} mas/yr²`, `± ${fmt(acc.total_error, 3)} (${fmt(acc.sigma, 1)} σ)`) : null,
    ...Object.entries(J.jitters).map(([inst, j]) => tile(`jitter, ${inst}`, `${fmt(j, 2)} m/s`)));
  const pdfs = Object.entries(J.pdfs || {}).map(([what, file]) => el('button', { type: 'button', class: 'button', text: `${what} PDF`, onclick: () => openReport(file) }));
  const stale = row.published && J.made < row.published;
  const notes = el('ul', { class: 'notes' }, J.notes.map((n) => el('li', { class: n.kind },
    el('span', { class: `pill ${{ agree: 'good', differ: 'warn', care: '' }[n.kind]}`, text: { agree: 'agree', differ: 'differ', care: 'note' }[n.kind] }),
    el('span', { text: n.text }))));
  const limitPlot = el('div', { class: 'plot' });
  const gaiaPlot = el('div', { class: 'plot short' });
  const kimaPlot = el('div', { class: 'plot short' });
  const limitTable = el('div', { class: 'table-wrap', hidden: true }, limitsTable(J, earth));
  const flip = el('button', { type: 'button', class: 'button', text: 'table', onclick: () => {
    limitTable.hidden = !limitTable.hidden; limitPlot.hidden = !limitPlot.hidden; flip.textContent = limitTable.hidden ? 'table' : 'plot'; } });
  put(grid,
    card('s12', ['With Gaia DR4', el('span', { class: 'hint', text: `our velocities with the epoch astrometry of Gaia DR4, as gaia-gui does it; made ${J.made.slice(0, 16).replace('T', ' ')}` }),
      stale ? el('span', { class: 'pill warn', text: 'velocities measured again since: being redone' }) : null, ...pdfs,
      el('a', { class: 'hint', href: `https://github.com/eartigau/gaucho/tree/main/joint/${encodeURIComponent(name)}`, target: '_blank', text: 'GitHub' })], tiles),
    card('s12', ['Every result', el('span', { class: 'hint', text: `each analysis as it came out, none chosen over another; they can disagree${J.kima.length ? `. kima: 0 or 1 companion, periods ${sig(J.kima[0].periods[0])} to ${sig(J.kima[0].periods[1])} d, 4 seeds` : ''}` })], scrollBox(notes), resultsTable(J, mass)),
    card('s12', ['Companion mass limits', el('span', { class: 'hint', text: '95 %: a companion above a line would have been seen; dotted: 99.73 % joint; beyond the MCMC, the bound of Gaia\'s acceleration' }), flip], limitPlot, limitTable),
    row.astro ? null : card('s6', ['Gaia\'s periodogram', el('span', { class: 'hint', text: `astrometry alone; highest ${sig(J.peak.period, 4)} d, false alarm ${sig(J.peak.fap, 2)}; dashed: 1 % and 0.1 %` })], gaiaPlot),
    J.fold ? card('s6', ['kima\'s orbit, folded', el('span', { class: 'hint', text: `the most likely sample at ${sig(J.fold.period, 5)} d, ${J.fold.samples} samples a seed` }),
      verdictPill(J.kima[J.kima.length - 1].says)], kimaPlot) : null);
  drawLimits(limitPlot, J, mass);
  const levels = Object.values(J.peak.levels || {});
  if (!row.astro) Plotly.react(gaiaPlot, [{ x: J.periodogram.period, y: J.periodogram.power, type: 'scatter', mode: 'lines', line: { width: 1, color: LIMITS.astrometry[0] },
    hovertemplate: 'P %{x:.4~g} d<br>Δχ² %{y:.1f}<extra></extra>' }],
  layout({ shapes: levels.map((y) => ({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: y, y1: y, line: { dash: 'dash', width: 1, color: 'rgba(232,238,248,0.45)' } })),
    xaxis: { type: 'log', title: { text: 'period (d)', font: { size: 10 } } }, yaxis: { title: { text: 'Δχ² of an orbit', font: { size: 10 } }, rangemode: 'tozero' } }), PLOT_CONFIG);
  if (J.fold) {
    const F = J.fold;
    // the instruments are numbered from 1; each keeps the colour it has above
    const first = Math.min(...F.obs);
    const traces = F.instruments.map((inst, k) => {
      const at = F.obs.map((o, i) => (o - first === k ? i : -1)).filter((i) => i >= 0);
      const colour = colourOf(inst) || COLOURS[k % COLOURS.length];
      return { x: at.map((i) => F.phase[i]), y: at.map((i) => F.y[i]), error_y: { type: 'data', array: at.map((i) => F.err[i]), thickness: 1, width: 0, color: colour },
        mode: 'markers', type: 'scatter', name: inst, marker: { size: 5, color: colour }, hovertemplate: `${inst}<br>phase %{x:.3f}<br>%{y:.2f} m/s<extra></extra>` };
    });
    traces.push({ x: F.curve.map((_, i) => i / (F.curve.length - 1)), y: F.curve, mode: 'lines', type: 'scatter', name: 'kima', line: { width: 2, color: INK }, hoverinfo: 'skip' });
    Plotly.react(kimaPlot, traces, layout({ xaxis: { range: [0, 1], title: { text: `phase at P = ${sig(F.period, 5)} d`, font: { size: 10 } } },
      yaxis: { title: { text: 'velocity (m/s)', font: { size: 10 } } } }), PLOT_CONFIG);
  }
}

function steps(bins, key, mass) {
  const x = [], y = [];
  bins.forEach((b) => { if (b[key] !== null && b[key] !== undefined && !b.open) { x.push(b.pmin, b.pmax); y.push(mass(b[key]), mass(b[key])); } });
  return { x, y };
}

function drawLimits(node, J, mass) {
  const traces = [];
  const line = (bins, key, colour, title, more = {}) => {
    const { x, y } = steps(bins, key, mass);
    if (!x.length) return;
    traces.push({ x, y, mode: 'lines', type: 'scatter', name: title, line: Object.assign({ width: 2, color: colour }, more.line || {}), showlegend: more.legend !== false,
      hovertemplate: `${title}<br>%{x:.3~g} d: < %{y:.3~g} M⊕<extra></extra>` });
  };
  for (const key of ['velocities', 'astrometry', 'joint']) line(J.limits[key], 'm95', LIMITS[key][0], LIMITS[key][1]);
  line(J.limits.joint, 'm99', LIMITS.joint[0], 'joint, 99.73 %', { line: { width: 1, dash: 'dot' } });
  line(J.limits.acceleration, 'm95', LIMITS.astrometry[0], 'Gaia\'s acceleration', { line: { width: 2, dash: 'dash' } });
  const marks = (list, title, symbol, label) => {
    const good = list.filter((o) => o.p && o.m);
    if (!good.length) return;
    traces.push({ x: good.map((o) => o.p), y: good.map((o) => mass(o.m)), mode: label ? 'markers+text' : 'markers', type: 'scatter', name: title,
      text: good.map((o) => o.name), textposition: 'bottom center', textfont: { size: 10, color: INK },
      marker: { size: 10, symbol, color: good.map((o) => (o.faint ? 'rgba(232,238,248,0.45)' : INK)), line: { width: 2, color: good.map((o) => (o.faint ? 'rgba(232,238,248,0.45)' : INK)) } },
      error_x: { type: 'data', symmetric: false, array: good.map((o) => o.hi || 0), arrayminus: good.map((o) => o.lo || 0), thickness: 1, width: 0, color: 'rgba(232,238,248,0.45)' },
      hovertemplate: '%{text}<br>%{x:.5~g} d, %{y:.3~g} M⊕<extra></extra>' });
  };
  marks((J.planets || []).map((p) => ({ p: p.period, m: p.mass_mjup, name: p.name })), 'published', 'diamond', true);
  const el0 = J.orbit.elements || {};
  if (el0.Mc) marks([{ p: J.orbit.period, m: el0.Mc.best, name: 'Gaia\'s orbit alone' }], 'Gaia\'s orbit', 'square-open', false);
  J.kima.forEach((run, r) => marks(run.seeds.filter((s) => s.companion).map((s) => ({ p: s.companion.P[0], lo: s.companion.P[1], hi: s.companion.P[2], m: s.mass_mjup,
    faint: !run.converged, name: `kima, ${run.samples} samples, seed ${s.seed}${run.converged ? '' : ' (not converged)'}` })),
  `kima, ${run.samples} samples`, r ? 'triangle-up-open' : 'circle-open', false));
  const shapes = [], annotations = [];
  // the masses of the periods shown (the acceleration's go on to 1e6 d)
  const ys = traces.flatMap((t) => t.y.filter((v, i) => v > 0 && t.x[i] <= 1e5));
  const top = Math.max(...ys);
  const low = Math.min(...ys);
  for (const [m, word] of [[1, '1 M⊕'], [13 * J.mearth_per_mjup, '13 M♃']]) {
    if (m > top || m < low) continue;
    shapes.push({ type: 'line', xref: 'paper', x0: 0, x1: 1, y0: m, y1: m, line: { width: 1, color: 'rgba(232,238,248,0.25)' } });
    annotations.push({ xref: 'paper', x: 1, xanchor: 'right', y: Math.log10(m), yanchor: 'bottom', text: word, showarrow: false, font: { size: 10, color: '#a8b4ca' } });
  }
  Plotly.react(node, traces, layout({ shapes, annotations, hovermode: 'closest',
    xaxis: { type: 'log', range: [0, 5], title: { text: 'period (d)', font: { size: 10 } } },
    yaxis: { type: 'log', range: [Math.log10(low) - 0.35, Math.log10(top) + 0.1], title: { text: 'companion mass (M⊕)', font: { size: 10 } } } }), PLOT_CONFIG);
}

function limitsTable(J, earth) {
  const at = (bins, p) => { const b = bins.find((o) => o.pmin <= p && p < o.pmax); return b && b.m95 !== null ? sig(b.m95 * earth) : ''; };
  const head = el('tr', {}, ['period (d)', 'joint 95 %', 'joint 99.73 %', 'Gaia alone', 'velocities alone', ''].map((h) => el('th', { text: h })));
  const rows = J.limits.joint.map((b) => { const mid = Math.sqrt(b.pmin * b.pmax); return el('tr', {},
    el('td', { class: 'mono', text: `${sig(b.pmin)} to ${sig(b.pmax)}` }), el('td', { class: 'num', text: sig(b.m95 * earth) }), el('td', { class: 'num', text: sig(b.m99 * earth) }),
    el('td', { class: 'num', text: at(J.limits.astrometry, mid) }), el('td', { class: 'num', text: at(J.limits.velocities, mid) }),
    el('td', {}, b.signal ? el('span', { class: 'pill warn', text: 'away from zero' }) : '')); });
  return el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, rows));
}

function resultsTable(J, mass) {
  const pm = (v) => (v ? `${sig(v[0], 4)} (−${sig(v[1], 2)} +${sig(v[2], 2)})` : '');
  const rows = [];
  const add = (what, data, p, k, e, m, strength, reading) => rows.push(el('tr', {}, el('td', { text: what }), el('td', { text: data }), el('td', { class: 'num', text: p || '' }),
    el('td', { class: 'num', text: k || '' }), el('td', { class: 'num', text: e || '' }), el('td', { class: 'num', text: m || '' }), el('td', { class: 'mono', text: strength || '' }),
    el('td', {}, reading || '')));
  const word = (text, cls = '') => el('span', { class: `pill ${cls}`, text });
  for (const p of J.planets || []) {
    add(p.name, `published ${p.year}`, sig(p.period, 6), sig(p.k), sig(p.e, 2), `${sig(mass(p.mass_mjup))}${/sin/i.test(p.mass_is || '') ? ' (m sin i)' : ''}`,
      p.transits ? 'transits' : '', el('span', { class: 'hint', text: 'NASA Exoplanet Archive, composite parameters' }));
  }
  add('highest peak', 'Gaia alone', sig(J.peak.period, 5), '', '', '', `false alarm ${sig(J.peak.fap, 2)}`, word(J.peak.fap < 0.01 ? 'significant' : 'nothing', J.peak.fap < 0.01 ? 'good' : ''));
  const o = J.orbit.elements;
  if (o) {
    const r = (x) => (x ? `${sig(x.best, 4)} (${sig(x.lo, 4)} to ${sig(x.hi, 4)})` : '');
    add('orbit at that peak', 'Gaia alone', r(o.P), '', r(o.e), o.Mc ? `${sig(mass(o.Mc.best))} (${sig(mass(o.Mc.lo))} to ${sig(mass(o.Mc.hi))})` : '', o.i ? `i ${sig(o.i.best)}°` : '', '');
  } else add('orbit at that peak', 'Gaia alone', '', '', '', '', '', el('span', { class: 'hint', text: J.orbit.said }));
  if (J.acceleration) {
    const a = J.acceleration;
    add('acceleration', 'Gaia alone', '', '', '', '', `${sig(a.total)} ± ${sig(a.total_error, 2)} mas/yr²`, word(a.sigma >= 3 ? `${fmt(a.sigma, 1)} σ` : `none, ${fmt(a.sigma, 1)} σ`, a.sigma >= 3 ? 'good' : ''));
  }
  const v = J.velocities;
  add('highest peak', 'velocities alone', sig(v.period, 5), '', '', '', v.fap === null || v.fap === undefined ? '' : `false alarm ${sig(v.fap, 2)}`,
    v.period ? word(v.fap < 0.01 ? 'significant' : 'nothing', v.fap < 0.01 ? 'good' : '') : el('span', { class: 'hint', text: 'too few nights' }));
  for (const b of J.limits.joint.filter((q) => q.signal)) {
    add('limits away from zero', 'joint', `${sig(b.pmin)} to ${sig(b.pmax)}`, '', '', `< ${sig(mass(b.m95))}`, '95 % limit of that bin', word('a signal, or activity'));
  }
  for (const run of J.kima) {
    for (const s of run.seeds) {
      const c = s.companion || {};
      // fewer than 300 effective samples: nothing to read in that seed
      const said = s.ess < 300 ? 'too few samples' : `Bayes factor ${s.factor ? sig(s.factor) : `> ${s.ess}`}`;
      add(`kima, ${run.samples} samples, seed ${s.seed}`, 'joint', pm(c.P), pm(c.K), c.e ? sig(c.e[0], 2) : '', s.mass_mjup ? sig(mass(s.mass_mjup)) : '',
        `ln Z ${fmt(s.evidence, 1)}, ${said}, ESS ${s.ess}`, s.seed === run.best ? el('span', { class: 'row' }, word('best seed'), verdictPill(run.says, run.samples)) : '');
    }
  }
  const head = el('tr', {}, ['result', 'from', 'period (d)', 'K (m/s)', 'e', 'mass (M⊕)', 'strength', 'reading'].map((h) => el('th', { text: h })));
  const used = el('p', { class: 'hint', text: `velocities used: ${v.sets.filter((q) => q.nights).map((q) => `${q.name} ${q.nights} nights`).join(', ')}`
    + (v.sets.some((q) => !q.nights) ? `; left out (the same spectra, or too few): ${v.sets.filter((q) => !q.nights).map((q) => q.name).join(', ')}` : '') });
  return el('div', {}, el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, rows))), used);
}

function datasetsTable(data, obj) {
  const head = el('tr', {}, ['dataset', 'kind', 'points', 'nights', 'from', 'to', 'rms', 'robust rms', 'median error', 'report', 'tables'].map((h) => el('th', { text: h })));
  const rows = data.datasets.map((d) => {
    const s = (seriesOf(d, 'night', 'pca2d') || {}).stats || {};
    const kind = d.kind === 'archive' ? 'archive velocities' : (d.series && d.series.pca2d_night ? 'LBL, PCA2D' : 'LBL');
    const report = d.report ? el('button', { type: 'button', class: 'button', text: 'PDF', onclick: () => openReport(d.report) }) : '';
    const repo = d.repo_dir ? el('a', { href: `https://github.com/eartigau/gaucho/tree/main/${d.repo_dir}`, target: '_blank', text: 'GitHub' })
      : (d.kind === 'archive' ? el('a', { href: `https://github.com/eartigau/gaucho/tree/main/targets/${encodeURIComponent(obj)}/archives`, target: '_blank', text: 'GitHub' }) : '');
    return el('tr', {}, el('td', { text: d.label }), el('td', { text: kind }), el('td', { class: 'num', text: s.n || '' }),
      el('td', { class: 'num', text: s.nights || '' }), el('td', { class: 'mono', text: s.first ? rjdToDate(s.first) : '' }),
      el('td', { class: 'mono', text: s.last ? rjdToDate(s.last) : '' }), el('td', { class: 'num', text: fmt(s.rms, 2) }),
      el('td', { class: 'num', text: fmt(s.robust, 2) }), el('td', { class: 'num', text: fmt(s.median_err, 2) }),
      el('td', {}, report), el('td', {}, repo));
  });
  return el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head), el('tbody', {}, rows)));
}

async function openReport(name) {
  const tab = window.open('', '_blank');
  if (tab) tab.document.write('<p style="font-family:sans-serif">Decrypting the report...</p>');
  try {
    const buffer = await decrypt(`data/${encodeURIComponent(name)}`);
    const url = URL.createObjectURL(new Blob([buffer], { type: 'application/pdf' }));
    if (tab) tab.location.href = url; else window.location.href = url;
  } catch (err) {
    if (tab) tab.document.body.textContent = `Could not open the report: ${err.message}`;
  }
}

start();
