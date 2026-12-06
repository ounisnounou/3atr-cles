// 3atr activation app (PC and phone). The signing key never leaves this device unprotected:
// it is kept encrypted with your code (PBKDF2 + AES-GCM). The register of activations can be shared through
// a private GitHub repository (a token you type here, kept on this device only).
'use strict';
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const LS = { get: (k, d) => { try { const v = localStorage.getItem('kg_' + k); return v == null ? d : JSON.parse(v); } catch { return d; } }, set: (k, v) => localStorage.setItem('kg_' + k, JSON.stringify(v)) };
  let lang = LS.get('lang', 'ar');
  const L = (a, f) => (lang === 'fr' ? f : a);
  const app = $('#app');

  /* ---------- base32 (Crockford) — same as the program ---------- */
  const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const b32 = (u8) => { let bits = 0, v = 0, out = ''; for (const b of u8) { v = (v << 8) | b; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(v << (5 - bits)) & 31]; return out; };
  const unb32 = (s) => { s = String(s).toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1'); const out = []; let bits = 0, v = 0; for (const ch of s) { const i = B32.indexOf(ch); if (i < 0) return null; v = ((v << 5) | i) & 0xffffff; bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); };
  const group = (s, n) => s.match(new RegExp(`.{1,${n}}`, 'g')).join('-');
  const b64 = (u8) => btoa(String.fromCharCode(...new Uint8Array(u8)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const EPOCH = Date.UTC(2024, 0, 1);

  /* ---------- the signing key, locked with your code ---------- */
  const enc = new TextEncoder();
  async function lockKey(pkcs8, pin) {
    const salt = crypto.getRandomValues(new Uint8Array(16)); const iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
    const k = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 300000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, pkcs8);
    return { salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  }
  async function unlockKey(box, pin) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
    const k = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(box.salt), iterations: 300000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, k, unb64(box.ct)));
  }
  let SIGN = null; // the private key, only in memory while the app is open
  const pubOf = async (pkcs8) => { const k = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']); const jwk = await crypto.subtle.exportKey('jwk', k); return { key: k, pub: jwk.x.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (jwk.x.length % 4)) % 4) }; };

  async function makeKey(machineCode, branches) {
    const m = unb32(machineCode); if (!m || m.length < 8) throw new Error(L('رمز الحاسوب غير صحيح', 'Code PC invalide'));
    const p = new Uint8Array(12); p[0] = 1; p.set(m.subarray(0, 8), 1);
    const day = Math.floor((Date.now() - EPOCH) / 864e5); p[9] = day >> 8; p[10] = day & 255; p[11] = Math.max(0, Math.min(255, Math.trunc(branches) || 0));
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, SIGN, p));
    const all = new Uint8Array(76); all.set(p); all.set(sig, 12);
    return '3ATR-' + group(b32(all), 6);
  }
  const fmtMachine = (s) => { const c = String(s).toUpperCase().replace(/[^0-9A-Z]/g, ''); return c.length >= 13 ? group(c.slice(0, 13), 5) : c; };

  /* ---------- register + GitHub ---------- */
  const reg = () => LS.get('reg', []);
  const saveReg = (l) => { LS.set('reg', l); };
  const gh = () => LS.get('gh', { token: '', repo: '', path: 'registre.json' });
  const utf8b64 = (s) => b64(enc.encode(s));
  const b64utf8 = (s) => new TextDecoder().decode(unb64(s.replace(/\s/g, '')));
  const merge = (a, b) => { const m = new Map(); for (const x of [...a, ...b]) { const o = m.get(x.id); if (!o || (x.upd || 0) > (o.upd || 0)) m.set(x.id, x); } return [...m.values()].sort((x, y) => (y.date || '').localeCompare(x.date || '')); };
  let syncing = false;
  async function sync(quiet) {
    const g = gh(); const el = $('#sync');
    if (!g.token || !g.repo) { el.textContent = ''; return; }
    if (!navigator.onLine) { el.textContent = '⏸ ' + L('بدون أنترنت', 'hors ligne'); return; }
    if (syncing) return; syncing = true; el.textContent = '⟳';
    const url = `https://api.github.com/repos/${g.repo}/contents/${encodeURIComponent(g.path || 'registre.json')}`;
    const H = { Authorization: 'Bearer ' + g.token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    try {
      for (let tries = 0; tries < 3; tries++) {
        const r = await fetch(url, { headers: H, cache: 'no-store' });
        let remote = []; let sha;
        if (r.status === 200) { const j = await r.json(); sha = j.sha; remote = JSON.parse(b64utf8(j.content) || '[]'); }
        else if (r.status !== 404) throw new Error('GitHub ' + r.status);
        const all = merge(reg(), remote); saveReg(all);
        if (JSON.stringify(all) === JSON.stringify(merge(remote, []))) { el.textContent = '✓ ' + L('متزامن', 'synchronisé'); LS.set('pending', 0); return; }
        const put = await fetch(url, { method: 'PUT', headers: H, body: JSON.stringify({ message: `registre: ${all.length}`, content: utf8b64(JSON.stringify(all, null, 1)), ...(sha ? { sha } : {}) }) });
        if (put.ok) { el.textContent = '✓ ' + L('متزامن', 'synchronisé'); LS.set('pending', 0); return; }
        if (put.status !== 409 && put.status !== 422) throw new Error('GitHub ' + put.status);
      }
      throw new Error(L('تعارض، أعد المحاولة', 'conflit, réessayez'));
    } catch (e) { el.textContent = '⚠ ' + (quiet ? L('لم تتم المزامنة', 'non synchronisé') : e.message); LS.set('pending', 1); }
    finally { syncing = false; if (cur === 'list') draw(); }
  }
  window.addEventListener('online', () => sync(true));

  /* ---------- screens ---------- */
  let cur = 'new'; let lastKey = null; let scanStop = null;
  function header() { $('#htitle').textContent = L('تفعيل', 'Activation'); $('#lang').textContent = lang === 'ar' ? 'FR' : 'ع'; document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'; document.documentElement.lang = lang; }
  $('#lang').onclick = () => { lang = lang === 'ar' ? 'fr' : 'ar'; LS.set('lang', lang); draw(); };

  function draw() {
    header(); if (scanStop) { scanStop(); scanStop = null; }
    if (!window.crypto?.subtle) { app.innerHTML = `<div class="card err">${L('افتح التطبيق من رابط https', 'Ouvrez l\'app depuis une adresse https')}</div>`; return; }
    const box = LS.get('key', null);
    if (!box) return setup();
    if (!SIGN) return unlock(box);
    const tabs = `<div class="tabs"><button class="btn ${cur === 'new' ? 'on' : ''}" data-t="new">＋ ${L('تفعيل جديد', 'Nouvelle activation')}</button><button class="btn ${cur === 'list' ? 'on' : ''}" data-t="list">📋 ${L('السجل', 'Registre')} (${reg().filter((x) => !x.del).length})</button><button class="btn ${cur === 'cfg' ? 'on' : ''}" data-t="cfg">⚙</button></div>`;
    app.innerHTML = tabs + `<div id="body"></div>`;
    app.querySelectorAll('[data-t]').forEach((b) => (b.onclick = () => { cur = b.dataset.t; lastKey = null; pre = null; draw(); }));
    ({ new: screenNew, list: screenList, cfg: screenCfg })[cur]($('#body'));
  }

  function setup() {
    app.innerHTML = `<div class="card"><h2>${L('أول استعمال', 'Première utilisation')}</h2>
      <p class="mut">${L('هذا التطبيق يصنع مفاتيح التفعيل بتوقيعك. اختر:', 'Cette app fabrique les clés d\'activation avec votre signature. Choisissez :')}</p>
      <div class="row"><button class="btn pri" id="gen">🆕 ${L('إنشاء مفتاح توقيع جديد', 'Créer une nouvelle clé de signature')}</button><button class="btn" id="imp">📥 ${L('نقل المفتاح من جهازي الآخر', 'Reprendre la clé de mon autre appareil')}</button></div>
      <div class="note" style="margin-top:12px">${L('أنشئ المفتاح مرة واحدة فقط، على جهاز واحد، ثم انقله للجهاز الآخر. إذا ضاع فلن تستطيع صنع مفاتيح للحواسيب القديمة… احتفظ بنسخة.', 'Créez la clé une seule fois, sur un seul appareil, puis transférez-la. Si elle est perdue, plus aucune clé ne pourra être faite : gardez une copie.')}</div>
      <div id="sbody"></div></div>`;
    $('#gen').onclick = () => askPin(async (pin) => {
      const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      const pk = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
      LS.set('key', await lockKey(pk, pin)); const p = await pubOf(pk); SIGN = p.key; LS.set('pub', p.pub);
      cur = 'cfg'; draw();
    }, true);
    $('#imp').onclick = () => {
      $('#sbody').innerHTML = `<label>${L('نسخة المفتاح (من «⚙ ← نقل المفتاح» في الجهاز الآخر)', 'Copie de la clé (depuis « ⚙ → Transférer » sur l\'autre appareil)')}</label>
        <textarea id="bk" rows="4" dir="ltr"></textarea><div class="row" style="margin-top:8px"><button class="btn" id="scanbk">📷 ${L('مسح QR', 'Scanner le QR')}</button><span class="grow"></span><button class="btn pri" id="okbk">${L('متابعة', 'Continuer')}</button></div><div id="cam"></div><div class="err" id="e"></div>`;
      $('#scanbk').onclick = () => scan($('#cam'), (t) => { $('#bk').value = t; });
      $('#okbk').onclick = () => {
        let o; try { o = JSON.parse(atob($('#bk').value.trim().replace(/^3ATRKEY:/, ''))); } catch { return ($('#e').textContent = L('نسخة غير صالحة', 'Copie invalide')); }
        askPin(async (pin) => { const pk = await unlockKey(o, pin); LS.set('key', await lockKey(pk, pin)); const p = await pubOf(pk); SIGN = p.key; LS.set('pub', p.pub); draw(); }, false, L('الكود الذي يحمي المفتاح في الجهاز الآخر', 'Le code qui protège la clé sur l\'autre appareil'));
      };
    };
  }
  function askPin(fn, twice, hint) {
    const b = $('#sbody') || app;
    b.innerHTML = `<label>${hint || L('اختر كودا يحمي المفتاح (6 أرقام أو أكثر)', 'Choisissez un code qui protège la clé (6 chiffres ou plus)')}</label><input id="p1" type="password" inputmode="numeric">
      ${twice ? `<label>${L('أعد الكود', 'Confirmez')}</label><input id="p2" type="password" inputmode="numeric">` : ''}<div class="err" id="pe"></div><button class="btn pri" id="pok">OK</button>`;
    $('#p1').focus();
    $('#pok').onclick = async () => {
      const a = $('#p1').value; if (a.length < 6) return ($('#pe').textContent = L('6 أرقام على الأقل', '6 chiffres minimum'));
      if (twice && a !== $('#p2').value) return ($('#pe').textContent = L('الكودان مختلفان', 'Codes différents'));
      try { await fn(a); } catch (e) { $('#pe').textContent = /decrypt|operation/i.test(e.name + e.message) ? L('كود خاطئ', 'Code faux') : e.message; }
    };
  }
  function unlock(box) {
    app.innerHTML = `<div class="card" style="max-width:420px;margin:30px auto"><h2>🔒 ${L('افتح التطبيق', 'Déverrouiller')}</h2><label>${L('الكود', 'Code')}</label><input id="u" type="password" inputmode="numeric" autofocus><div class="err" id="ue"></div><button class="btn pri" id="uok" style="width:100%;justify-content:center">${L('فتح', 'Ouvrir')}</button></div>`;
    const go = async () => { try { const pk = await unlockKey(box, $('#u').value); SIGN = (await pubOf(pk)).key; draw(); sync(true); } catch { $('#ue').textContent = L('كود خاطئ', 'Code faux'); $('#u').value = ''; } };
    $('#uok').onclick = go; $('#u').onkeydown = (e) => { if (e.key === 'Enter') go(); }; $('#u').focus();
  }

  let pre = null; // a customer chosen in the register to make a new key (more branches)
  function screenNew(el) {
    if (lastKey) {
      const r = lastKey;
      const wa = r.phone ? `https://wa.me/${r.phone.replace(/\D/g, '').replace(/^0/, '213')}?text=${encodeURIComponent(r.key)}` : `https://wa.me/?text=${encodeURIComponent(r.key)}`;
      el.innerHTML = `<div class="card"><h2>✅ ${L('المفتاح جاهز', 'Clé prête')} · ${esc(r.name)}</h2><div class="code" id="k">${esc(r.key)}</div>
        <div class="row" style="margin-top:10px"><button class="btn pri" id="cp">📋 ${L('نسخ', 'Copier')}</button><a class="btn" style="color:#1c9c4f;text-decoration:none" href="${esc(wa)}" target="_blank" rel="noopener">WhatsApp</a><span class="grow"></span><button class="btn" id="chg">✎ ${L('تغيير عدد الفروع', 'Changer les magasins')}</button><button class="btn" id="again">＋ ${L('تفعيل آخر', 'Autre activation')}</button></div>
        <p class="mut">${L('الفروع', 'Magasins en plus')} : <b>${r.branches ?? 0}</b></p>
        <p class="mut">${L('الزبون يلصق هذا المفتاح في «عطر» ← تفعيل.', 'Le client colle cette clé dans 3atr → Activer.')}</p></div>`;
      $('#cp').onclick = async () => { try { await navigator.clipboard.writeText(r.key); $('#cp').textContent = '✓'; } catch {} };
      $('#again').onclick = () => { lastKey = null; draw(); };
      const ch = $('#chg'); if (ch) ch.onclick = () => { pre = r; lastKey = null; draw(); };
      return;
    }
    el.innerHTML = `<div class="card"><h2>${L('تفعيل حاسوب', 'Activer un ordinateur')}</h2>
      <button class="btn dkb" id="sc" style="width:100%;justify-content:center;padding:14px">📷 ${L('مسح QR من شاشة «عطر»', 'Scanner le QR sur l\'écran de 3atr')}</button><div id="cam" style="margin-top:10px"></div>
      <label>${L('رمز الحاسوب', 'Code PC')} *</label><input id="m" dir="ltr" placeholder="XXXXX-XXXXX-XXX" autocomplete="off" style="font-family:monospace;letter-spacing:1px" value="${esc(pre?.machine || '')}">
      <label>${L('اسم الزبون / المحل', 'Client / magasin')} *</label><input id="n" dir="auto" value="${esc(pre?.name || '')}">
      <label>${L('عدد الفروع (إضافة للمحل الرئيسي)', 'Nombre de magasins en plus du principal')}</label><input id="br" type="number" min="0" max="50" value="${esc(pre?.branches ?? 0)}" dir="ltr" style="max-width:140px">
      <div class="row"><div class="grow"><label>${L('الهاتف', 'Téléphone')}</label><input id="ph" dir="ltr" inputmode="tel" value="${esc(pre?.phone || '')}"></div><div class="grow"><label>${L('المبلغ (دج)', 'Montant (DA)')}</label><input id="am" inputmode="decimal" dir="ltr"></div></div>
      <label>${L('ملاحظة', 'Note')}</label><input id="no" dir="auto">
      <div class="err" id="e"></div><button class="btn pri" id="go" style="width:100%;justify-content:center;padding:14px">🔑 ${L('صنع المفتاح', 'Générer la clé')}</button></div>`;
    $('#sc').onclick = () => scan($('#cam'), (t) => {
      const m = /^3ATR:([0-9A-Z-]+):?(.*)$/i.exec(t.trim()); if (!m) { $('#e').textContent = L('هذا ليس QR عطر', 'Ce n\'est pas un QR 3atr'); return; }
      $('#m').value = fmtMachine(m[1]); if (m[2] && !$('#n').value) $('#n').value = decodeURIComponent(m[2]); $('#n').focus();
    });
    $('#go').onclick = async () => {
      const machine = fmtMachine($('#m').value); const name = $('#n').value.trim();
      if (machine.replace(/-/g, '').length !== 13) return ($('#e').textContent = L('رمز الحاسوب: 13 حرفا', 'Code PC : 13 caractères'));
      if (!name) return ($('#e').textContent = L('اكتب اسم الزبون', 'Indiquez le client'));
      try {
        const branches = Math.max(0, Math.trunc(Number($('#br').value)) || 0);
        const key = await makeKey(machine, branches);
        const old = reg().find((x) => x.machine === machine && !x.del);
        const rec = { id: old?.id || (Date.now().toString(36) + Math.random().toString(36).slice(2, 6)), machine, name, phone: $('#ph').value.trim(), amount: (old?.amount || 0) + (Number(String($('#am').value).replace(',', '.')) || 0), note: $('#no').value.trim(), key, branches, type: 'perm', date: new Date().toISOString().slice(0, 16).replace('T', ' '), dev: LS.get('dev', navigator.userAgent.includes('Mobile') ? 'phone' : 'pc'), upd: Date.now() };
        saveReg(merge(reg(), [rec])); lastKey = rec; pre = null; draw(); sync(true);
      } catch (e) { $('#e').textContent = e.message; }
    };
  }

  function screenList(el) {
    const q = LS.get('q', '');
    const all = reg().filter((x) => !x.del);
    const list = all.filter((x) => !q || [x.name, x.phone, x.machine, x.note].join(' ').toLowerCase().includes(q.toLowerCase()));
    const sum = all.reduce((a, x) => a + (x.amount || 0), 0);
    el.innerHTML = `<div class="card"><div class="row"><input id="q" placeholder="${L('بحث…', 'Rechercher…')}" value="${esc(q)}" class="grow" style="width:auto"><button class="btn" id="sy">⟳</button></div>
      <div class="mut" style="margin:8px 0">${all.length} ${L('حاسوب مفعّل', 'ordinateurs activés')} · ${sum.toLocaleString('fr-FR')} DA</div>
      ${list.map((x) => `<div class="it"><div class="grow"><b>${esc(x.name)}</b> <span class="pill">${esc(x.dev || '')}</span> <span class="pill">🏬 ${1 + (x.branches || 0)}</span><div class="mut" dir="ltr" style="text-align:start">${esc(x.machine)} · ${esc(x.date)}${x.phone ? ' · ' + esc(x.phone) : ''}</div>${x.note ? `<div class="mut">${esc(x.note)}</div>` : ''}</div>
        <div style="text-align:end"><b>${x.amount ? x.amount.toLocaleString('fr-FR') + ' DA' : ''}</b><div class="row" style="justify-content:flex-end;margin-top:4px"><button class="btn" data-k="${esc(x.id)}" style="padding:6px 10px">🔑</button><button class="btn danger" data-d="${esc(x.id)}" style="padding:6px 10px">✕</button></div></div></div>`).join('') || `<div class="mut">${L('لا شيء', 'Rien')}</div>`}</div>`;
    $('#q').oninput = (e) => { LS.set('q', e.target.value); const p = e.target.selectionStart; draw(); const i = $('#q'); i.focus(); i.setSelectionRange(p, p); };
    $('#sy').onclick = () => sync();
    el.querySelectorAll('[data-k]').forEach((b) => (b.onclick = () => { lastKey = reg().find((x) => x.id === b.dataset.k); cur = 'new'; draw(); }));
    el.querySelectorAll('[data-d]').forEach((b) => (b.onclick = () => { if (!confirm(L('حذف من السجل؟ (المفتاح يبقى صالحا عند الزبون)', 'Retirer du registre ? (la clé reste valable chez le client)'))) return; saveReg(reg().map((x) => (x.id === b.dataset.d ? { ...x, del: 1, upd: Date.now() } : x))); draw(); sync(true); }));
  }

  function screenCfg(el) {
    const g = gh(); const pub = LS.get('pub', '');
    el.innerHTML = `<div class="card"><h2>🔐 ${L('المفتاح العام', 'Clé publique')}</h2><p class="mut">${L('هذا ليس سرا. أرسله ليوضع داخل برنامج «عطر» (مرة واحدة).', 'Ce n\'est pas un secret. Envoyez-la pour qu\'elle soit mise dans 3atr (une seule fois).')}</p><div class="code">${esc(pub)}</div><button class="btn" id="cpub" style="margin-top:8px">📋 ${L('نسخ', 'Copier')}</button></div>
      <div class="card"><h2>☁️ GitHub</h2><p class="mut">${L('مستودع خاص (Private) + Token محدود بهذا المستودع (Contents: Read and write). يبقى في هذا الجهاز فقط.', 'Dépôt privé + token limité à ce dépôt (Contents : Read and write). Gardé sur cet appareil seulement.')}</p>
        <label>${L('المستودع', 'Dépôt')} (owner/nom)</label><input id="gr" dir="ltr" value="${esc(g.repo)}" placeholder="ounisnounou/3atr-licences">
        <label>Token</label><input id="gt" dir="ltr" type="password" value="${esc(g.token)}" placeholder="github_pat_…" autocomplete="off">
        <label>${L('اسم الملف', 'Fichier')}</label><input id="gp" dir="ltr" value="${esc(g.path || 'registre.json')}">
        <label>${L('اسم هذا الجهاز', 'Nom de cet appareil')}</label><input id="gd" value="${esc(LS.get('dev', ''))}" placeholder="${L('هاتف / حاسوب', 'téléphone / PC')}">
        <div class="row" style="margin-top:10px"><button class="btn pri" id="gs">${L('حفظ ومزامنة', 'Enregistrer et synchroniser')}</button><span class="grow"></span><button class="btn" id="exp">⬇ ${L('ملف السجل', 'Fichier registre')}</button><label class="btn" style="margin:0;color:inherit">⬆ ${L('دمج ملف', 'Fusionner un fichier')}<input type="file" id="impf" accept=".json" hidden></label></div></div>
      <div class="card"><h2>📲 ${L('نقل المفتاح لجهاز آخر', 'Transférer la clé vers un autre appareil')}</h2><p class="mut">${L('المفتاح يبقى مشفرا بكودك. على الجهاز الآخر: «نقل المفتاح من جهازي الآخر» ثم امسح هذا QR.', 'La clé reste chiffrée par votre code. Sur l\'autre appareil : « Reprendre la clé », puis scannez ce QR.')}</p>
        <button class="btn" id="showbk">${L('إظهار QR', 'Afficher le QR')}</button><div id="bkqr" class="qr" style="margin-top:10px"></div></div>
      <div class="card"><button class="btn" id="lock">🔒 ${L('قفل التطبيق', 'Verrouiller')}</button></div>`;
    $('#cpub').onclick = async () => { try { await navigator.clipboard.writeText(pub); $('#cpub').textContent = '✓'; } catch {} };
    $('#gs').onclick = () => { LS.set('gh', { repo: $('#gr').value.trim().replace(/^https:\/\/github.com\//, '').replace(/\.git$/, ''), token: $('#gt').value.trim(), path: $('#gp').value.trim() || 'registre.json' }); if ($('#gd').value.trim()) LS.set('dev', $('#gd').value.trim()); sync(); };
    $('#exp').onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(reg(), null, 1)], { type: 'application/json' })); a.download = 'registre-3atr.json'; a.click(); };
    $('#impf').onchange = async (e) => { try { const l = JSON.parse(await e.target.files[0].text()); if (!Array.isArray(l)) throw 0; saveReg(merge(reg(), l)); alert('✓ ' + l.length); sync(true); } catch { alert(L('ملف غير صالح', 'Fichier invalide')); } };
    $('#showbk').onclick = () => { const t = '3ATRKEY:' + btoa(JSON.stringify(LS.get('key'))); const q = qrcode(0, 'L'); q.addData(t); q.make(); $('#bkqr').innerHTML = q.createSvgTag({ cellSize: 4, margin: 2, scalable: true }) + `<textarea rows="3" dir="ltr" readonly style="margin-top:8px">${esc(t)}</textarea>`; };
    $('#lock').onclick = () => { SIGN = null; draw(); };
  }

  /* ---------- camera QR (Chrome / Android) ---------- */
  async function scan(box, cb) {
    if (!('BarcodeDetector' in window)) { box.innerHTML = `<div class="note">${L('المسح غير متاح في هذا المتصفح: اكتب الرمز باليد أو استعمل Chrome.', 'Scan indisponible dans ce navigateur : tapez le code ou utilisez Chrome.')}</div>`; return; }
    if (scanStop) scanStop();
    box.innerHTML = `<video playsinline muted></video><button class="btn" id="stop" style="margin-top:6px">${L('إيقاف', 'Arrêter')}</button>`;
    const v = box.querySelector('video'); let on = true; let stream;
    const stop = () => { on = false; stream?.getTracks().forEach((t) => t.stop()); box.innerHTML = ''; };
    scanStop = stop; box.querySelector('#stop').onclick = () => { stop(); scanStop = null; };
    try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } }); v.srcObject = stream; await v.play(); }
    catch { box.innerHTML = `<div class="note">${L('لا يمكن فتح الكاميرا', 'Caméra inaccessible')}</div>`; return; }
    const det = new BarcodeDetector({ formats: ['qr_code'] });
    const loop = async () => { if (!on) return; try { const r = await det.detect(v); if (r[0]?.rawValue) { stop(); scanStop = null; if (navigator.vibrate) navigator.vibrate(60); cb(r[0].rawValue); return; } } catch {} setTimeout(loop, 250); };
    loop();
  }

  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
  draw();
})();
