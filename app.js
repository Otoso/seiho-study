'use strict';
/* 生保講座 学習カード
 * ・問題データは data.bin(AES-GCMで暗号化)。鍵は共有リンクの #k=… にだけ含まれる
 * ・学習記録はこの端末のブラウザ(localStorage)に学習者ごとに保存。ログイン不要
 * ・出題の間隔はAnki(SM-2)と同じ考え方
 */
(() => {
  const APP = document.getElementById('app');
  const DAY = 864e5, MIN = 6e4;
  const LS_KEY = 'seiho.key', LS_PROFILES = 'seiho.profiles', LS_PROG = id => 'seiho.p.' + id;
  const SUBJ_SHORT = { '生命保険会計': '会計', '生命保険商品と営業': '商品と営業', '生命保険と税法': '税法', '資産の運用': '資産運用' };

  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
  const deckLabel = d => String(d).replace(/^\d+_/, '');
  const newId = () => 'p' + Math.random().toString(36).slice(2, 10);
  const hash = str => { let h = 2166136261; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };

  // ---------- 日付(Ankiと同じく午前4時で日付が変わる) ----------
  const dayOf = ts => { const d = new Date(ts - 4 * 36e5); return Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY); };
  const dayStart = day => { const u = new Date(day * DAY); return new Date(u.getUTCFullYear(), u.getUTCMonth(), u.getUTCDate(), 4).getTime(); };
  const dayLabel = day => { const u = new Date(day * DAY); return `${u.getUTCMonth() + 1}/${u.getUTCDate()}`; };
  const wday = day => '日月火水木金土'[new Date(day * DAY).getUTCDay()];
  const hhmm = ts => { const d = new Date(ts); return `${d.getHours()}:${String(d.getMinutes()).padStart(2, '0')}`; };

  // ---------- 設定の既定値 ----------
  const DEF = {
    newPerDay: 20, revPerDay: 200, learnSteps: [1, 10], relearnSteps: [10],
    gradIvl: 1, easyIvl: 4, startEase: 2.5, easyBonus: 1.3, hardMul: 1.2, maxIvl: 36500,
    newOrder: 'order', bury: true, theme: 'auto', zoom: 1,
  };

  // ---------- 状態 ----------
  let DB = null, EXP = null; // EXP: 公開期限(ISO文字列)
  const NOTES = new Map(), CARD = new Map(), CARDS = [], DECKS = {};
  let SUBJ = [];
  let PROF = null, P = null;
  let VIEW = { v: 'home' };
  let SES = null; // 学習中のセッション
  const open = JSON.parse(sessionStorage.getItem('seiho.open') || '{}');

  // ---------- 保存 ----------
  function loadProfiles() {
    let pr = null;
    try { pr = JSON.parse(localStorage.getItem(LS_PROFILES)); } catch { /* 壊れていたら作り直す */ }
    if (!pr || !Array.isArray(pr.list) || !pr.list.length) {
      const id = newId();
      pr = { list: [{ id, name: '学習者1' }], cur: id };
    }
    if (!pr.list.some(p => p.id === pr.cur)) pr.cur = pr.list[0].id;
    localStorage.setItem(LS_PROFILES, JSON.stringify(pr));
    return pr;
  }
  const saveProfiles = () => localStorage.setItem(LS_PROFILES, JSON.stringify(PROF));
  const curName = () => PROF.list.find(p => p.id === PROF.cur)?.name || '';
  function normProg(p) {
    p = p && typeof p === 'object' ? p : {};
    p.v = 1;
    if (!p.cards || typeof p.cards !== 'object') p.cards = {};
    if (!p.days || typeof p.days !== 'object') p.days = {};
    if (!Array.isArray(p.log)) p.log = [];
    p.set = { ...DEF, ...(p.set || {}) };
    return p;
  }
  function loadProg(id) {
    let p = null;
    try { p = JSON.parse(localStorage.getItem(LS_PROG(id))); } catch { /* 空から */ }
    return normProg(p);
  }
  let persistAsked = false;
  function save() {
    try { localStorage.setItem(LS_PROG(PROF.cur), JSON.stringify(P)); }
    catch { toast('学習記録を保存できませんでした。端末の空き容量を確認してください。'); }
    if (!persistAsked && navigator.storage?.persist) { persistAsked = true; navigator.storage.persist().catch(() => {}); }
  }
  function switchProfile(id) {
    PROF.cur = id; saveProfiles(); P = loadProg(id); applyTheme(); SES = null;
  }

  // ---------- 鍵とデータ ----------
  const b64urlToBytes = s => {
    s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    const bin = atob(s); const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const bytesToB64url = bytes => {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  function keyFromHash() {
    const m = location.hash.match(/(?:^#|&)k=([A-Za-z0-9_-]{43})/) || location.hash.match(/^#([A-Za-z0-9_-]{43})$/);
    return m ? m[1] : null;
  }
  async function decryptData(k) {
    const res = await fetch('data.bin', { cache: 'no-cache' });
    if (!res.ok) throw new Error('data');
    const buf = new Uint8Array(await res.arrayBuffer());
    const key = await crypto.subtle.importKey('raw', b64urlToBytes(k), 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
    const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'));
    return JSON.parse(await new Response(stream).text());
  }
  function indexData(db) {
    DB = db; SUBJ = db.subjects;
    let i = 0;
    for (const n of db.notes) {
      NOTES.set(n.id, n);
      for (const c of (n.k === 'c' ? n.c : [0])) {
        const card = { id: n.k === 'c' ? `${n.id}:${c}` : n.id, nid: n.id, s: n.s, d: n.d, n: c, i: i++ };
        CARDS.push(card); CARD.set(card.id, card);
      }
      (DECKS[n.s] ||= new Set()).add(n.d);
    }
    for (const s of SUBJ) DECKS[s] = [...(DECKS[s] || [])].sort();
    const st = document.createElement('style'); st.textContent = db.css || ''; document.head.appendChild(st);
  }

  // ---------- 日ごとの記録 ----------
  const emptyDay = () => ({ nn: {}, rr: {}, xn: {}, b: [], c: 0, ok: 0, t: 0 });
  function dayRec(day, create) {
    let d = P.days[day];
    if (!d) { d = emptyDay(); if (create) P.days[day] = d; }
    return d;
  }
  function pruneDays(today) {
    for (const k of Object.keys(P.days)) {
      if (+k < today && P.days[k].b?.length) P.days[k].b = [];
      if (+k < today - 400) delete P.days[k];
    }
  }

  // ---------- スケジューラ(Anki SM-2 方式) ----------
  function fuzz(ivl) {
    if (ivl < 3) return ivl;
    const f = ivl < 7 ? 0.15 : ivl < 20 ? 0.1 : 0.05;
    const d = Math.max(1, Math.round(ivl * f));
    return ivl + Math.floor(Math.random() * (2 * d + 1)) - d;
  }
  function hardDelay(steps, st) {
    if (st > 0) return steps[Math.min(st, steps.length - 1)];
    return steps.length > 1 ? (steps[0] + steps[1]) / 2 : Math.min(steps[0] * 1.5, steps[0] + 1440);
  }
  function schedule(c, ease, now, useFuzz) {
    const S = P.set, today = dayOf(now);
    const n = { ...c };
    delete n.sus;
    n.r = (c.r || 0) + 1;
    const graduate = ivl => { n.q = 2; n.ivl = Math.max(1, useFuzz ? fuzz(ivl) : ivl); n.due = today + n.ivl; delete n.st; return n; };
    if (!c.q || c.q === 1) {
      const steps = S.learnSteps;
      if (!c.q) { n.e = S.startEase; n.st = 0; }
      if (ease === 1) { n.q = 1; n.st = 0; n.due = now + steps[0] * MIN; }
      else if (ease === 2) { n.q = 1; n.st = n.st || 0; n.due = now + hardDelay(steps, n.st) * MIN; }
      else if (ease === 3) {
        const st = (n.st || 0) + 1;
        if (st >= steps.length) return graduate(S.gradIvl);
        n.q = 1; n.st = st; n.due = now + steps[st] * MIN;
      } else return graduate(S.easyIvl);
      return n;
    }
    if (c.q === 2) {
      const late = Math.max(0, today - c.due), ivl = c.ivl || 1, e = c.e || S.startEase;
      if (ease === 1) {
        n.l = (c.l || 0) + 1; n.e = Math.max(1.3, e - 0.2); n.ivl = 1;
        n.q = 3; n.st = 0; n.due = now + S.relearnSteps[0] * MIN;
        return n;
      }
      const hard = Math.max(ivl + 1, Math.round(ivl * S.hardMul));
      const good = Math.max(hard + 1, Math.round((ivl + late / 2) * e));
      const easy = Math.max(good + 1, Math.round((ivl + late) * e * S.easyBonus));
      let ni = ease === 2 ? hard : ease === 3 ? good : easy;
      if (ease === 2) n.e = Math.max(1.3, e - 0.15);
      if (ease === 4) n.e = e + 0.15;
      if (useFuzz) ni = Math.max(ivl + 1, fuzz(ni));
      n.ivl = Math.min(ni, S.maxIvl); n.q = 2; n.due = today + n.ivl;
      return n;
    }
    // q === 3 再学習中
    const steps = S.relearnSteps;
    if (ease === 1) { n.st = 0; n.due = now + steps[0] * MIN; }
    else if (ease === 2) { n.due = now + hardDelay(steps, n.st || 0) * MIN; }
    else if (ease === 3) {
      const st = (n.st || 0) + 1;
      if (st >= steps.length) { n.q = 2; n.due = today + (n.ivl || 1); delete n.st; }
      else { n.st = st; n.due = now + steps[st] * MIN; }
    } else { n.q = 2; n.ivl = (n.ivl || 1) + 1; n.due = today + n.ivl; delete n.st; }
    return n;
  }
  function fmtDays(d) {
    if (d < 30) return `${Math.max(1, Math.round(d))}日`;
    if (d < 365) return `${+(d / 30).toFixed(1)}か月`;
    return `${+(d / 365).toFixed(1)}年`;
  }
  function fmtWait(ms) {
    const m = ms / MIN;
    if (m < 60) return `${Math.max(1, Math.round(m))}分`;
    const h = m / 60;
    if (h < 24) return `${+h.toFixed(h < 10 ? 1 : 0)}時間`;
    return fmtDays(h / 24);
  }
  function previewLabel(st, ease, now) {
    const n = schedule(st, ease, now, false);
    return n.q === 2 ? fmtDays(n.due - dayOf(now)) : fmtWait(n.due - now);
  }

  // ---------- 出題キュー ----------
  const inScope = (c, sc) => (!sc.s || c.s === sc.s) && (!sc.d || c.d === sc.d);
  function gather(sc, now = Date.now()) {
    const S = P.set, today = dayOf(now), cut = dayStart(today + 1), D = dayRec(today);
    const buried = S.bury ? new Set(D.b) : new Set();
    const learnNow = [], learnLater = [], rev = {}, neu = {};
    for (const c of CARDS) {
      if (!inScope(c, sc)) continue;
      const st = P.cards[c.id];
      if (st?.sus) continue;
      if (!st || !st.q) { if (!buried.has(c.nid)) (neu[c.s] ||= []).push(c); continue; }
      if (st.q === 1 || st.q === 3) { if (st.due <= now) learnNow.push(c); else if (st.due < cut) learnLater.push(c); }
      else if (st.q === 2 && st.due <= today && !buried.has(c.nid)) (rev[c.s] ||= []).push(c);
    }
    const byDue = (a, b) => P.cards[a.id].due - P.cards[b.id].due;
    const onePerNote = list => { if (!S.bury) return list; const seen = new Set(); return list.filter(c => !seen.has(c.nid) && seen.add(c.nid)); };
    const revOut = [], newOut = [];
    for (const s of SUBJ) {
      if (rev[s]) {
        const r = onePerNote(rev[s].sort((a, b) => byDue(a, b) || hash(a.id + today) - hash(b.id + today)));
        revOut.push(...r.slice(0, Math.max(0, S.revPerDay - (D.rr[s] || 0))));
      }
      if (neu[s]) {
        let n = neu[s];
        if (S.newOrder === 'random') n.sort((a, b) => hash(a.nid) - hash(b.nid) || a.n - b.n);
        n = onePerNote(n);
        newOut.push(...n.slice(0, Math.max(0, S.newPerDay + (D.xn[s] || 0) - (D.nn[s] || 0))));
      }
    }
    learnNow.sort(byDue); learnLater.sort(byDue);
    return { learnNow, learnLater, rev: revOut, neu: newOut, counts: { n: newOut.length, l: learnNow.length + learnLater.length, r: revOut.length } };
  }
  function pickNext() {
    const now = Date.now(), g = gather(SES.scope, now);
    if (g.learnNow.length) return g.learnNow[0];
    const R = g.rev.length, N = g.neu.length;
    if (R && N) {
      const every = Math.max(1, Math.floor((R + N) / N));
      if (SES.sinceNew + 1 >= every) { SES.sinceNew = 0; return g.neu[0]; }
      SES.sinceNew++; return g.rev[0];
    }
    if (R) return g.rev[0];
    if (N) return g.neu[0];
    if (g.learnLater.length && P.cards[g.learnLater[0].id].due - now <= 20 * MIN) return g.learnLater[0];
    return null;
  }

  // ---------- カードの表示 ----------
  const CLOZE_RE = /\{\{c(\d+)::([\s\S]*?)(?:::([\s\S]*?))?\}\}/g;
  function cloze(html, n, reveal) {
    return html.replace(CLOZE_RE, (m, num, ans, hint) => {
      if (+num !== n) return ans;
      return reveal ? `<span class="cloze">${ans}</span>` : `<span class="cloze">[${hint ? esc(hint) : '…'}]</span>`;
    });
  }
  const isRich = html => /class="ap\b/.test(html);
  const NOEXP = /^(?:解説:\s*)?教科書が未整備のため、解説は未記載です[^<]*$/;
  function plainFront(note, body) {
    let head = '', m = body.match(/^(?:【([^】]*)】|\[([^\]]*)\])<br>/);
    if (m) { head = m[1] ?? m[2]; body = body.slice(m[0].length); }
    const kind = note.k === 'c' ? '穴埋め' : deckLabel(note.d);
    return `<div class="qhead"><span class="qid">${esc(SUBJ_SHORT[note.s] || note.s)} ${esc(kind)}</span>${head ? `<span class="cat">${head}</span>` : ''}</div><div class="qtext long">${body}</div>`;
  }
  const NOEXP_HTML = `<div class="noexp">解説はまだありません(教科書の入手後に追加予定)</div>`;
  function srcFromTags(note) {
    const s = note.t.map(t => t.match(/^出典:(\d{4})([A-Z])$/)).filter(Boolean).map(m => `${m[1]}年度 ${m[2]}`);
    return s.length ? `<div class="src">出題: ${esc(s.join(' ／ '))}</div>` : '';
  }
  function plainBack(note, back) {
    if (note.k === 'c') {
      let src = '';
      back = back.replace(/(?:<br>|\s)*[（(]出典[:：]\s*([^)）]*)[)）]\s*$/, (m, s) => { src = s; return ''; }).trim();
      const body = !back || NOEXP.test(back) ? NOEXP_HTML : `<div class="core">${back}</div>`;
      return body + (src ? `<div class="src">出題: ${esc(src.replace(/フォーム/g, ''))}</div>` : '');
    }
    let out = '';
    const m = back.match(/^正解:\s*([^<]+?)\s*(?:<br>\s*)*(?:解説:\s*)?([\s\S]*)$/);
    if (m) {
      const a = m[1];
      // 正解の選択肢の文を表から拾う(「イ. A-営利」→「A-営利」)
      const cm = note.f.match(new RegExp(`(?:^|<br>)${a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[.．]\\s*([\\s\\S]*?)(?=<br>|$)`));
      const term = cm ? cm[1] : a === '正' ? '正しい' : a === '誤' ? '誤り' : '';
      const plainLen = term.replace(/<[^>]+>/g, '').length;
      out += `<div class="ans"><span class="lt ok">${esc(a)}</span><div class="at"><div class="k">正解</div>${term ? `<div class="term${plainLen > 30 ? ' long' : ''}">${term}</div>` : ''}</div></div>`;
      const ex = m[2].trim();
      out += !ex || NOEXP.test(ex) ? NOEXP_HTML : `<div class="core">${ex}</div>`;
    } else out = `<div class="core">${back}</div>`;
    return out + srcFromTags(note);
  }
  function cardHtml(card, reveal) {
    const note = NOTES.get(card.nid);
    const front = note.k === 'c' ? cloze(note.f, card.n, reveal) : note.f;
    if (isRich(note.f)) {
      if (!reveal) return front;
      if (note.k === 'c') return front + note.b;
      return isRich(note.b) ? note.b : front + `<hr id="answer">` + note.b;
    }
    let h = plainFront(note, front);
    if (reveal) h += `<hr class="answer" id="answer">` + plainBack(note, note.b);
    return `<div class="ap plain">${h}</div>`;
  }
  const cardBox = inner => `<div class="card${document.documentElement.classList.contains('dark') ? ' nightMode' : ''}">${inner}</div>`;

  // ---------- テーマ ----------
  const mq = matchMedia('(prefers-color-scheme: dark)');
  function applyTheme() {
    const t = P?.set.theme || 'auto';
    const dark = t === 'dark' || (t === 'auto' && mq.matches);
    document.documentElement.classList.toggle('dark', dark);
  }
  mq.addEventListener?.('change', () => { applyTheme(); render(); });

  // ---------- 小物 ----------
  let toastTimer;
  function toast(msg) {
    $('.toast')?.remove(); clearTimeout(toastTimer);
    const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg; document.body.appendChild(t);
    toastTimer = setTimeout(() => t.remove(), 2600);
  }
  function go(v, push = true) {
    VIEW = v;
    if (push) history.pushState(v, '', location.href);
    else history.replaceState(v, '', location.href);
    window.scrollTo(0, 0);
    render();
  }
  addEventListener('popstate', e => { closeModal(); VIEW = e.state || { v: 'home' }; if (VIEW.v !== 'study') SES = null; render(); });
  const scopeName = sc => sc.s ? (sc.d ? `${sc.s} › ${deckLabel(sc.d)}` : sc.s) : '全科目';
  const cntSpan = (n, cls) => `<span class="cnt ${n ? cls : 'z'}">${n}</span>`;

  function topBar(title, extra = '') {
    const v = VIEW.v;
    const nb = (id, label) => `<button class="iconbtn${v === id ? ' on' : ''}" data-go="${id}">${label}</button>`;
    return `<div class="top"><div class="top-in">
      <h1>${title}</h1>${extra}
      <nav class="nav">${nb('home', 'ホーム')}${nb('browse', '一覧')}${nb('stats', '統計')}${nb('settings', '設定')}</nav>
    </div></div>`;
  }
  function bindCommon() {
    $$('[data-go]').forEach(b => b.onclick = () => go({ v: b.dataset.go }));
  }

  // ---------- 画面: ホーム(デッキ一覧) ----------
  function renderHome() {
    const D = dayRec(dayOf(Date.now()));
    const row = (sc, cls, name, toggle = '') => {
      const c = gather(sc).counts;
      return `<div class="drow ${cls}" data-s="${esc(sc.s || '')}" data-d="${esc(sc.d || '')}">
        <div class="nm">${toggle}<span>${esc(name)}</span></div>${cntSpan(c.n, 'c-n')}${cntSpan(c.l, 'c-l')}${cntSpan(c.r, 'c-r')}</div>`;
    };
    let rows = row({}, 'all', '全科目をまとめて学習');
    for (const s of SUBJ) {
      const isOpen = !!open[s];
      rows += row({ s }, '', s, `<button class="tog" data-tog="${esc(s)}" aria-label="開閉">${isOpen ? '▼' : '▶'}</button>`);
      if (isOpen) for (const d of DECKS[s]) rows += row({ s, d }, 'sub', deckLabel(d));
    }
    APP.innerHTML = topBar('<span class="long-title">生保講座 学習カード</span><span class="short-title">生保学習</span>', `<button class="who" data-go="settings" title="学習者">${esc(curName())}</button>`) + `
      <main class="main">
        <div class="today"><span>今日の学習 <b>${D.c}</b> 枚</span><span><b>${Math.round(D.t / MIN)}</b> 分</span>${D.c ? `<span>正解率 <b>${Math.round(D.ok / D.c * 100)}</b>%</span>` : ''}</div>
        <div class="sec-title">科目</div>
        <div class="panel decks">
          <div class="dhead"><span style="text-align:left">デッキ</span><span>新規</span><span>学習中</span><span>復習</span></div>
          ${rows}
        </div>
        <p class="small muted" style="margin:14px 4px;line-height:1.8">
          科目名をタップすると学習を始められます。▶で「穴埋め・選択・正誤・組み合わせ」に分けて学習できます。<br>
          学習記録はこの端末のブラウザに「${esc(curName())}」として自動保存されます(ログイン不要)。
          ${EXP ? `<br>このサイトの公開は <b>${esc(expLabel(EXP))}</b> までです。` : ''}
        </p>
      </main>`;
    bindCommon();
    $$('.drow').forEach(r => r.onclick = e => {
      if (e.target.closest('[data-tog]')) return;
      go({ v: 'overview', s: r.dataset.s || null, d: r.dataset.d || null });
    });
    $$('[data-tog]').forEach(b => b.onclick = e => {
      e.stopPropagation(); const s = b.dataset.tog; open[s] = !open[s];
      sessionStorage.setItem('seiho.open', JSON.stringify(open)); render();
    });
  }

  // ---------- 画面: デッキの概要 ----------
  function stateOf(st) {
    if (st?.sus) return 's';
    if (!st || !st.q) return 'n';
    if (st.q === 2) return st.ivl >= 21 ? 'm' : 'r';
    return 'l';
  }
  function breakdown(sc) {
    const b = { n: 0, l: 0, r: 0, m: 0, s: 0, all: 0 };
    for (const c of CARDS) if (inScope(c, sc)) { b[stateOf(P.cards[c.id])]++; b.all++; }
    return b;
  }
  function renderOverview() {
    const sc = { s: VIEW.s || null, d: VIEW.d || null };
    const g = gather(sc), c = g.counts, b = breakdown(sc);
    const any = c.n + c.l + c.r > 0;
    const subjects = sc.s ? [sc.s] : SUBJ;
    const left = subjects.some(s => CARDS.some(x => x.s === s && inScope(x, sc) && !P.cards[x.id]));
    APP.innerHTML = topBar(esc(scopeName(sc))) + `
      <main class="main">
        <div class="panel ov">
          <h2>${esc(scopeName(sc))}</h2>
          <div class="muted small">全 ${b.all} 枚</div>
          <div class="bigc">
            <div><b class="c-n">${c.n}</b>新規</div>
            <div><b class="c-l">${c.l}</b>学習中</div>
            <div><b class="c-r">${c.r}</b>復習</div>
          </div>
          <button class="btn primary wide" id="start" ${any ? '' : 'disabled'}>${any ? '学習する' : '今日の分は終わりました'}</button>
          ${left ? `<div style="margin-top:10px"><button class="btn" id="more">今日の新規カードを+10枚</button></div>` : ''}
          <div class="kv" style="margin-top:18px">
            <div><b>${b.n}</b>未学習</div><div><b>${b.l}</b>学習中</div><div><b>${b.r}</b>復習中</div><div><b>${b.m}</b>習熟</div>${b.s ? `<div><b>${b.s}</b>停止中</div>` : ''}
          </div>
          <div style="margin-top:14px"><button class="btn" id="browse">このデッキのカード一覧</button></div>
        </div>
        <p class="small muted" style="margin:12px 4px;line-height:1.8">
          新規は1日に科目ごと${P.set.newPerDay}枚まで(設定で変更できます)。習熟=次の復習まで21日以上のカード。
        </p>
      </main>`;
    bindCommon();
    $('#start').onclick = () => startStudy(sc);
    if ($('#more')) $('#more').onclick = () => {
      const D = dayRec(dayOf(Date.now()), true);
      for (const s of subjects) D.xn[s] = (D.xn[s] || 0) + 10;
      save(); toast('今日の新規カードを10枚増やしました'); render();
    };
    $('#browse').onclick = () => go({ v: 'browse', s: sc.s, d: sc.d });
  }

  // ---------- 画面: 学習 ----------
  function startStudy(sc) {
    SES = { scope: sc, cur: null, shown: false, sinceNew: 0, undo: [], shownAt: Date.now(), count: 0 };
    SES.cur = pickNext();
    go({ v: 'study', s: sc.s, d: sc.d });
  }
  function nextCard() {
    SES.cur = pickNext(); SES.shown = false; SES.shownAt = Date.now();
    render(); window.scrollTo(0, 0);
  }
  function answer(ease) {
    if (!SES?.cur || !SES.shown) return;
    const now = Date.now(), c = SES.cur, prev = P.cards[c.id], st = prev || { q: 0 };
    const today = dayOf(now), D = dayRec(today, true);
    SES.undo.push({ id: c.id, prev: prev ? { ...prev } : null, day: JSON.parse(JSON.stringify(D)), dayKey: today, logLen: P.log.length, sinceNew: SES.sinceNew });
    if (SES.undo.length > 30) SES.undo.shift();
    const next = schedule(st, ease, now, true);
    P.cards[c.id] = next;
    if (!st.q) D.nn[c.s] = (D.nn[c.s] || 0) + 1;
    else if (st.q === 2) D.rr[c.s] = (D.rr[c.s] || 0) + 1;
    if (!D.b.includes(c.nid)) D.b.push(c.nid);
    const spent = Math.max(0, Math.min(now - SES.shownAt, 60000));
    D.c++; if (ease > 1) D.ok++; D.t += spent;
    P.log.push([now, c.id, ease, st.q || 0, next.q === 2 ? next.ivl : -Math.round((next.due - now) / 1000), spent]);
    if (P.log.length > 50000) P.log.splice(0, P.log.length - 50000);
    pruneDays(today);
    save();
    SES.count++;
    nextCard();
  }
  function undo() {
    const u = SES?.undo.pop();
    if (!u) return;
    if (u.prev) P.cards[u.id] = u.prev; else delete P.cards[u.id];
    P.days[u.dayKey] = u.day;
    P.log.length = Math.min(P.log.length, u.logLen);
    SES.sinceNew = u.sinceNew;
    SES.cur = CARD.get(u.id); SES.shown = false; SES.shownAt = Date.now(); SES.count = Math.max(0, SES.count - 1);
    save(); render(); toast('1枚戻しました');
  }
  function suspendCur() {
    const c = SES?.cur; if (!c) return;
    if (!confirm('このカードを一時停止しますか?\n(出題されなくなります。「一覧」からいつでも戻せます)')) return;
    P.cards[c.id] = { ...(P.cards[c.id] || { q: 0 }), sus: 1 };
    save(); nextCard(); toast('一時停止しました');
  }
  let waitTimer = null;
  function renderStudy() {
    clearTimeout(waitTimer);
    if (!SES) { go({ v: 'home' }, false); return; }
    const sc = SES.scope;
    const back = `<button class="iconbtn" id="back">← 戻る</button>`;
    if (!SES.cur) {
      const g = gather(sc), now = Date.now();
      const nextL = g.learnLater[0];
      let msg = 'この範囲の今日の学習は終わりました。';
      if (nextL) {
        const due = P.cards[nextL.id].due;
        msg = `学習中のカードがあと${g.learnLater.length}枚あります。次は ${hhmm(due)} ごろ(あと${fmtWait(due - now)})に出題されます。`;
        waitTimer = setTimeout(() => { if (VIEW.v === 'study' && !SES.cur) { SES.cur = pickNext(); render(); } }, Math.max(1000, due - now - 20 * MIN));
      }
      APP.innerHTML = `<div class="top"><div class="top-in">${back}<h1>${esc(scopeName(sc))}</h1>${SES.undo.length ? '<button class="iconbtn" id="undo">↶ 戻す</button>' : ''}</div></div>
        <main class="main"><div class="panel done">
          <div class="big">🎉</div><h2>おつかれさまでした</h2>
          <p class="muted" style="line-height:1.8">${SES.count ? `今回 ${SES.count} 枚に回答しました。<br>` : ''}${esc(msg)}</p>
          <div class="row" style="justify-content:center;margin-top:16px">
            <button class="btn" id="home">ホームへ</button>
            ${nextL ? '<button class="btn primary" id="retry">もう一度確認</button>' : ''}
          </div>
        </div></main>`;
      $('#back').onclick = $('#home').onclick = () => history.back();
      if ($('#retry')) $('#retry').onclick = () => { SES.cur = pickNext(); if (!SES.cur) toast('まだ出題時刻になっていません'); render(); };
      if ($('#undo')) $('#undo').onclick = undo;
      return;
    }
    const c = SES.cur, st = P.cards[c.id] || { q: 0 }, g = gather(sc).counts;
    const curType = !st.q ? 'n' : st.q === 2 ? 'r' : 'l';
    const now = Date.now();
    const bar = SES.shown
      ? `<div class="bar-in">${[['もう一度', 1], ['難しい', 2], ['正解', 3], ['簡単', 4]].map(([l, e]) =>
          `<button class="ease e${e}" data-ease="${e}"><small>${previewLabel(st, e, now)}</small>${l}</button>`).join('')}</div>
         <div class="keyhint">キー: 1 もう一度 / 2 難しい / 3・スペース 正解 / 4 簡単 / Z 戻す</div>`
      : `<div class="bar-in"><button class="show" id="show">解答を表示</button></div><div class="keyhint">スペースキーでも表示できます</div>`;
    APP.innerHTML = `<div class="top study-top"><div class="top-in">${back}
        <h1>${esc(scopeName(sc))}</h1>
        <div class="cnts"><span class="c-n${curType === 'n' ? ' cur' : ''}">${g.n}</span><span class="c-l${curType === 'l' ? ' cur' : ''}">${g.l}</span><span class="c-r${curType === 'r' ? ' cur' : ''}">${g.r}</span></div>
        <button class="iconbtn" id="undo" ${SES.undo.length ? '' : 'disabled style="opacity:.35"'} title="直前の回答を取り消す">↶</button>
        <button class="iconbtn" id="sus" title="このカードを一時停止">⏸</button>
      </div></div>
      <div class="cardwrap" style="zoom:${P.set.zoom}">${cardBox(cardHtml(c, SES.shown))}</div>
      <div class="bar">${bar}</div>`;
    $('#back').onclick = () => history.back();
    $('#undo').onclick = undo;
    $('#sus').onclick = suspendCur;
    if (SES.shown) {
      $$('[data-ease]').forEach(b => b.onclick = () => answer(+b.dataset.ease));
    } else $('#show').onclick = showAnswer;
  }
  function showAnswer() {
    if (!SES?.cur || SES.shown) return;
    SES.shown = true; render();
    const a = $('#answer');
    if (a && a.getBoundingClientRect().top > innerHeight * 0.45) a.scrollIntoView({ behavior: 'smooth', block: 'start' });
    else window.scrollTo(0, 0);
  }
  document.addEventListener('keydown', e => {
    if (VIEW.v !== 'study' || !SES || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.closest('input, textarea, select')) return;
    if (e.key === 'z' || e.key === 'Z') { undo(); return; }
    if (!SES.cur) return;
    if (!SES.shown) { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); showAnswer(); } return; }
    if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); answer(3); return; }
    if (['1', '2', '3', '4'].includes(e.key)) answer(+e.key);
  });

  // ---------- 画面: 一覧 ----------
  let SEARCH = null;
  function textOf(html) {
    const t = document.createElement('template'); t.innerHTML = html.replace(CLOZE_RE, '$2');
    return t.content.textContent.replace(/\s+/g, ' ').trim();
  }
  function buildSearch() {
    if (SEARCH) return SEARCH;
    SEARCH = new Map();
    for (const n of NOTES.values()) {
      const t = document.createElement('template'); t.innerHTML = n.f.replace(CLOZE_RE, '$2');
      let title = '', body;
      const cat = t.content.querySelector('.cat');
      if (cat) { title = cat.textContent.replace(/・出題\d+回$/, ''); t.content.querySelector('.qhead')?.remove(); body = t.content.textContent; }
      else {
        body = t.content.textContent;
        const m = n.f.match(/^(?:【([^】]*)】|\[([^\]]*)\])/);
        if (m) { title = m[1] ?? m[2]; body = body.slice(m[0].length); }
      }
      body = body.replace(/\s+/g, ' ').trim();
      SEARCH.set(n.id, { title, body, all: (title + ' ' + body + ' ' + textOf(n.b)).toLowerCase() });
    }
    return SEARCH;
  }
  const STATE_LABEL = { n: '未学習', l: '学習中', r: '復習中', m: '習熟', s: '停止中' };
  function badge(st) {
    const k = stateOf(st), today = dayOf(Date.now());
    const cls = { n: 'n', l: 'l', r: 'r', m: 'r', s: 's' }[k];
    let extra = '';
    if (k === 'r' || k === 'm') { const d = st.due - today; extra = d <= 0 ? ' ・今日' : ` ・${d}日後`; }
    return `<span class="badge ${cls}">${STATE_LABEL[k]}${extra}</span>`;
  }
  function renderBrowse() {
    const f ={ q: VIEW.q || '', s: VIEW.s || '', d: VIEW.d || '', st: VIEW.st || '', lim: VIEW.lim || 100 };
    const subjOpts = `<option value="">全科目</option>` + SUBJ.map(s => `<option ${s === f.s ? 'selected' : ''}>${esc(s)}</option>`).join('');
    const decks = [...new Set(Object.values(DECKS).flat())].sort();
    const deckOpts = `<option value="">全形式</option>` + decks.map(d => `<option value="${esc(d)}" ${d === f.d ? 'selected' : ''}>${esc(deckLabel(d))}</option>`).join('');
    const stOpts = `<option value="">全状態</option>` + Object.entries(STATE_LABEL).map(([k, v]) => `<option value="${k}" ${k === f.st ? 'selected' : ''}>${v}</option>`).join('') + `<option value="lapse" ${f.st === 'lapse' ? 'selected' : ''}>よく間違える(2回以上)</option>`;
    APP.innerHTML = topBar('カード一覧') + `
      <main class="main">
        <div class="filters">
          <input type="search" id="q" placeholder="キーワードで検索(例: 責任準備金)" value="${esc(f.q)}">
          <div class="row"><select id="fs">${subjOpts}</select><select id="fd">${deckOpts}</select><select id="fst">${stOpts}</select></div>
        </div>
        <div id="results"></div>
      </main>`;
    bindCommon();
    const upd = patch => { VIEW = { ...VIEW, ...patch, lim: 100 }; history.replaceState(VIEW, '', location.href); drawList(); };
    let tm;
    $('#q').oninput = e => { clearTimeout(tm); tm = setTimeout(() => upd({ q: e.target.value }), 250); };
    $('#fs').onchange = e => upd({ s: e.target.value });
    $('#fd').onchange = e => upd({ d: e.target.value });
    $('#fst').onchange = e => upd({ st: e.target.value });
    drawList();
  }
  function drawList() {
    const box = $('#results'); if (!box) return;
    const idx = buildSearch();
    const f = { q: VIEW.q || '', s: VIEW.s || '', d: VIEW.d || '', st: VIEW.st || '', lim: VIEW.lim || 100 };
    const words = f.q.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = CARDS.filter(c => {
      if (f.s && c.s !== f.s) return false;
      if (f.d && c.d !== f.d) return false;
      const st = P.cards[c.id];
      if (f.st === 'lapse') { if ((st?.l || 0) < 2) return false; }
      else if (f.st && stateOf(st) !== f.st) return false;
      if (words.length) { const a = idx.get(c.nid).all; if (!words.every(w => a.includes(w))) return false; }
      return true;
    });
    const items = hits.slice(0, f.lim).map(c => {
      const s = idx.get(c.nid), n = NOTES.get(c.nid);
      return `<div class="it" data-id="${esc(c.id)}">
        <div class="t1">${badge(P.cards[c.id])}<span>${esc(SUBJ_SHORT[c.s])}・${esc(deckLabel(c.d))}${n.k === 'c' ? `・空欄${c.n}` : ''}</span></div>
        <div class="t2"><b>${esc(s.title)}</b>${s.title ? ' ' : ''}${esc(s.body.slice(0, 140))}</div></div>`;
    }).join('');
    box.innerHTML = `<div class="small muted" style="margin:0 4px 8px">${hits.length} 枚</div>
      <div class="panel list">${items || '<div class="it muted">該当するカードはありません</div>'}</div>
      ${hits.length > f.lim ? `<div style="text-align:center;margin-top:12px"><button class="btn" id="more">さらに表示</button></div>` : ''}`;
    if ($('#more')) $('#more').onclick = () => { VIEW.lim = f.lim + 200; history.replaceState(VIEW, '', location.href); drawList(); };
    $$('.list .it[data-id]', box).forEach(it => it.onclick = () => openCard(it.dataset.id));
  }
  function closeModal() { $('.modal')?.remove(); document.body.style.overflow = ''; }
  function openCard(id) {
    const c = CARD.get(id); const draw = () => {
      const st = P.cards[id];
      const info = st && st.q ? `回答 ${st.r || 0}回・間違い ${st.l || 0}回${st.q === 2 ? `・間隔 ${fmtDays(st.ivl)}` : ''}` : '';
      const m = document.createElement('div'); m.className = 'modal';
      m.innerHTML = `<div class="sheet">
        <div class="sheet-top"><b>${badge(st)} <span class="small muted">${esc(info)}</span></b>
          <button class="btn" data-a="sus">${st?.sus ? '停止を解除' : '一時停止'}</button>
          ${st && (st.q || st.sus) ? '<button class="btn danger" data-a="reset">未学習に戻す</button>' : ''}
          <button class="iconbtn" data-a="close">閉じる</button></div>
        <div style="zoom:${P.set.zoom}">${cardBox(cardHtml(c, true))}</div></div>`;
      closeModal(); document.body.appendChild(m); document.body.style.overflow = 'hidden';
      m.onclick = e => {
        const a = e.target.closest('[data-a]')?.dataset.a;
        if (e.target === m || a === 'close') { closeModal(); if (VIEW.v === 'browse') drawList(); else render(); return; }
        if (a === 'sus') { const cur = P.cards[id] || { q: 0 }; if (cur.sus) { delete cur.sus; P.cards[id] = cur; } else P.cards[id] = { ...cur, sus: 1 }; if (!P.cards[id].q && !P.cards[id].sus) delete P.cards[id]; save(); draw(); }
        if (a === 'reset' && confirm('このカードの学習記録を消して、未学習に戻しますか?')) { delete P.cards[id]; save(); draw(); }
      };
    };
    draw();
  }

  // ---------- 画面: 統計 ----------
  function colChart(data, valueLabel) {
    const max = Math.max(1, ...data.map(d => d.v));
    const step = max <= 5 ? 1 : max <= 10 ? 2 : max <= 25 ? 5 : max <= 50 ? 10 : max <= 100 ? 20 : max <= 250 ? 50 : 100;
    const top = Math.ceil(max / step) * step;
    const grid = [];
    for (let v = step; v <= top; v += step) if (v === top || (top / step <= 5)) grid.push(v);
    const maxIdx = data.findIndex(d => d.v === max);
    return `<div class="cols">${grid.map(v => `<div class="gl" style="bottom:${v / top * 100}%"><span>${v}</span></div>`).join('')}
      ${data.map((d, i) => { const h = d.v / top * 100; return `<div class="col" tabindex="0" data-tip="${esc(d.tip)}: ${d.v}${valueLabel}" style="--h:${h}%"><i style="height:${h}%"></i>${i === maxIdx && d.v ? `<em>${d.v}</em>` : ''}</div>`; }).join('')}
    </div><div class="xlab">${data.map(d => `<span>${esc(d.x)}</span>`).join('')}</div>`;
  }
  function bindTips() {
    let tip = null;
    const show = el => { hide(); const r = el.getBoundingClientRect(); tip = document.createElement('div'); tip.className = 'vtip'; tip.textContent = el.dataset.tip; tip.style.left = r.left + r.width / 2 + 'px'; tip.style.top = r.top + r.height * (1 - parseFloat(el.style.getPropertyValue('--h')) / 100) + 'px'; document.body.appendChild(tip); };
    const hide = () => { tip?.remove(); tip = null; };
    $$('[data-tip]').forEach(el => { el.onpointerenter = () => show(el); el.onpointerleave = hide; el.onfocus = () => show(el); el.onblur = hide; });
    addEventListener('scroll', hide, { once: true });
  }
  function renderStats() {
    const now = Date.now(), today = dayOf(now), D = dayRec(today);
    let streak = 0;
    for (let d = P.days[today]?.c ? today : today - 1; P.days[d]?.c; d--) streak++;
    const fc = [];
    for (let i = 0; i < 7; i++) fc.push({ day: today + i, v: 0 });
    for (const c of CARDS) {
      const st = P.cards[c.id];
      if (!st || st.sus) continue;
      if (st.q === 2) { const i = Math.max(0, st.due - today); if (i < 7) fc[i].v++; }
      else if (st.q === 1 || st.q === 3) fc[0].v++;
    }
    const fdata = fc.map((f, i) => ({ v: f.v, x: i === 0 ? '今日' : `${dayLabel(f.day)}`, tip: `${dayLabel(f.day)}(${wday(f.day)})` }));
    const hist = [];
    for (let i = 13; i >= 0; i--) { const d = today - i; hist.push({ v: P.days[d]?.c || 0, x: i % 2 === 0 ? dayLabel(d) : '', tip: `${dayLabel(d)}(${wday(d)})` }); }
    const subj = SUBJ.map(s => ({ s, b: breakdown({ s }) }));
    const pct = (v, all) => all ? (v / all * 100) : 0;
    const subjHtml = subj.map(({ s, b }) => {
      const parts = [['a', b.m], ['b', b.r], ['c', b.l], ['d', b.n + b.s]];
      return `<div class="subj-prog"><div class="sp-hd">${esc(s)}<span>学習済み ${b.all - b.n - b.s} / ${b.all}</span></div>
        <div class="seg" role="img" aria-label="${esc(s)}: 習熟${b.m}、復習中${b.r}、学習中${b.l}、未学習${b.n}">${parts.filter(p => p[1]).map(([k, v]) => `<i class="${k}" style="flex:${v}" title="${v}枚 (${pct(v, b.all).toFixed(0)}%)"></i>`).join('')}</div></div>`;
    }).join('');
    APP.innerHTML = topBar('統計') + `
      <main class="main">
        <div class="tiles">
          <div class="panel tile"><div class="lb">今日の回答</div><div class="vl">${D.c}<small>枚</small></div></div>
          <div class="panel tile"><div class="lb">今日の正解率</div><div class="vl">${D.c ? Math.round(D.ok / D.c * 100) : '–'}<small>%</small></div></div>
          <div class="panel tile"><div class="lb">今日の学習時間</div><div class="vl">${Math.round(D.t / MIN)}<small>分</small></div></div>
          <div class="panel tile"><div class="lb">連続学習</div><div class="vl">${streak}<small>日</small></div></div>
        </div>
        <div class="sec-title">科目ごとの進み具合</div>
        <div class="panel chart">
          <div class="legend"><span style="--k:var(--s1)">習熟(間隔21日以上)</span><span style="--k:var(--s2)">復習中</span><span style="--k:var(--s3)">学習中</span><span style="--k:var(--track)">未学習・停止</span></div>
          ${subjHtml}
          <details class="tv"><summary>表で見る</summary>
            <table class="tbl"><tr><th>科目</th><th>習熟</th><th>復習中</th><th>学習中</th><th>未学習</th><th>停止</th><th>合計</th></tr>
            ${subj.map(({ s, b }) => `<tr><td>${esc(SUBJ_SHORT[s])}</td><td>${b.m}</td><td>${b.r}</td><td>${b.l}</td><td>${b.n}</td><td>${b.s}</td><td>${b.all}</td></tr>`).join('')}</table>
          </details>
        </div>
        <div class="sec-title">これからの復習</div>
        <div class="panel chart"><h3>今後7日間の復習予定</h3><div class="note">日ごとに出題される復習カードの枚数(今日は学習中のカードを含む)</div>${colChart(fdata, '枚')}
          <details class="tv"><summary>表で見る</summary><table class="tbl"><tr><th>日付</th><th>枚数</th></tr>${fdata.map(d => `<tr><td>${esc(d.tip)}</td><td>${d.v}</td></tr>`).join('')}</table></details></div>
        <div class="sec-title">これまでの学習</div>
        <div class="panel chart"><h3>直近14日間の回答数</h3><div class="note">1日に回答したカードの枚数</div>${colChart(hist, '枚')}
          <details class="tv"><summary>表で見る</summary><table class="tbl"><tr><th>日付</th><th>枚数</th></tr>${hist.map(d => `<tr><td>${esc(d.tip)}</td><td>${d.v}</td></tr>`).join('')}</table></details></div>
      </main>`;
    bindCommon(); bindTips();
  }

  // ---------- 画面: 設定 ----------
  async function toCode(obj) {
    const s = new Blob([JSON.stringify(obj)]).stream().pipeThrough(new CompressionStream('gzip'));
    return 'SEIHO1:' + bytesToB64url(new Uint8Array(await new Response(s).arrayBuffer()));
  }
  async function fromCode(code) {
    code = code.trim().replace(/\s+/g, '');
    if (!code.startsWith('SEIHO1:')) throw new Error('形式が違います');
    const s = new Blob([b64urlToBytes(code.slice(7))]).stream().pipeThrough(new DecompressionStream('gzip'));
    return JSON.parse(await new Response(s).text());
  }
  const exportObj = () => ({ app: 'seiho-study', v: 1, name: curName(), exported: new Date().toISOString(), prog: P });
  function importObj(obj) {
    if (!obj || obj.app !== 'seiho-study' || !obj.prog || typeof obj.prog.cards !== 'object') throw new Error('このサイトの学習記録ではありません');
    const n = Object.keys(obj.prog.cards).length;
    if (!confirm(`学習記録(${obj.name ? `「${obj.name}」、` : ''}${n}枚分)を読み込みます。\n今の学習者「${curName()}」の記録は置き換わります。よろしいですか?`)) return false;
    P = normProg(obj.prog); save(); applyTheme(); return true;
  }
  function renderSettings() {
    const S = P.set;
    const segc = (key, opts) => `<div class="seg-ctl" data-key="${key}">${opts.map(([v, l]) => `<button data-v="${v}" class="${String(S[key]) === String(v) ? 'on' : ''}">${l}</button>`).join('')}</div>`;
    const learned = Object.values(P.cards).filter(c => c.q).length;
    APP.innerHTML = topBar('設定') + `
      <main class="main">
        <div class="sec-title">学習者</div>
        <div class="panel form">
          <div class="f"><div class="hint">学習記録は、この端末のこのブラウザの中に学習者ごとに保存されます(サーバーには送られません)。同じ端末を複数人で使うときは学習者を追加して切り替えてください。</div>
            <div class="plist">${PROF.list.map(p => `<div class="p"><div class="nm">${esc(p.name)}${p.id === PROF.cur ? '<small>使用中</small>' : ''}</div>
              ${p.id === PROF.cur ? `<button class="btn" data-pa="rename" data-id="${p.id}">名前を変更</button>` : `<button class="btn" data-pa="use" data-id="${p.id}">切り替え</button>`}
              ${PROF.list.length > 1 ? `<button class="btn danger" data-pa="del" data-id="${p.id}">削除</button>` : ''}</div>`).join('')}</div>
            <div><button class="btn" id="addp">＋ 学習者を追加</button></div>
          </div>
        </div>

        <div class="sec-title">学習記録のバックアップ・引き継ぎ(「${esc(curName())}」)</div>
        <div class="panel form">
          <div class="f"><div class="hint">別の端末やブラウザで続きから学習したいときは、ここで書き出して、移す先で読み込んでください。iPhoneのSafariは、しばらく開かないとサイトのデータが消えることがあります。ホーム画面に追加して使うか、ときどき書き出しておくと安心です。現在 ${learned} 枚を学習済み。</div>
            <div class="row"><button class="btn" id="exp">ファイルに書き出す</button><button class="btn" id="imp">ファイルから読み込む</button><input type="file" id="impf" accept=".json,application/json" hidden></div>
          </div>
          <div class="f"><label>引き継ぎコード</label><div class="hint">ファイルを扱いにくいスマホ向け。コードをコピーしてメモやメールで移し、移す先で貼り付けて読み込みます。</div>
            <div class="row"><button class="btn" id="copyc">コードをコピー</button></div>
            <textarea id="codein" placeholder="ここに引き継ぎコード(SEIHO1:…)を貼り付け"></textarea>
            <div><button class="btn" id="loadc">貼り付けたコードを読み込む</button></div>
          </div>
        </div>

        <div class="sec-title">出題</div>
        <div class="panel form">
          <div class="f"><label>1日の新規カード(科目ごと)</label><input type="number" min="0" max="999" id="newPerDay" value="${S.newPerDay}"></div>
          <div class="f"><label>1日の復習の上限(科目ごと)</label><input type="number" min="0" max="9999" id="revPerDay" value="${S.revPerDay}"></div>
          <div class="f"><label>新規カードの順番</label>${segc('newOrder', [['order', '頻出順(元の順番)'], ['random', 'ランダム']])}</div>
          <div class="f"><label>学習ステップ(分)</label><input type="text" id="learnSteps" value="${S.learnSteps.join(' ')}"><div class="hint">はじめて学ぶカードを再出題する間隔。既定は「1 10」(1分後・10分後)。最後のステップを「正解」で終えると翌日に復習へ移ります。</div></div>
          <div class="f"><label>同じ穴埋め文の別の空欄</label>${segc('bury', [['true', '翌日に回す'], ['false', '同じ日に出す']])}<div class="hint">穴埋めは1つの文章に空欄が複数あります。答えが見えてしまうので、同じ文章の別の空欄は翌日以降に出題します(Ankiの「兄弟カードの延期」)。</div></div>
        </div>

        <div class="sec-title">表示</div>
        <div class="panel form">
          <div class="f"><label>テーマ</label>${segc('theme', [['auto', '端末に合わせる'], ['light', 'ライト'], ['dark', 'ダーク']])}</div>
          <div class="f"><label>文字の大きさ</label>${segc('zoom', [['0.9', '小'], ['1', '標準'], ['1.12', '大'], ['1.25', '特大']])}</div>
        </div>

        <div class="sec-title">リセット</div>
        <div class="panel form">
          <div class="f"><div class="hint">「${esc(curName())}」の学習記録をすべて消して、最初からやり直します。元に戻せません。</div><div><button class="btn danger" id="wipe">学習記録をすべて消す</button></div></div>
        </div>
        <p class="small muted" style="margin:16px 4px;line-height:1.8">問題データ: ${esc(new Date(DB.built).toLocaleDateString('ja-JP'))} 更新 ・ ${CARDS.length} 枚(${SUBJ.join('・')})${EXP ? ` ・ 公開は ${esc(expLabel(EXP))} まで` : ''}</p>
      </main>`;
    bindCommon();
    const num = (id, min, max) => { $('#' + id).onchange = e => { const v = Math.round(+e.target.value); if (Number.isFinite(v) && v >= min && v <= max) { S[id] = v; save(); toast('保存しました'); } else { e.target.value = S[id]; toast(`${min}〜${max}の数字を入れてください`); } }; };
    num('newPerDay', 0, 999); num('revPerDay', 0, 9999);
    $('#learnSteps').onchange = e => {
      const v = e.target.value.trim().split(/[\s,、]+/).map(Number);
      if (v.length && v.length <= 6 && v.every(x => Number.isFinite(x) && x > 0 && x <= 1440)) { S.learnSteps = v; save(); toast('保存しました'); }
      else { e.target.value = S.learnSteps.join(' '); toast('分を空白区切りで入れてください(例: 1 10)'); }
    };
    $$('.seg-ctl').forEach(sc => sc.onclick = e => {
      const b = e.target.closest('button'); if (!b) return;
      const key = sc.dataset.key; let v = b.dataset.v;
      if (key === 'bury') v = v === 'true'; else if (key === 'zoom') v = +v;
      S[key] = v; save(); applyTheme(); render();
    });
    $$('[data-pa]').forEach(b => b.onclick = () => {
      const id = b.dataset.id, p = PROF.list.find(x => x.id === id);
      if (b.dataset.pa === 'use') { switchProfile(id); toast(`「${p.name}」に切り替えました`); render(); }
      if (b.dataset.pa === 'rename') { const nm = prompt('学習者の名前', p.name); if (nm && nm.trim()) { p.name = nm.trim().slice(0, 20); saveProfiles(); render(); } }
      if (b.dataset.pa === 'del') {
        if (!confirm(`学習者「${p.name}」と、その学習記録を削除します。元に戻せません。よろしいですか?`)) return;
        PROF.list = PROF.list.filter(x => x.id !== id); localStorage.removeItem(LS_PROG(id));
        if (PROF.cur === id) switchProfile(PROF.list[0].id); else saveProfiles();
        render();
      }
    });
    $('#addp').onclick = () => {
      const nm = prompt('新しい学習者の名前', `学習者${PROF.list.length + 1}`);
      if (!nm || !nm.trim()) return;
      const id = newId(); PROF.list.push({ id, name: nm.trim().slice(0, 20) }); switchProfile(id);
      toast(`「${nm.trim()}」を追加して切り替えました`); render();
    };
    $('#exp').onclick = () => {
      const d = new Date(), ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(exportObj())], { type: 'application/json' }));
      a.download = `生保学習記録_${curName()}_${ymd}.json`; document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    };
    $('#imp').onclick = () => $('#impf').click();
    $('#impf').onchange = async e => {
      const f = e.target.files[0]; if (!f) return;
      try { if (importObj(JSON.parse(await f.text()))) { toast('読み込みました'); render(); } }
      catch (err) { alert('読み込めませんでした: ' + err.message); }
      e.target.value = '';
    };
    $('#copyc').onclick = async () => {
      const code = await toCode(exportObj());
      try { await navigator.clipboard.writeText(code); toast(`コピーしました(${code.length.toLocaleString()}文字)`); }
      catch { $('#codein').value = code; $('#codein').select(); toast('下の欄のコードを手動でコピーしてください'); }
    };
    $('#loadc').onclick = async () => {
      const v = $('#codein').value; if (!v.trim()) { toast('コードを貼り付けてください'); return; }
      try { if (importObj(await fromCode(v))) { toast('読み込みました'); render(); } }
      catch (err) { alert('読み込めませんでした: ' + err.message); }
    };
    $('#wipe').onclick = () => {
      if (!confirm(`「${curName()}」の学習記録をすべて消します。元に戻せません。よろしいですか?`)) return;
      const set = P.set; P = normProg({ set }); save(); toast('学習記録を消しました'); render();
    };
  }

  // ---------- 描画の振り分け ----------
  function render() {
    if (!DB) return;
    if (VIEW.v !== 'study') clearTimeout(waitTimer);
    switch (VIEW.v) {
      case 'overview': return renderOverview();
      case 'study': return renderStudy();
      case 'browse': return renderBrowse();
      case 'stats': return renderStats();
      case 'settings': return renderSettings();
      default: return renderHome();
    }
  }
  function lockScreen(msg, title = '共有リンクから開いてください') {
    APP.innerHTML = `<div class="panel lock"><div style="font-size:40px">🔒</div><h1>${title}</h1><p>${msg}</p></div>`;
  }

  // ---------- 公開期限 ----------
  const isExpired = iso => !!iso && Date.now() >= Date.parse(iso);
  function expLabel(iso) {
    const d = new Date(Date.parse(iso) - 1);
    return `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日(${'日月火水木金土'[d.getDay()]})`;
  }
  // 期限を過ぎたら、この端末に残っている問題データ(オフライン用の保存)と鍵を消す。学習記録は残す
  async function endPublication(iso) {
    localStorage.removeItem(LS_KEY);
    try { for (const k of await caches.keys()) await caches.delete(k); } catch { /* 未対応なら何もしない */ }
    try { for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister(); } catch { /* 同上 */ }
    lockScreen(`このサイトの公開は ${esc(expLabel(iso))} で終了しました。<br>この端末に保存されていた問題データは削除しました。`, '公開期間は終了しました');
  }

  // 日付が変わったら・別タブで記録が変わったら描き直す。公開期限を過ぎたら閉じる
  let lastDay = dayOf(Date.now());
  setInterval(() => {
    if (DB && isExpired(EXP)) { DB = null; SES = null; closeModal(); endPublication(EXP); return; }
    const d = dayOf(Date.now()); if (d !== lastDay) { lastDay = d; if (VIEW.v !== 'study') render(); }
  }, 30000);
  addEventListener('storage', e => {
    if (!PROF || !e.key) return;
    if (e.key === LS_PROG(PROF.cur) || e.key === LS_PROFILES) {
      PROF = loadProfiles(); P = loadProg(PROF.cur); applyTheme();
      if (VIEW.v !== 'study') render();
    }
  });

  // ロック画面のままリンクの #k=… を貼り直したときは読み込み直す
  addEventListener('hashchange', () => { const k = keyFromHash(); if (k && (!DB || k !== localStorage.getItem(LS_KEY))) location.reload(); });

  // ---------- 起動 ----------
  (async () => {
    PROF = loadProfiles(); P = loadProg(PROF.cur); applyTheme();
    if (!window.crypto?.subtle || !window.DecompressionStream) { lockScreen('お使いのブラウザでは表示できません。最新のChrome・Safari・Edgeで開いてください。'); return; }
    const fromHash = keyFromHash();
    const k = fromHash || localStorage.getItem(LS_KEY);
    if (!k) { lockScreen('このサイトは、共有されたリンク(URLの最後に「#k=…」が付いたもの)からだけ開けます。'); return; }
    let db;
    try { db = await decryptData(k); }
    catch (e) {
      console.error(e);
      if (fromHash) localStorage.removeItem(LS_KEY);
      lockScreen(e.message === 'data' ? '問題データを読み込めませんでした。通信状態を確認して、もう一度開いてください。' : 'リンクが正しくないか、古いリンクです。最新の共有リンクから開き直してください。');
      return;
    }
    EXP = db.expires || null;
    if (isExpired(EXP)) { await endPublication(EXP); return; }
    indexData(db);
    localStorage.setItem(LS_KEY, k);
    if (location.hostname === 'localhost') window.__seiho = { NOTES, CARDS, cardHtml, gather, schedule, previewLabel, dayOf, P: () => P };
    history.replaceState(VIEW, '', location.href);
    render();
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) navigator.serviceWorker.register('sw.js').catch(() => {});
  })();
})();
