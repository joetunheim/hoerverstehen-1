/* Posten-Seiten «Hörverstehen 1» (5./6. Klasse)
   Kinder: Code → Vorname/Klasse → Arbeitsblatt 1–4 → «Vorzeigen» am Gerät (die Lehrperson hakt ab).
   Die Eingaben bleiben im Browser dieses Geräts (localStorage). Kein Server, nichts wird hochgeladen.
   Die Aufgaben stehen verschlüsselt in data.js (AES-GCM, Schlüssel aus dem Code via PBKDF2).
   Die Hörabschnitte liegen verschlüsselt in audio/*.bin (salt | iv | Chiffrat, gleicher Code) und werden
   erst geladen, wenn ein Kind einen Teil startet. */
(function () {
  "use strict";

  const CFG = window.HV_CONFIG || {};
  const DATA = window.HV_DATA;
  const PRE = "hv1-";                       // Vorsilbe aller gespeicherten Einträge dieser Einheit

  /* ---------- kleine Helfer ---------- */
  const $ = (s, r = document) => r.querySelector(s);
  const h = (tag, attrs = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return el;
  };
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } },
  };
  const sess = {
    get(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { sessionStorage.setItem(k, v); } catch (e) { /* egal */ } },
    del(k) { try { sessionStorage.removeItem(k); } catch (e) { /* egal */ } },
  };
  const normCode = (c) => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const slug = (s) => String(s || "").trim().toLowerCase().replace(/\s+/g, " ");

  function show(id) {
    if (id !== "s-blatt") audioStop();
    document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("is-active", s.id === id));
    window.scrollTo(0, 0);
  }

  /* ---------- Entschlüsseln (AES-GCM, Schlüssel aus Code via PBKDF2) ---------- */
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function decrypt(blob, code) {
    if (!window.crypto || !crypto.subtle) throw new Error("nocrypto");
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt: b64(blob.salt), iterations: blob.iter, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(blob.iv) }, key, b64(blob.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  // Audio: eine Datei = salt (16) | iv (12) | Chiffrat. Der Schlüssel wird pro Salz nur einmal abgeleitet.
  const audioKeys = new Map();
  async function decryptBin(buf, code) {
    if (!window.crypto || !crypto.subtle) throw new Error("nocrypto");
    const u = new Uint8Array(buf), salt = u.slice(0, 16), iv = u.slice(16, 28), id = code + ":" + btoa(String.fromCharCode(...salt));
    if (!audioKeys.has(id)) {
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
      audioKeys.set(id, crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: DATA.inhalt.iter, hash: "SHA-256" },
        base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]));
    }
    try {
      return await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await audioKeys.get(id), u.subarray(28));
    } catch (e) { audioKeys.delete(id); throw new Error("decrypt"); }
  }

  /* ---------- Bestätigung (statt Browser-Dialog) ---------- */
  function confirmBox(title, body, yesText = "OK", noText = "Abbrechen") {
    return new Promise((resolve) => {
      $("#modal-title").textContent = title;
      const b = $("#modal-body"); b.innerHTML = ""; b.append(typeof body === "string" ? h("p", {}, body) : body);
      $("#modal-yes").textContent = yesText; $("#modal-no").textContent = noText;
      $("#modal-no").hidden = !noText;
      $("#modal").hidden = false; $("#modal-yes").focus();
      const done = (v) => { $("#modal").hidden = true; $("#modal-yes").onclick = $("#modal-no").onclick = null; resolve(v); };
      $("#modal-yes").onclick = () => done(true);
      $("#modal-no").onclick = () => done(false);
    });
  }

  /* ---------- Schrift (4 Stufen, Leseschrift) ---------- */
  const settings = Object.assign({ fs: 2, lese: false }, store.get(PRE + "settings", {}));
  function applySettings(speichern) {
    document.documentElement.classList.remove("fs-1", "fs-2", "fs-3", "fs-4");
    document.documentElement.classList.add("fs-" + settings.fs);
    document.body.classList.toggle("lese", !!settings.lese);
    $("#font-size").textContent = settings.fs;
    $("#font-lese").setAttribute("aria-pressed", settings.lese ? "true" : "false");
    $("#font-minus").disabled = settings.fs <= 1; $("#font-plus").disabled = settings.fs >= 4;
    if (speichern) store.set(PRE + "settings", settings);
    growAll();
  }
  $("#font-minus").onclick = () => { settings.fs = Math.max(1, settings.fs - 1); applySettings(true); };
  $("#font-plus").onclick = () => { settings.fs = Math.min(4, settings.fs + 1); applySettings(true); };
  $("#font-lese").onclick = () => { settings.lese = !settings.lese; applySettings(true); };

  const grow = (ta) => { ta.style.height = "auto"; ta.style.height = (ta.scrollHeight + 4) + "px"; };
  function growAll() { document.querySelectorAll(".screen.is-active textarea").forEach(grow); }

  if (!DATA) { document.body.innerHTML = "<p style='padding:2rem'>Daten fehlen (data.js).</p>"; return; }

  const POSTEN = DATA.posten;
  const ORT = PRE + "ort-p" + POSTEN;       // offenes Arbeitsblatt (nur für diesen Tab)
  const state = { inhalt: null, code: null, kind: null, blatt: null, rec: null };

  /* ================================================================
     Code, Name, Klasse
     ================================================================ */
  async function oeffnen(code, still) {
    try {
      state.inhalt = await decrypt(DATA.inhalt, code);
    } catch (err) {
      sess.del(PRE + "code");
      if (!still) {
        $("#code-msg").textContent = err.message === "nocrypto"
          ? "Dieser Browser kann die Seite nicht öffnen. Bitte melde dich bei der Lehrperson."
          : "Der Code stimmt nicht. Frag deine Lehrperson.";
      }
      return false;
    }
    state.code = code;
    sess.set(PRE + "code", code);           // nur bis der Tab geschlossen wird: Neuladen fragt nicht nochmals
    $("#code-msg").textContent = ""; $("#code").value = "";
    document.title = "Posten " + POSTEN + " · " + state.inhalt.titel;
    state.kind = store.get(PRE + "kind", null);
    if (!state.kind || !state.kind.vorname || !state.kind.klasse) { showName(); return true; }
    let ort = null;
    try { ort = JSON.parse(sess.get(ORT) || "null"); } catch (e) { ort = null; }
    if (ort && blattNr(ort.ab)) openBlatt(ort.ab, ort.view === "zeigen"); else showMenu();
    return true;
  }

  $("#f-code").addEventListener("submit", (e) => {
    e.preventDefault();
    const code = normCode($("#code").value);
    $("#code-msg").textContent = code ? "Einen Moment …" : "Bitte den Code eintippen.";
    if (code) oeffnen(code, false);
  });

  function showName() {
    const box = $("#klassen"); box.innerHTML = "";
    (CFG.klassen || ["5a", "6a", "5c", "6c"]).forEach((k) => {
      box.append(h("button", { type: "button", class: "pill", role: "radio", "aria-checked": "false", "data-k": k,
        onclick: (ev) => { box.querySelectorAll(".pill").forEach((p) => p.setAttribute("aria-checked", "false")); ev.currentTarget.setAttribute("aria-checked", "true"); } }, k));
    });
    $("#vorname").value = ""; $("#name-msg").textContent = "";
    show("s-name"); $("#vorname").focus();
  }

  $("#f-name").addEventListener("submit", (e) => {
    e.preventDefault();
    const vorname = $("#vorname").value.trim().replace(/\s+/g, " ");
    const sel = $("#klassen .pill[aria-checked='true']");
    if (!vorname) { $("#name-msg").textContent = "Bitte deinen Vornamen eintippen."; return; }
    if (!sel) { $("#name-msg").textContent = "Bitte deine Klasse wählen."; return; }
    state.kind = { vorname, klasse: sel.dataset.k };
    if (!store.set(PRE + "kind", state.kind)) { $("#name-msg").textContent = "Dieser Browser kann nichts speichern. Bitte melde dich bei der Lehrperson."; return; }
    showMenu();
  });

  /* ================================================================
     Speichern: ein Eintrag pro Kind, Posten und Arbeitsblatt
     ================================================================ */
  const niveau = () => (state.kind.klasse.charAt(0) === "6" ? 2 : 1);   // die Ziffer der Klasse wählt das Niveau
  const blattNr = (nr) => state.inhalt.blaetter.find((b) => b.nr === nr);
  const keyAb = (nr) => PRE + "p" + POSTEN + "|" + state.kind.klasse + "|" + slug(state.kind.vorname) + "|ab" + nr;
  const loadRec = (nr) => Object.assign({ a: {}, notiz: "", phase: 1, t: null }, store.get(keyAb(nr), {}));

  // Niveau 2: «Vorzeigen» zeigt alle Fragen, deshalb erst ab Schritt 3 (nach dem Hören) möglich.
  const zeigenGesperrt = (rec) => niveau() === 2 && (rec.phase || 1) < 3;
  // Niveau 2, strenger Modus: «Aufgaben lösen» erst, wenn jeder Teil ganz gehört ist; danach kein Zurück zum Audio.
  const fehlendeTeile = (blatt, rec) => (blatt.audio || []).map((_, i) => i).filter((i) => !(rec.gehoert || [])[i]);
  const ZEIGEN_HINWEIS = "Vorzeigen geht erst nach dem Hören (Schritt 3).";

  function save() {
    state.rec.t = new Date().toISOString();
    const ok = store.set(keyAb(state.blatt.nr), state.rec);
    const s = $("#saved");
    if (s) s.textContent = ok ? "gespeichert ✓" : "Speichern nicht möglich – Lehrperson fragen";
  }
  function setAns(id, v) { state.rec.a[id] = v; save(); }

  function filled(task, v) {
    switch (task.typ) {
      case "kurz": return typeof v === "string" && v.trim() !== "";
      case "kreuz": return Array.isArray(v) && v.length > 0;
      case "luecke": return Array.isArray(v) && task.breiten.every((_, i) => (v[i] || "").trim() !== "");
      case "reihe": return Array.isArray(v) && task.woerter.every((_, i) => !!v[i]);
      case "pfeil": return !!v && typeof v.x === "number";
      case "skizze": return Array.isArray(v) && v.length > 0;
      default: return false;
    }
  }
  const countFilled = (blatt, rec) => blatt.aufgaben.filter((t) => filled(t, rec.a[t.id])).length;

  /* ================================================================
     Übersicht: Arbeitsblatt 1–4 wählen
     ================================================================ */
  function whoLine() {
    return h("div", { class: "who" }, h("strong", {}, state.kind.vorname), h("span", {}, "Klasse " + state.kind.klasse),
      h("span", { class: "tag" }, "Niveau " + niveau()));
  }

  function showMenu() {
    sess.del(ORT); state.blatt = null; state.rec = null;
    const root = $("#menu"); root.innerHTML = "";
    root.append(h("div", { class: "hero" }, h("div", { class: "hero-badge" }, "P" + POSTEN),
      h("h1", {}, "Posten " + POSTEN), h("p", { class: "lead" }, state.inhalt.kopf)));
    root.append(whoLine());
    const list = h("div", { class: "ab-list" });
    state.inhalt.blaetter.forEach((b) => {
      const rec = loadRec(b.nr), n = countFilled(b, rec), max = b.aufgaben.length;
      const status = !rec.t ? "noch nicht begonnen" : n === max ? "alles ausgefüllt ✓" : n + " von " + max + " Aufgaben ausgefüllt";
      list.append(h("div", { class: "ab-card", "data-ab": b.nr },
        h("div", {}, h("h2", {}, "Arbeitsblatt " + b.nr), h("div", { class: "ab-status" + (rec.t && n === max ? " is-voll" : "") }, status)),
        h("div", { class: "ab-actions" },
          h("button", { type: "button", class: "btn zeigen", disabled: zeigenGesperrt(rec) ? "" : null, title: zeigenGesperrt(rec) ? ZEIGEN_HINWEIS : null, onclick: () => openBlatt(b.nr, true) }, "Vorzeigen"),
          h("button", { type: "button", class: "btn btn-primary open", onclick: () => openBlatt(b.nr, false) }, rec.t ? "Weiterarbeiten" : "Öffnen"))));
    });
    root.append(list);
    const other = POSTEN === 1 ? 2 : 1;
    root.append(h("p", { class: "foot" },
      h("button", { type: "button", class: "linkbtn", id: "name-aendern", onclick: showName }, "Nicht " + state.kind.vorname + "? Name ändern"),
      h("a", { class: "linkbtn", href: "../posten-" + other + "/" }, "Zu Posten " + other),
      h("button", { type: "button", class: "linkbtn reset-link", onclick: resetDevice }, "Für Lehrpersonen: Gerät zurücksetzen")));
    show("s-menu");
  }

  function openBlatt(nr, zeigen) {
    state.blatt = blattNr(nr); state.rec = loadRec(nr);
    if (zeigen && !zeigenGesperrt(state.rec)) renderZeigen(); else renderBlatt();
  }

  /* ================================================================
     Aufgaben zeichnen.  modus: "edit" (ausfüllen) · "lesen" (nur lesen, Niveau 2 vor dem Hören)
     ================================================================ */
  const bild = (name) => (state.inhalt.bilder || {})[name];

  function textArea(value, rows, label, onInput, disabled) {
    const ta = h("textarea", { rows, "aria-label": label, disabled, spellcheck: "false" });
    ta.value = value || "";
    ta.addEventListener("input", () => { grow(ta); onInput(ta.value); });
    return ta;
  }

  function pfeilMarke(v) {
    const m = h("div", { class: "pfeil-marke", style: "left:" + (v.x * 100) + "%;top:" + (v.y * 100) + "%" });
    m.innerHTML = '<svg viewBox="0 0 64 64" width="64" height="64" aria-hidden="true"><path d="M6 6 L46 46" stroke="#d9822b" stroke-width="7" stroke-linecap="round"/><path d="M58 58 L30 50 L50 30 Z" fill="#d9822b"/></svg>';
    return m;
  }

  const SK_W = 900, SK_H = 300;
  function drawStrokes(cv, strokes) {
    const c = cv.getContext("2d");
    c.clearRect(0, 0, cv.width, cv.height);
    c.lineWidth = 3; c.lineCap = "round"; c.lineJoin = "round"; c.strokeStyle = "#1f2a44";
    (strokes || []).forEach((s) => {
      if (!s || s.length < 2) return;
      c.beginPath(); c.moveTo(s[0], s[1]);
      if (s.length === 2) c.lineTo(s[0] + 0.5, s[1] + 0.5);
      for (let i = 2; i < s.length; i += 2) c.lineTo(s[i], s[i + 1]);
      c.stroke();
    });
  }
  function sketchPad(value, onChange, edit) {
    const strokes = Array.isArray(value) ? value.map((s) => s.slice()) : [];
    const cv = h("canvas", { class: "skizze" + (edit ? " is-edit" : ""), width: SK_W, height: SK_H, role: "img", "aria-label": "Zeichenfeld" });
    drawStrokes(cv, strokes);
    const wrap = h("div", { class: "skizze-wrap" }, cv);
    if (!edit) return wrap;
    let cur = null;
    const pos = (e) => { const r = cv.getBoundingClientRect(); return [Math.round((e.clientX - r.left) / r.width * SK_W), Math.round((e.clientY - r.top) / r.height * SK_H)]; };
    const commit = () => onChange(strokes.map((s) => s.slice()));
    cv.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      try { cv.setPointerCapture(e.pointerId); } catch (err) { /* egal */ }
      cur = pos(e); strokes.push(cur); drawStrokes(cv, strokes);
    });
    cv.addEventListener("pointermove", (e) => {
      if (!cur) return;
      const p = pos(e), n = cur.length;
      if (Math.abs(p[0] - cur[n - 2]) + Math.abs(p[1] - cur[n - 1]) < 3) return;
      cur.push(p[0], p[1]); drawStrokes(cv, strokes);
    });
    const end = () => { if (!cur) return; cur = null; commit(); };
    cv.addEventListener("pointerup", end); cv.addEventListener("pointercancel", end);
    wrap.append(h("div", { class: "skizze-tools" },
      h("button", { type: "button", class: "btn btn-small sk-undo", onclick: () => { strokes.pop(); drawStrokes(cv, strokes); commit(); } }, "↶ Rückgängig"),
      h("button", { type: "button", class: "btn btn-small sk-clear", onclick: () => { strokes.length = 0; drawStrokes(cv, strokes); commit(); } }, "Alles löschen")),
      h("p", { class: "hint" }, "Zeichne mit der Maus oder mit dem Finger."));
    return wrap;
  }

  function renderTask(task, modus) {
    const edit = modus === "edit", dis = !edit;
    const val = state.rec.a[task.id];
    const sec = h("section", { class: "task" + (edit ? "" : " is-lesen"), "data-id": task.id, "data-typ": task.typ });
    if (task.text) sec.append(h("p", { class: "prompt" }, task.text));
    if (task.zusatz) sec.append(h("p", { class: "zusatz" }, task.zusatz));

    if (task.typ === "kurz") {
      sec.append(textArea(val, task.zeilen || 1, task.text, (v) => setAns(task.id, v), dis));

    } else if (task.typ === "kreuz") {
      const box = h("div", { class: "opts" + (task.spalten === 2 ? " cols-2" : "") + (task.bilder ? " has-img" : ""), role: "group", "aria-label": task.text });
      task.optionen.forEach((o, i) => {
        const on = Array.isArray(val) && val.includes(i);
        const b = h("button", { type: "button", class: "opt", role: "checkbox", "aria-checked": on ? "true" : "false", disabled: dis },
          task.bilder && bild(task.bilder[i]) ? h("img", { src: bild(task.bilder[i]), alt: "" }) : null,
          h("span", { class: "box" }), h("span", { class: "opt-text" }, o));
        b.addEventListener("click", () => {
          const cur = new Set(Array.isArray(state.rec.a[task.id]) ? state.rec.a[task.id] : []);
          if (cur.has(i)) cur.delete(i); else cur.add(i);
          b.setAttribute("aria-checked", cur.has(i) ? "true" : "false");
          setAns(task.id, Array.from(cur).sort((x, y) => x - y));
        });
        box.append(b);
      });
      sec.append(box);

    } else if (task.typ === "luecke") {
      let gi = 0;
      task.zeilen.forEach((zeile) => {
        const p = h("p", { class: "lz" });
        zeile.split("___").forEach((teil, k, arr) => {
          if (teil) p.append(teil);
          if (k < arr.length - 1) {
            const idx = gi++;
            const inp = h("input", { type: "text", class: "gap", "aria-label": "Lücke " + (idx + 1), disabled: dis, spellcheck: "false",
              autocomplete: "off", maxlength: "60", style: "width:" + ((task.breiten[idx] || 8) * 0.62 + 1).toFixed(1) + "em" });
            inp.value = (Array.isArray(val) && val[idx]) || "";
            inp.addEventListener("input", () => {
              const cur = Array.isArray(state.rec.a[task.id]) ? state.rec.a[task.id].slice() : [];
              while (cur.length < task.breiten.length) cur.push("");
              cur[idx] = inp.value; setAns(task.id, cur);
            });
            p.append(inp);
          }
        });
        sec.append(p);
      });

    } else if (task.typ === "reihe") {
      const box = h("div", { class: "reihe" });
      task.woerter.forEach((w, i) => {
        const sel = h("select", { "aria-label": "Nummer für " + w, disabled: dis }, h("option", { value: "" }, "–"));
        for (let n = 1; n <= task.woerter.length; n++) sel.append(h("option", { value: String(n) }, String(n)));
        sel.value = (Array.isArray(val) && val[i]) || "";
        sel.addEventListener("change", () => {
          const cur = Array.isArray(state.rec.a[task.id]) ? state.rec.a[task.id].slice() : [];
          while (cur.length < task.woerter.length) cur.push("");
          cur[i] = sel.value; setAns(task.id, cur);
        });
        box.append(h("label", { class: "reihe-item" }, sel,
          task.bilder && bild(task.bilder[i]) ? h("img", { src: bild(task.bilder[i]), alt: "" }) : null, h("span", {}, w)));
      });
      sec.append(box);

    } else if (task.typ === "pfeil") {
      const frame = h("div", { class: "pfeil-bild" + (edit ? " is-edit" : "") }, h("img", { src: bild(task.bild), alt: "Bild zur Aufgabe", draggable: "false" }));
      const paint = () => { const old = $(".pfeil-marke", frame); if (old) old.remove(); const v = state.rec.a[task.id]; if (v && typeof v.x === "number") frame.append(pfeilMarke(v)); };
      paint();
      const wrap = h("div", { class: "pfeil-wrap" }, frame);
      if (edit) {
        frame.firstChild.addEventListener("click", (e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setAns(task.id, { x: Math.round((e.clientX - r.left) / r.width * 1000) / 1000, y: Math.round((e.clientY - r.top) / r.height * 1000) / 1000 });
          paint();
        });
        wrap.append(h("div", {}, h("p", { class: "hint" }, "Tippe im Bild auf die Stelle. Dort erscheint der Pfeil."),
          h("button", { type: "button", class: "btn btn-small pfeil-weg", onclick: () => { setAns(task.id, null); paint(); } }, "Pfeil entfernen")));
      }
      sec.append(wrap);

    } else if (task.typ === "skizze") {
      sec.append(sketchPad(val, (v) => setAns(task.id, v), edit));
    }
    return sec;
  }

  /* ================================================================
     Arbeitsblatt
     ================================================================ */
  /* ---------- Audio-Player: pro Teil ein Knopf, immer nur ein Teil, Laden erst beim Antippen ---------- */
  const mmss = (t) => { t = Math.max(0, Math.floor(t || 0)); return Math.floor(t / 60) + ":" + String(t % 60).padStart(2, "0"); };
  const audioUrls = new Map();              // Datei -> Blob-URL (nur das offene Arbeitsblatt)
  let player = null;                        // { audio, teil, token, ... } des sichtbaren Players
  function audioStop() { if (player) { player.audio.pause(); player.token++; } }

  async function audioLaden(datei, onProgress) {
    if (audioUrls.has(datei)) return audioUrls.get(datei);
    const r = await fetch(datei, { cache: "force-cache" });
    if (!r.ok) throw new Error("http");
    const total = +r.headers.get("Content-Length") || 0;
    let buf;
    if (r.body && r.body.getReader && total) {
      const reader = r.body.getReader(), teile = []; let n = 0;
      for (;;) { const { done, value } = await reader.read(); if (done) break; teile.push(value); n += value.length; onProgress(n / total); }
      buf = new Uint8Array(n); let o = 0; for (const t of teile) { buf.set(t, o); o += t.length; }
      buf = buf.buffer;
    } else {
      buf = await r.arrayBuffer();
    }
    onProgress(1);
    const pt = await decryptBin(buf, state.code);
    const url = URL.createObjectURL(new Blob([pt], { type: "audio/mpeg" }));
    audioUrls.set(datei, url);
    return url;
  }

  // streng: { onGehoert } – Vorspulen gesperrt, bis ein Teil ganz gehört ist; gemerkt wird das im Eintrag des Kindes.
  function audioCard(streng) {
    const b = state.blatt, teile = b.audio || [];
    const rec = state.rec, key = keyAb(b.nr);      // fest für diesen Player, auch wenn das Blatt schon verlassen ist
    if (streng) { rec.gehoert = rec.gehoert || []; rec.hoerPos = rec.hoerPos || []; }
    const frei = (i) => !streng || !!rec.gehoert[i];
    const weitester = (i) => +rec.hoerPos[i] || 0;
    let zuletzt = 0;
    const merken = (sofort) => { if (!sofort && Date.now() - zuletzt < 2000) return; zuletzt = Date.now(); store.set(key, rec); };
    audioStop();
    for (const [d, u] of audioUrls) if (!teile.some((t) => t.datei === d)) { URL.revokeObjectURL(u); audioUrls.delete(d); }

    const audio = h("audio", { id: "a-audio", preload: "auto" });
    const play = h("button", { type: "button", class: "btn btn-primary a-play", id: "a-play", disabled: true, "aria-label": "Abspielen" }, "▶");
    const seek = h("input", { type: "range", class: "a-seek", id: "a-seek", min: "0", max: "1", step: "1", value: "0", disabled: true, "aria-label": "Spulen" });
    const zeit = h("span", { class: "a-zeit", id: "a-zeit" }, "0:00 / 0:00");
    const status = h("p", { class: "a-status", id: "a-status", role: "status" }, "Tippe auf Teil 1.");
    const knoepfe = teile.map((t, i) => h("button", { type: "button", class: "teil", "data-i": i },
      h("span", { class: "teil-icon", "aria-hidden": "true" }, "▶"), h("span", { class: "teil-label" }, t.label), h("span", { class: "teil-dauer" }, mmss(Math.round(t.dauer)))));
    const p = player = { audio, teil: -1, token: 0 };

    const zeige = () => {
      const d = isFinite(audio.duration) ? audio.duration : (teile[p.teil] || {}).dauer || 0;
      seek.max = String(Math.max(1, Math.floor(d)));
      if (!p.ziehen) seek.value = String(Math.floor(audio.currentTime));
      zeit.textContent = mmss(audio.currentTime) + " / " + mmss(d);
      const spielt = !audio.paused && !audio.ended;
      play.textContent = spielt ? "❚❚" : "▶";
      play.setAttribute("aria-label", spielt ? "Pause" : "Abspielen");
      knoepfe.forEach((k, i) => {
        if (streng) { k.classList.toggle("is-gehoert", frei(i)); k.lastChild.textContent = mmss(Math.round(teile[i].dauer)) + (frei(i) ? " · gehört ✓" : ""); }
        k.classList.toggle("is-aktiv", i === p.teil);
        k.firstChild.textContent = i === p.teil && spielt ? "❚❚" : "▶";
      });
    };
    ["timeupdate", "play", "pause", "loadedmetadata", "durationchange"].forEach((e) => audio.addEventListener(e, zeige));
    if (streng) {
      audio.addEventListener("seeking", () => { if (p.teil >= 0 && !frei(p.teil) && audio.currentTime > weitester(p.teil) + 1) audio.currentTime = weitester(p.teil); });
      audio.addEventListener("timeupdate", () => {
        if (p.teil < 0 || frei(p.teil) || audio.seeking || audio.currentTime <= weitester(p.teil)) return;
        rec.hoerPos[p.teil] = Math.floor(audio.currentTime * 10) / 10; merken(false);
      });
    }
    audio.addEventListener("ended", () => {
      if (streng && audio.ended && !frei(p.teil)) { rec.gehoert[p.teil] = true; merken(true); streng.onGehoert(); }
      zeige();
      const offen = streng ? fehlendeTeile(b, rec) : [];
      if (offen.length && p.teil === knoepfe.length - 1) { status.textContent = "Teil " + (p.teil + 1) + " ist fertig. Höre noch Teil " + (offen[0] + 1) + "."; knoepfe[offen[0]].classList.add("is-next"); return; }
      const naechster = knoepfe[p.teil + 1];
      if (naechster) { status.textContent = "Teil " + (p.teil + 1) + " ist fertig. Weiter mit Teil " + (p.teil + 2) + "."; naechster.classList.add("is-next"); naechster.focus(); }
      else status.textContent = "Fertig gehört: Das war der ganze Abschnitt.";
    });

    async function waehle(i) {
      if (i === p.teil && audio.src) { if (audio.paused || audio.ended) audio.play().catch(() => {}); else audio.pause(); return; }
      audio.pause();
      const token = ++p.token;
      p.teil = i; knoepfe.forEach((k) => k.classList.remove("is-next"));
      play.disabled = seek.disabled = true;
      audio.removeAttribute("src"); audio.load();
      zeige();
      const t = teile[i];
      status.textContent = "Teil " + (i + 1) + " wird geladen …";
      card.classList.add("is-laden");
      try {
        const url = await audioLaden(t.datei, (f) => { if (token === p.token) status.textContent = "Teil " + (i + 1) + " wird geladen … " + Math.round(f * 100) + " %"; });
        if (token !== p.token) return;
        audio.src = url;
        play.disabled = seek.disabled = false;
        status.textContent = t.label;
        await audio.play().catch(() => { status.textContent = t.label + " – tippe auf ▶"; });
      } catch (err) {
        if (token !== p.token) return;
        p.teil = -1;
        status.textContent = err.message === "http"
          ? "Das Audio konnte nicht geladen werden. Prüfe das Internet und tippe nochmals auf den Teil."
          : "Das Audio lässt sich nicht öffnen. Bitte melde dich bei der Lehrperson.";
      } finally {
        if (token === p.token) card.classList.remove("is-laden");
        zeige();
      }
    }
    knoepfe.forEach((k, i) => k.addEventListener("click", () => waehle(i)));
    play.addEventListener("click", () => { if (p.teil >= 0) waehle(p.teil); });
    seek.addEventListener("input", () => { p.ziehen = true; zeit.textContent = mmss(+seek.value) + " / " + mmss(audio.duration); });
    seek.addEventListener("change", () => { p.ziehen = false;
      if (p.teil >= 0 && !frei(p.teil) && +seek.value > weitester(p.teil) + 1) { status.textContent = "Vorspulen geht beim ersten Hören nicht. Zurückspulen schon."; audio.currentTime = weitester(p.teil); }
      else audio.currentTime = +seek.value;
      zeige(); });

    const ende = b.hoer[2];
    const liste = h("div", { class: "teile" }, knoepfe.map((k, i) => i === knoepfe.length - 1 && ende
      ? h("div", { class: "teil-wrap" }, k, h("p", { class: "teil-ende" }, "Am Schluss: ", ende)) : k));
    const card = h("div", { class: "card hoer", id: "audio" }, h("h2", {}, "Das hörst du"),
      h("div", { class: "hoer-lines" }, h("div", {}, state.inhalt.kopf), b.hoer.slice(0, 2).map((z) => h("div", {}, z))),
      liste, h("div", { class: "a-player" }, play, seek, zeit), status, audio,
      teile.length > 1 ? h("p", { class: "hint" }, (streng ? "Vorspulen geht erst, wenn du einen Teil ganz gehört hast. " : "") + "Höre die Teile der Reihe nach. Der letzte Teil hört dort auf, wo der Abschnitt auf dem Papierblatt endet.") : null);
    zeige();
    return card;
  }

  function notizCard(titel, rows) {
    const ta = textArea(state.rec.notiz, rows, titel, (v) => { state.rec.notiz = v; save(); }, false);
    ta.id = "notiz";
    return h("div", { class: "notiz" }, h("h2", {}, titel), ta);
  }

  function renderBlatt() {
    const b = state.blatt, n = niveau(), rec = state.rec;
    sess.set(ORT, JSON.stringify({ ab: b.nr, view: "blatt" }));
    $("#bar-title").textContent = "Posten " + POSTEN + " · Arbeitsblatt " + b.nr;
    $("#bar-who").textContent = state.kind.vorname + " · " + state.kind.klasse + " · Niveau " + n;
    $("#saved").textContent = rec.t ? "gespeichert ✓" : "";
    $("#to-zeigen").disabled = zeigenGesperrt(rec);
    $("#to-zeigen").title = zeigenGesperrt(rec) ? ZEIGEN_HINWEIS : "";
    const root = $("#page"); root.innerHTML = "";
    root.append(h("h1", {}, "Arbeitsblatt " + b.nr));
    const tasks = (modus) => b.aufgaben.map((t) => renderTask(t, modus));

    if (n === 1) {
      root.append(h("div", { class: "anleitung" }, h("ol", {},
        h("li", {}, "Lies zuerst alle Aufgaben."), h("li", {}, "Starte dann das Audio."), h("li", {}, "Löse die Aufgaben beim Hören."))));
      root.append(audioCard(), ...tasks("edit"));
    } else {
      const ph = Math.min(Math.max(rec.phase || 1, 1), 3);
      const namen = ["1 Fragen lesen", "2 Hören und Notizen", "3 Aufgaben lösen"];
      root.append(h("ol", { class: "steps", id: "steps", "data-phase": ph },
        namen.map((t, i) => h("li", { class: i + 1 === ph ? "is-current" : i + 1 < ph ? "is-done" : "" }, t))));
      const geheZu = (p) => { audioStop(); rec.phase = p; save(); renderBlatt(); window.scrollTo(0, 0); };
      if (ph === 1) {
        root.append(h("div", { class: "anleitung" }, h("p", {}, "Lies alle Fragen genau. Beim Hören siehst du die Fragen nicht mehr. Du machst dir dann Notizen.")));
        root.append(...tasks("lesen"));
        root.append(h("div", { class: "phase-next" }, h("button", { type: "button", class: "btn btn-primary", id: "phase-weiter", onclick: async () => {
          if (await confirmBox("Alle Fragen gelesen?", "Beim Hören siehst du die Fragen nicht mehr.", "Ja, weiter zum Hören", "Nochmals lesen")) geheZu(2);
        } }, "Ich habe alle Fragen gelesen →")));
      } else if (ph === 2) {
        root.append(h("div", { class: "anleitung" }, h("p", {}, "Starte das Audio und höre gut zu. Schreibe dir Notizen auf. Die Fragen siehst du erst, wenn du alles gehört hast. Danach kannst du das Audio nicht mehr hören.")));
        const weiter = h("button", { type: "button", class: "btn btn-primary", id: "phase-weiter", onclick: async () => {
          if (fehlendeTeile(b, rec).length) return;
          if (await confirmBox("Fertig gehört?", "Danach kannst du das Audio nicht mehr hören. Deine Notizen bleiben da.", "Ja, Aufgaben lösen", "Weiter hören")) geheZu(3);
        } }, "Fertig gehört – Aufgaben lösen →");
        const offenText = h("p", { class: "hint phase-offen", id: "phase-offen", role: "status" });
        const pruefeWeiter = () => {
          const offen = fehlendeTeile(b, rec);
          weiter.disabled = offen.length > 0;
          offenText.textContent = offen.length ? "Noch ganz hören: " + offen.map((i) => "Teil " + (i + 1)).join(", ") : "";
        };
        root.append(audioCard({ onGehoert: pruefeWeiter }), notizCard("Meine Notizen", 10));
        root.append(h("div", { class: "phase-next" }, offenText, weiter));
        pruefeWeiter();
      } else {
        root.append(h("div", { class: "anleitung" }, h("p", {}, "Löse jetzt die Aufgaben. Deine Notizen helfen dir.")));
        root.append(notizCard("Meine Notizen", 4), ...tasks("edit"));
      }
    }
    show("s-blatt");
    growAll();
  }
  $("#to-menu").onclick = showMenu;
  $("#to-zeigen").onclick = () => { if (!zeigenGesperrt(state.rec)) renderZeigen(); };

  /* ================================================================
     Vorzeigen: das ausgefüllte Arbeitsblatt auf einen Blick (die Lehrperson hakt ab)
     ================================================================ */
  function zeigeAntwort(task) {
    const v = state.rec.a[task.id];
    const voll = filled(task, v);
    const box = h("div", { class: "z-task" + (voll ? "" : " is-leer"), "data-id": task.id, "data-typ": task.typ });
    if (task.text) box.append(h("p", { class: "z-frage" }, task.text + (task.zusatz ? " " + task.zusatz : "")));
    const leer = () => h("span", { class: "z-leer" }, "– leer –");

    if (task.typ === "kurz") {
      box.append(voll ? h("p", { class: "z-ans" }, v.trim()) : leer());
    } else if (task.typ === "kreuz") {
      box.append(h("ul", { class: "z-opts" }, task.optionen.map((o, i) => {
        const on = Array.isArray(v) && v.includes(i);
        return h("li", { class: on ? "on" : "" }, (on ? "☒ " : "☐ ") + o);
      })));
      if (!voll) box.append(leer());
    } else if (task.typ === "luecke") {
      let gi = 0;
      task.zeilen.forEach((zeile) => {
        const p = h("p", { class: "z-zeile" });
        zeile.split("___").forEach((teil, k, arr) => {
          if (teil) p.append(teil);
          if (k < arr.length - 1) { const t = ((Array.isArray(v) && v[gi]) || "").trim(); gi++; p.append(h("span", { class: "z-fill" + (t ? "" : " is-leer") }, t || "____")); }
        });
        box.append(p);
      });
    } else if (task.typ === "reihe") {
      box.append(h("p", { class: "z-zeile" }, task.woerter.map((w, i) => {
        const t = (Array.isArray(v) && v[i]) || "";
        return [h("span", { class: "z-fill" + (t ? "" : " is-leer") }, t || "_"), " " + w + (i < task.woerter.length - 1 ? "   " : "")];
      })));
    } else if (task.typ === "pfeil") {
      const frame = h("div", { class: "pfeil-bild" }, h("img", { src: bild(task.bild), alt: "Bild zur Aufgabe" }));
      if (voll) frame.append(pfeilMarke(v));
      box.append(frame);
      if (!voll) box.append(h("div", {}, leer()));
    } else if (task.typ === "skizze") {
      box.append(sketchPad(v, null, false));
      if (!voll) box.append(leer());
    }
    return box;
  }

  function renderZeigen() {
    const b = state.blatt, rec = state.rec, n = niveau();
    sess.set(ORT, JSON.stringify({ ab: b.nr, view: "zeigen" }));
    const root = $("#zeigen"); root.innerHTML = "";
    const voll = countFilled(b, rec), max = b.aufgaben.length;
    const wann = rec.t ? "Zuletzt geändert: " + new Date(rec.t).toLocaleString("de-CH", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "Noch nichts gespeichert";
    root.append(h("div", { class: "card z-head" },
      h("div", {},
        h("div", { class: "z-name" }, state.kind.vorname + " · " + state.kind.klasse),
        h("div", {}, "Posten " + POSTEN + " · " + state.inhalt.titel + " · Arbeitsblatt " + b.nr + " · Niveau " + n),
        h("div", { class: "z-stand " + (voll === max ? "is-voll" : "is-offen"), id: "z-stand" }, voll + " von " + max + " Aufgaben ausgefüllt" + (voll === max ? " ✓" : "")),
        h("div", { class: "muted" }, wann)),
      h("div", { class: "z-actions" },
        h("button", { type: "button", class: "btn", id: "z-menu", onclick: showMenu }, "Übersicht"),
        h("button", { type: "button", class: "btn btn-primary", id: "z-weiter", onclick: renderBlatt }, "← Weiterarbeiten"))));
    const grid = h("div", { class: "z-grid" }, b.aufgaben.map(zeigeAntwort));
    if (n === 2) grid.append(h("div", { class: "z-task z-notiz" }, h("p", { class: "z-frage" }, "Meine Notizen"),
      (rec.notiz || "").trim() ? h("p", { class: "z-ans" }, rec.notiz.trim()) : h("span", { class: "z-leer" }, "– leer –")));
    root.append(grid);
    show("s-zeigen");
  }

  /* ================================================================
     Für Lehrpersonen: Gerät zurücksetzen (LP-Code)
     ================================================================ */
  function wipe() {
    try {
      Object.keys(localStorage).filter((k) => k.startsWith(PRE)).forEach((k) => localStorage.removeItem(k));
      Object.keys(sessionStorage).filter((k) => k.startsWith(PRE)).forEach((k) => sessionStorage.removeItem(k));
    } catch (e) { /* egal */ }
  }
  async function resetDevice() {
    const inp = h("input", { type: "password", class: "input", id: "modal-input", "aria-label": "LP-Code", autocomplete: "off" });
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("#modal-yes").click(); } });
    const body = h("div", {}, h("p", {}, "Nur für Lehrpersonen. LP-Code eingeben:"), inp);
    setTimeout(() => inp.focus(), 50);
    if (!(await confirmBox("Gerät zurücksetzen", body, "Weiter", "Abbrechen"))) return;
    try { await decrypt(DATA.lp, normCode(inp.value)); }
    catch (e) { await confirmBox("Code falsch", "Der LP-Code stimmt nicht.", "OK", ""); return; }
    if (!(await confirmBox("Wirklich zurücksetzen?", "Alle gespeicherten Arbeitsblätter von Hörverstehen 1 auf diesem Gerät werden gelöscht (Posten 1 und 2, alle Kinder).", "Zurücksetzen", "Abbrechen"))) return;
    wipe(); location.reload();
  }
  document.querySelectorAll(".reset-link").forEach((b) => b.addEventListener("click", resetDevice));

  /* ---------- Start ---------- */
  applySettings(false);
  const gemerkt = sess.get(PRE + "code");     // Code aus diesem Tab: ohne Umweg über die Code-Maske weiter
  if (gemerkt) oeffnen(gemerkt, true).then((ok) => { if (!ok) { show("s-code"); $("#code").focus(); } });
  else { show("s-code"); $("#code").focus(); }
})();
