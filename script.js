/* ===== Benteng - script.js =====
   Enkripsi: AES-256-GCM, kunci dari PBKDF2-SHA256 (Web Crypto API)
   Format .enc: "BENTENG1"(8) | salt(16) | iv(12) | ciphertext
   Plaintext   : nameLen(u16) | name | mimeLen(u16) | mime | data
*/
(function () {
  "use strict";

  var MAGIC = new TextEncoder().encode("BENTENG1");
  var SALT_LEN = 16, IV_LEN = 12, ITER = 310000;
  var MAX_SIZE = 200 * 1024 * 1024;
  var STORE_KEY = "benteng_history_v1";

  var $ = function (id) { return document.getElementById(id); };
  var enc = new TextEncoder(), dec = new TextDecoder();

  /* ---------- Util ---------- */
  function fmtSize(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(2) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }
  function show(el, text) { if (text !== undefined) el.textContent = text; el.classList.remove("hidden"); }
  function hide(el) { el.classList.add("hidden"); }
  var toastTimer;
  function toast(msg) {
    var t = $("toast"); t.textContent = msg; t.classList.add("show");
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.classList.remove("show"); }, 2600);
  }
  function revoke(a) { if (a.dataset.url) { URL.revokeObjectURL(a.dataset.url); a.dataset.url = ""; } }
  function offerDownload(a, blob, name) {
    revoke(a);
    var url = URL.createObjectURL(blob);
    a.href = url; a.download = name; a.dataset.url = url;
  }

  /* ---------- Riwayat (localStorage) ---------- */
  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(STORE_KEY)) || []; } catch (e) { return []; }
  }
  function saveHistory(list) {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(list.slice(0, 200))); } catch (e) { /* abaikan */ }
  }
  var history = loadHistory();
  function addHistory(action, name, size, ok) {
    history.unshift({ t: Date.now(), a: action, n: name, s: size, ok: ok });
    saveHistory(history); renderStats(); renderHistory();
  }
  function renderStats() {
    var e = history.filter(function (h) { return h.a === "enc" && h.ok; }).length;
    var d = history.filter(function (h) { return h.a === "dec" && h.ok; }).length;
    $("statTotal").textContent = history.length;
    $("statEnc").textContent = e;
    $("statDec").textContent = d;
  }
  function renderHistory() {
    var body = $("histBody"); body.textContent = "";
    $("histEmpty").classList.toggle("hidden", history.length > 0);
    $("btnClear").classList.toggle("hidden", history.length === 0);
    history.forEach(function (h) {
      var tr = document.createElement("tr");
      function td(txt, cls) { var c = document.createElement("td"); c.textContent = txt; if (cls) c.className = cls; tr.appendChild(c); return c; }
      td(new Date(h.t).toLocaleString("id-ID"));
      var a = td(""); var tag = document.createElement("span");
      tag.className = "tag " + h.a; tag.textContent = h.a === "enc" ? "Enkripsi" : "Dekripsi"; a.appendChild(tag);
      td(h.n, "name");
      td(fmtSize(h.s));
      var st = td(h.ok ? "Berhasil" : "Gagal"); st.className = "tag " + (h.ok ? "good" : "bad");
      body.appendChild(tr);
    });
  }
  $("btnClear").addEventListener("click", function () {
    if (confirm("Hapus semua riwayat aktivitas?")) { history = []; saveHistory(history); renderStats(); renderHistory(); toast("Riwayat dihapus"); }
  });

  /* ---------- Navigasi ---------- */
  var sidebar = $("sidebar");
  function go(view) {
    document.querySelectorAll(".view").forEach(function (v) { v.classList.toggle("active", v.id === "view-" + view); });
    document.querySelectorAll(".nav-btn").forEach(function (b) { b.classList.toggle("active", b.dataset.view === view); });
    sidebar.classList.remove("open"); window.scrollTo(0, 0);
  }
  document.querySelectorAll(".nav-btn").forEach(function (b) {
    b.addEventListener("click", function () { go(b.dataset.view); });
  });
  $("menuToggle").addEventListener("click", function () { sidebar.classList.toggle("open"); });

  /* ---------- Toggle password ---------- */
  document.querySelectorAll(".eye").forEach(function (b) {
    b.addEventListener("click", function () {
      var inp = $(b.dataset.target), hidden = inp.type === "password";
      inp.type = hidden ? "text" : "password";
      b.firstElementChild.firstElementChild.setAttribute("href", hidden ? "#i-eye-off" : "#i-eye");
    });
  });

  /* ---------- Dropzone ---------- */
  function setupDrop(zone, input, onFile) {
    zone.addEventListener("click", function () { input.click(); });
    zone.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
    input.addEventListener("change", function () { if (input.files[0]) onFile(input.files[0]); });
    ["dragenter", "dragover"].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("over"); });
    });
    ["dragleave", "drop"].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove("over"); });
    });
    zone.addEventListener("drop", function (e) { if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]); });
  }

  /* ---------- Kekuatan password ---------- */
  function strength(p) {
    var s = 0;
    if (p.length >= 8) s++;
    if (p.length >= 12) s++;
    if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++;
    if (/\d/.test(p)) s++;
    if (/[^A-Za-z0-9]/.test(p)) s++;
    return Math.min(s, 4);
  }
  $("pwEnc").addEventListener("input", function () {
    var p = this.value, bar = $("meterBar"), txt = $("meterText");
    if (!p) { bar.style.width = "0"; txt.textContent = "Kekuatan password: -"; return; }
    var s = strength(p);
    var lbl = ["Sangat lemah", "Lemah", "Cukup", "Kuat", "Sangat kuat"][s];
    var col = ["#ff5d6c", "#ff8a4c", "#f0c93a", "#4fd18b", "#a78bfa"][s];
    bar.style.width = (s + 1) * 20 + "%"; bar.style.background = col;
    txt.textContent = "Kekuatan password: " + lbl;
  });

  /* ---------- Kripto ---------- */
  function cryptoOK() { return window.crypto && window.crypto.subtle; }

  function deriveKey(password, salt, usage) {
    return crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: salt, iterations: ITER, hash: "SHA-256" },
        base, { name: "AES-GCM", length: 256 }, false, [usage]
      );
    });
  }

  function encryptFile(file, password) {
    return file.arrayBuffer().then(function (buf) {
      var nameB = enc.encode(file.name), mimeB = enc.encode(file.type || "application/octet-stream");
      var data = new Uint8Array(buf);
      var plain = new Uint8Array(2 + nameB.length + 2 + mimeB.length + data.length);
      var dv = new DataView(plain.buffer), o = 0;
      dv.setUint16(o, nameB.length); o += 2; plain.set(nameB, o); o += nameB.length;
      dv.setUint16(o, mimeB.length); o += 2; plain.set(mimeB, o); o += mimeB.length;
      plain.set(data, o);

      var salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
      var iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
      return deriveKey(password, salt, "encrypt").then(function (key) {
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: MAGIC }, key, plain);
      }).then(function (ct) {
        return new Blob([MAGIC, salt, iv, ct], { type: "application/octet-stream" });
      });
    });
  }

  function decryptFile(file, password) {
    return file.arrayBuffer().then(function (buf) {
      var b = new Uint8Array(buf);
      var head = MAGIC.length + SALT_LEN + IV_LEN;
      if (b.length < head + 16) throw new Error("FORMAT");
      for (var i = 0; i < MAGIC.length; i++) if (b[i] !== MAGIC[i]) throw new Error("FORMAT");
      var salt = b.slice(MAGIC.length, MAGIC.length + SALT_LEN);
      var iv = b.slice(MAGIC.length + SALT_LEN, head);
      var ct = b.slice(head);
      return deriveKey(password, salt, "decrypt").then(function (key) {
        return crypto.subtle.decrypt({ name: "AES-GCM", iv: iv, additionalData: MAGIC }, key, ct);
      }).catch(function () { throw new Error("PASSWORD"); });
    }).then(function (plainBuf) {
      var p = new Uint8Array(plainBuf), dv = new DataView(plainBuf), o = 0;
      var nl = dv.getUint16(o); o += 2; var name = dec.decode(p.subarray(o, o + nl)); o += nl;
      var ml = dv.getUint16(o); o += 2; var mime = dec.decode(p.subarray(o, o + ml)); o += ml;
      return { name: name, mime: mime, blob: new Blob([p.subarray(o)], { type: mime }) };
    });
  }

  /* ---------- Halaman Enkripsi ---------- */
  var fileEnc = null;
  function pickEnc(f) {
    hide($("errEnc")); hide($("resEnc"));
    if (f.size > MAX_SIZE) { show($("errEnc"), "Ukuran berkas melebihi 200 MB."); return; }
    if (f.name.toLowerCase().endsWith(".enc")) { toast("Berkas ini sudah berekstensi .enc"); }
    fileEnc = f;
    show($("infoEnc"), "Berkas dipilih: " + f.name);
    show($("metaEnc"), "Ukuran berkas: " + fmtSize(f.size));
    var th = $("thumbEnc"); th.textContent = "";
    if (f.type.indexOf("image/") === 0) {
      var img = new Image(); img.alt = "Pratinjau foto";
      img.onload = function () { URL.revokeObjectURL(img.src); };
      img.src = URL.createObjectURL(f); th.appendChild(img); hide(th); th.classList.remove("hidden");
    } else { hide(th); }
  }
  setupDrop($("dropEnc"), $("fileEnc"), pickEnc);

  $("btnEnc").addEventListener("click", function () {
    var err = $("errEnc"), p1 = $("pwEnc").value, p2 = $("pwEnc2").value, btn = this;
    hide(err); hide($("resEnc"));
    if (!cryptoOK()) return show(err, "Browser tidak mendukung Web Crypto. Buka lewat https:// atau localhost.");
    if (!fileEnc) return show(err, "Pilih berkas terlebih dahulu.");
    if (p1.length < 8) return show(err, "Password minimal 8 karakter.");
    if (p1 !== p2) return show(err, "Konfirmasi password tidak cocok.");

    btn.disabled = true; show($("progEnc"));
    var f = fileEnc;
    encryptFile(f, p1).then(function (blob) {
      offerDownload($("dlEnc"), blob, f.name + ".enc");
      show($("resEncMsg"), "Berkas berhasil dienkripsi (" + fmtSize(blob.size) + ").");
      show($("resEnc"));
      addHistory("enc", f.name, f.size, true);
      toast("Enkripsi berhasil");
    }).catch(function () {
      show(err, "Terjadi kesalahan saat mengenkripsi berkas.");
      addHistory("enc", f.name, f.size, false);
    }).then(function () { btn.disabled = false; hide($("progEnc")); });
  });

  /* ---------- Halaman Dekripsi ---------- */
  var fileDec = null;
  setupDrop($("dropDec"), $("fileDec"), function (f) {
    hide($("errDec")); hide($("resDec"));
    fileDec = f; show($("infoDec"), "File dipilih: " + f.name + " (" + fmtSize(f.size) + ")");
  });

  $("btnDec").addEventListener("click", function () {
    var err = $("errDec"), pw = $("pwDec").value, btn = this;
    hide(err); hide($("resDec"));
    if (!cryptoOK()) return show(err, "Browser tidak mendukung Web Crypto. Buka lewat https:// atau localhost.");
    if (!fileDec) return show(err, "Unggah berkas .enc terlebih dahulu.");
    if (!pw) return show(err, "Masukkan password dekripsi.");

    btn.disabled = true; show($("progDec"));
    var f = fileDec;
    decryptFile(f, pw).then(function (r) {
      offerDownload($("dlDec"), r.blob, r.name);
      show($("resDecMsg"), "Dokumen berhasil didekripsi: " + r.name + " (" + fmtSize(r.blob.size) + ")");
      var pv = $("prevDec"); pv.textContent = "";
      if (r.mime.indexOf("image/") === 0) {
        var img = new Image(); img.alt = "Pratinjau foto"; img.src = $("dlDec").href; pv.appendChild(img); show(pv);
      } else { hide(pv); }
      show($("resDec"));
      addHistory("dec", r.name, r.blob.size, true);
      toast("Dekripsi berhasil");
    }).catch(function (e) {
      show(err, e.message === "FORMAT"
        ? "Berkas bukan format Benteng yang valid atau sudah rusak."
        : "Password salah atau berkas telah diubah.");
      addHistory("dec", f.name, f.size, false);
    }).then(function () { btn.disabled = false; hide($("progDec")); });
  });

  /* ---------- Mulai ---------- */
  renderStats(); renderHistory();
  if (!cryptoOK()) toast("Web Crypto tidak tersedia. Gunakan https:// atau localhost.");
})();