"use strict";
/* FileVault UI (shared by the Tauri desktop app and the web PWA).
 * User-supplied text is rendered with textContent only. The password is
 * never stored: the only thing persisted is the language choice. */

const STRINGS = {
  en: {
    tagline: "Local file vault — password-encrypt a file, no account, no cloud.",
    warningLost: "⚠ If you lose the password, the file is gone forever. There is no recovery, no reset and no back door — that is the point. Keep the password somewhere safe, separate from the encrypted file.",
    modeLock: "🔒 Lock (encrypt)",
    modeUnlock: "🔓 Unlock (decrypt)",
    engineRust: "Engine: Rust core (Argon2id + XChaCha20-Poly1305)",
    engineWeb: "Engine: WebCrypto (PBKDF2 + AES-256-GCM)",
    dropTitle: "Drop a file here",
    dropHint: "or choose one. One file at a time; it never leaves this device.",
    chooseFile: "Choose file",
    noFile: "No file chosen yet.",
    selectedFile: "Selected: {name} ({size})",
    outputWillBe: "Output will be: {name}",
    password: "Password",
    passwordPh: "At least 8 characters; a long passphrase is best",
    confirmPassword: "Repeat the password",
    show: "Show",
    hide: "Hide",
    strengthLabel: "Password strength",
    strength0: "Very weak",
    strength1: "Weak",
    strength2: "Fair",
    strength3: "Strong",
    strength4: "Excellent",
    strengthHint: "Length beats complexity: four or five random words make a strong, memorable passphrase. Never reuse a password from another site.",
    compatible: "Compatible mode — also opens in the web/phone version",
    compatibleHint: "Compatible mode uses PBKDF2 + AES-256-GCM (what browsers can do). The default strong mode (Argon2id + XChaCha20-Poly1305) is harder to crack but only opens in this desktop app.",
    compatibleWebNote: "The web version always uses compatible mode (PBKDF2 + AES-256-GCM), so its files also open in the desktop app. Strong-mode desktop files cannot open here.",
    lockBtn: "🔒 Lock file",
    unlockBtn: "🔓 Unlock file",
    clear: "Clear",
    busyLocking: "Locking… deriving the key takes a moment on purpose.",
    busyUnlocking: "Unlocking…",
    progressText: "{pct}% — {done} of {total}",
    successLocked: "Locked ✓ Saved as {path}",
    successUnlocked: "Unlocked ✓ Saved as {path}",
    successLockedWeb: "Locked ✓ Download started: {name}",
    successUnlockedWeb: "Unlocked ✓ Download started: {name}",
    originalKept: "Your original file was not changed or deleted. Test that the locked file unlocks before you delete the original yourself.",
    confirmOverwrite: "A file already exists at that location. Replace it? The existing file will be overwritten.",
    multipleFiles: "One file at a time, please — only the first file was taken.",
    passwordMismatch: "The two passwords do not match.",
    needFile: "Choose a file first.",
    tooLargeWeb: "That file is over 512 MB. The web version holds it in memory, so use the desktop app for files this large.",
    howTitle: "How to use FileVault safely",
    tip1: "Lock: drop the file, set a long passphrase, repeat it, and press “Lock file”. You get a .fvlt file; only the password can open it.",
    tip2: "Unlock: drop the .fvlt file, type the same password, and press “Unlock file”. The original file comes back with its original name.",
    tip3: "Before deleting any original, unlock the .fvlt file once to prove the password works. FileVault never deletes your original for you.",
    tip4: "Anyone who gets the .fvlt file can guess passwords offline for as long as they like — the strength of your passphrase is the whole defence. The file name and contents are encrypted; only the approximate size is visible.",
    tip5: "Everything runs on this device: no account, no cloud, no network. Send the .fvlt file however you like, but send the password by a different channel.",
    footer: "FileVault runs fully offline. Format v1: authenticated header, random salt and nonce, chunked AEAD encryption for large files.",
    err_empty_password: "Enter a password.",
    err_password_too_short: "The password must be at least 8 characters.",
    err_password_too_long: "That password is too long.",
    err_invalid_format: "This is not a valid FileVault (.fvlt) file.",
    err_unsupported_version: "This file uses a newer FileVault format. Update FileVault to open it.",
    err_unsupported_profile: "This file uses an unknown encryption profile.",
    err_unsupported_profile_desktop: "This file was locked in the desktop app's strong mode (Argon2id), which browsers cannot open. Unlock it in the desktop app, or re-lock it there with compatible mode on.",
    err_wrong_password_or_tampered: "Wrong password — or the file was changed or damaged. Check the password and try again.",
    err_truncated: "The file is incomplete (truncated). Get a fresh copy of the .fvlt file.",
    err_already_exists: "A file already exists there and was not overwritten.",
    err_same_file: "Input and output are the same file. Choose a different output name.",
    err_not_a_file: "That is not a regular file.",
    err_invalid_path: "That path is not valid.",
    err_no_webcrypto: "This browser does not provide WebCrypto, so FileVault cannot run here. Use a current browser over HTTPS or the desktop app.",
    err_io: "Could not read or write the file. Check the location and free space, then try again.",
    err_unknown: "Something went wrong. The original file was not changed.",
  },
  fa: {
    tagline: "خزانهٔ محلی فایل — فایل را با رمز قفل کنید، بدون حساب، بدون ابر.",
    warningLost: "⚠ اگر رمز را گم کنید فایل برای همیشه از دست می‌رود. هیچ بازیابی، بازنشانی یا درِ پشتی وجود ندارد — اصلاً هدف همین است. رمز را جایی امن و جدا از فایل رمزگذاری‌شده نگه دارید.",
    modeLock: "🔒 قفل کن (رمزگذاری)",
    modeUnlock: "🔓 باز کن (رمزگشایی)",
    engineRust: "موتور: هستهٔ Rust ‏(Argon2id + XChaCha20-Poly1305)",
    engineWeb: "موتور: WebCrypto ‏(PBKDF2 + AES-256-GCM)",
    dropTitle: "فایل را اینجا رها کنید",
    dropHint: "یا یکی انتخاب کنید. هر بار یک فایل؛ هرگز از این دستگاه بیرون نمی‌رود.",
    chooseFile: "انتخاب فایل",
    noFile: "هنوز فایلی انتخاب نشده است.",
    selectedFile: "انتخاب شد: {name} ‏({size})",
    outputWillBe: "خروجی این خواهد بود: {name}",
    password: "رمز عبور",
    passwordPh: "دست‌کم ۸ نویسه؛ عبارت عبور بلند بهترین است",
    confirmPassword: "رمز را دوباره وارد کنید",
    show: "نشان بده",
    hide: "پنهان کن",
    strengthLabel: "قدرت رمز",
    strength0: "خیلی ضعیف",
    strength1: "ضعیف",
    strength2: "متوسط",
    strength3: "قوی",
    strength4: "عالی",
    strengthHint: "بلندی از پیچیدگی مهم‌تر است: چهار یا پنج کلمهٔ تصادفی یک عبارت عبور قوی و به‌یادماندنی می‌سازد. هرگز رمز سایت دیگری را دوباره استفاده نکنید.",
    compatible: "حالت سازگار — در نسخهٔ وب/گوشی هم باز می‌شود",
    compatibleHint: "حالت سازگار از PBKDF2 + AES-256-GCM استفاده می‌کند (همان که مرورگرها می‌توانند). حالت قوی پیش‌فرض (Argon2id + XChaCha20-Poly1305) سخت‌تر شکسته می‌شود اما فقط در همین برنامهٔ دسکتاپ باز می‌شود.",
    compatibleWebNote: "نسخهٔ وب همیشه از حالت سازگار (PBKDF2 + AES-256-GCM) استفاده می‌کند، پس فایل‌هایش در برنامهٔ دسکتاپ هم باز می‌شوند. فایل‌های حالت قوی دسکتاپ اینجا باز نمی‌شوند.",
    lockBtn: "🔒 قفل کردن فایل",
    unlockBtn: "🔓 باز کردن فایل",
    clear: "پاک کن",
    busyLocking: "در حال قفل کردن… ساخت کلید عمداً کمی طول می‌کشد.",
    busyUnlocking: "در حال باز کردن…",
    progressText: "٪{pct} — {done} از {total}",
    successLocked: "قفل شد ✓ ذخیره شد در {path}",
    successUnlocked: "باز شد ✓ ذخیره شد در {path}",
    successLockedWeb: "قفل شد ✓ دانلود شروع شد: {name}",
    successUnlockedWeb: "باز شد ✓ دانلود شروع شد: {name}",
    originalKept: "فایل اصلی شما تغییر نکرد و حذف نشد. پیش از حذف اصل فایل به دست خودتان، یک بار باز شدن فایل قفل‌شده را امتحان کنید.",
    confirmOverwrite: "در آن محل از قبل فایلی هست. جایگزین شود؟ فایل موجود بازنویسی می‌شود.",
    multipleFiles: "لطفاً هر بار یک فایل — فقط فایل اول برداشته شد.",
    passwordMismatch: "دو رمز با هم یکی نیستند.",
    needFile: "اول یک فایل انتخاب کنید.",
    tooLargeWeb: "این فایل بیش از ۵۱۲ مگابایت است. نسخهٔ وب آن را در حافظه نگه می‌دارد، پس برای فایل‌های به این بزرگی از برنامهٔ دسکتاپ استفاده کنید.",
    howTitle: "چطور از FileVault امن استفاده کنیم",
    tip1: "قفل: فایل را رها کنید، یک عبارت عبور بلند بگذارید، تکرارش کنید و «قفل کردن فایل» را بزنید. یک فایل ‎.fvlt می‌گیرید؛ فقط رمز می‌تواند بازش کند.",
    tip2: "باز کردن: فایل ‎.fvlt را رها کنید، همان رمز را بزنید و «باز کردن فایل» را بزنید. فایل اصلی با نام اصلی‌اش برمی‌گردد.",
    tip3: "پیش از حذف هر اصل فایلی، یک بار فایل ‎.fvlt را باز کنید تا مطمئن شوید رمز کار می‌کند. FileVault هرگز اصل فایل را به جای شما حذف نمی‌کند.",
    tip4: "هر کس فایل ‎.fvlt را به دست بیاورد می‌تواند هر چقدر بخواهد آفلاین رمز حدس بزند — قدرت عبارت عبور شما تمام دفاع است. نام و محتوای فایل رمزگذاری شده‌اند؛ فقط اندازهٔ تقریبی دیده می‌شود.",
    tip5: "همه‌چیز روی همین دستگاه انجام می‌شود: بدون حساب، بدون ابر، بدون شبکه. فایل ‎.fvlt را هر طور خواستید بفرستید، اما رمز را از راه دیگری بفرستید.",
    footer: "FileVault کاملاً آفلاین کار می‌کند. فرمت نسخهٔ ۱: سربرگ احرازشده، نمک و نانس تصادفی، رمزگذاری تکه‌تکهٔ AEAD برای فایل‌های بزرگ.",
    err_empty_password: "رمز را وارد کنید.",
    err_password_too_short: "رمز باید دست‌کم ۸ نویسه باشد.",
    err_password_too_long: "این رمز بیش از حد بلند است.",
    err_invalid_format: "این یک فایل معتبر FileVault ‏(‎.fvlt) نیست.",
    err_unsupported_version: "این فایل از فرمت جدیدتری از FileVault استفاده می‌کند. برای باز کردنش FileVault را به‌روز کنید.",
    err_unsupported_profile: "این فایل از پروفایل رمزگذاری ناشناخته‌ای استفاده می‌کند.",
    err_unsupported_profile_desktop: "این فایل با حالت قوی برنامهٔ دسکتاپ (Argon2id) قفل شده که مرورگرها نمی‌توانند بازش کنند. در برنامهٔ دسکتاپ بازش کنید، یا آنجا با حالت سازگار دوباره قفلش کنید.",
    err_wrong_password_or_tampered: "رمز اشتباه است — یا فایل تغییر کرده یا آسیب دیده است. رمز را بررسی کنید و دوباره تلاش کنید.",
    err_truncated: "فایل ناقص است (بریده شده). یک نسخهٔ تازه از فایل ‎.fvlt بگیرید.",
    err_already_exists: "آنجا از قبل فایلی هست و بازنویسی نشد.",
    err_same_file: "ورودی و خروجی یک فایل‌اند. نام خروجی دیگری انتخاب کنید.",
    err_not_a_file: "این یک فایل عادی نیست.",
    err_invalid_path: "این مسیر معتبر نیست.",
    err_no_webcrypto: "این مرورگر WebCrypto ندارد، پس FileVault اینجا کار نمی‌کند. از مرورگر به‌روز روی HTTPS یا برنامهٔ دسکتاپ استفاده کنید.",
    err_io: "خواندن یا نوشتن فایل ممکن نشد. محل و فضای خالی را بررسی کنید و دوباره تلاش کنید.",
    err_unknown: "مشکلی پیش آمد. فایل اصلی تغییر نکرد.",
  },
};

function formatSize(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = Number(n) || 0;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : 1)) + " " + units[i];
}

function fill(template, values) {
  return String(template).replace(/\{(\w+)\}/g, (m, k) =>
    values && k in values ? String(values[k]) : m);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { STRINGS, formatSize, fill };
}

if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const LANG_KEY = "filevault-lang";
  const desktop = typeof window !== "undefined" && !!window.__TAURI__;
  let lang = "en";
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved === "fa" || saved === "en") lang = saved;
    else if ((navigator.language || "").startsWith("fa")) lang = "fa";
  } catch { /* storage unavailable */ }
  let mode = "lock"; // "lock" | "unlock"
  let file = null;   // {path?, blob?, name, size, isVault, suggested}
  let busy = false;
  const t = () => STRINGS[lang];

  function setStatus(text, kind) {
    const el = $("status");
    el.textContent = text || "";
    el.className = kind || "";
  }

  function errorText(e) {
    let code = e && e.code;
    if (!code && typeof e === "string" && e.includes("|")) code = e.split("|")[0];
    if (!code && e && typeof e.message === "string" && e.message.includes("|"))
      code = e.message.split("|")[0];
    return t()["err_" + code] || t().err_unknown;
  }

  function renderFile() {
    const info = $("file-info");
    info.textContent = "";
    if (!file) {
      info.textContent = t().noFile;
      $("output-info").textContent = "";
      return;
    }
    const b = document.createElement("b");
    b.textContent = file.name;
    // "Selected: <b>name</b> (size)" without innerHTML.
    const parts = t().selectedFile.split("{name}");
    info.append(parts[0], b, fill(parts[1] || "", { size: formatSize(file.size) }));
    $("output-info").textContent = mode === "unlock" && !desktop
      ? ""
      : fill(t().outputWillBe, { name: file.suggested });
  }

  function applyMode() {
    if (file) {
      file.suggested = mode === "lock"
        ? FV.encryptedName(file.name) : FV.decryptedName(file.name);
    }
    $("mode-lock").setAttribute("aria-pressed", String(mode === "lock"));
    $("mode-unlock").setAttribute("aria-pressed", String(mode === "unlock"));
    $("confirm-wrap").hidden = mode !== "lock";
    $("strength-wrap").hidden = mode !== "lock";
    $("compatible-wrap").hidden = !(desktop && mode === "lock");
    $("compatible-hint").textContent =
      mode !== "lock" ? "" : desktop ? t().compatibleHint : t().compatibleWebNote;
    $("action").textContent = mode === "lock" ? t().lockBtn : t().unlockBtn;
    $("password").autocomplete = mode === "lock" ? "new-password" : "current-password";
    renderFile();
  }

  function applyLang() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t()[el.dataset.i18n] || "";
    });
    document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
      el.placeholder = t()[el.dataset.i18nPh] || "";
    });
    $("engine").textContent = desktop ? t().engineRust : t().engineWeb;
    $("toggle-pw").textContent =
      $("password").type === "password" ? t().show : t().hide;
    updateStrength();
    applyMode();
    try { localStorage.setItem(LANG_KEY, lang); } catch { /* ignore */ }
  }

  function updateStrength() {
    const pw = $("password").value;
    const s = FV.passwordStrength(pw);
    const bar = $("strength-bar");
    bar.className = "s" + s.score;
    bar.style.width = pw ? String((s.score + 1) * 20) + "%" : "0";
    $("strength-text").textContent = pw ? t()["strength" + s.score] : "";
  }

  function setBusy(on, label) {
    busy = on;
    $("action").disabled = on;
    $("choose").disabled = on;
    $("clear").disabled = on;
    $("mode-lock").disabled = on;
    $("mode-unlock").disabled = on;
    $("progress-wrap").hidden = !on;
    if (on) {
      setStatus(label || "");
      setProgress(0, file ? file.size : 0);
    }
  }

  function setProgress(done, total) {
    const pct = total > 0 ? Math.min(100, Math.floor((done * 100) / total)) : 100;
    $("progress-bar").style.width = pct + "%";
    $("progress").setAttribute("aria-valuenow", String(pct));
    $("progress-text").textContent = fill(t().progressText, {
      pct, done: formatSize(done), total: formatSize(total),
    });
  }

  async function acceptDesktopPath(path) {
    const info = await window.__TAURI__.core.invoke("file_info", { path });
    file = {
      path: info.path, name: info.name, size: info.size,
      isVault: info.isVault, suggested: info.suggestedOutputName,
    };
    mode = info.isVault ? "unlock" : "lock";
    setStatus("");
    applyMode();
  }

  function acceptWebFile(blob) {
    const isVault = /\.fvlt$/i.test(blob.name);
    file = {
      blob, name: blob.name, size: blob.size, isVault,
      suggested: isVault ? FV.decryptedName(blob.name) : FV.encryptedName(blob.name),
    };
    mode = isVault ? "unlock" : "lock";
    setStatus("");
    applyMode();
  }

  async function chooseFile() {
    if (busy) return;
    if (desktop) {
      const picked = await window.__TAURI__.dialog.open({ multiple: false });
      if (typeof picked === "string" && picked) {
        try { await acceptDesktopPath(picked); }
        catch (e) { setStatus(errorText(e), "err"); }
      }
    } else {
      $("file-input").click();
    }
  }

  function download(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  function defaultOutputPath(opFile) {
    const p = opFile.path || "";
    const cut = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
    return cut >= 0 ? p.slice(0, cut + 1) + opFile.suggested : opFile.suggested;
  }

  async function runDesktop(password, opMode, opFile) {
    const invoke = window.__TAURI__.core.invoke;
    const output = await window.__TAURI__.dialog.save({
      defaultPath: defaultOutputPath(opFile),
      filters: opMode === "lock"
        ? [{ name: "FileVault", extensions: ["fvlt"] }]
        : undefined,
    });
    if (!output) return; // user cancelled the save dialog
    let overwrite = false;
    if (await invoke("path_exists", { path: output })) {
      overwrite = await window.__TAURI__.dialog.confirm(t().confirmOverwrite);
      if (!overwrite) {
        setStatus(t().err_already_exists, "err");
        return;
      }
    }
    setBusy(true, opMode === "lock" ? t().busyLocking : t().busyUnlocking);
    try {
      const report = opMode === "lock"
        ? await invoke("encrypt", {
            input: opFile.path, output, password,
            compatible: $("compatible").checked, overwrite,
          })
        : await invoke("decrypt", {
            input: opFile.path, output, password, overwrite,
          });
      setProgress(opFile.size, opFile.size);
      setStatus(
        fill(opMode === "lock" ? t().successLocked : t().successUnlocked,
          { path: report.outputPath }) + " " + t().originalKept, "ok");
      clearPasswords();
    } finally {
      setBusy(false);
    }
  }

  async function runWeb(password, opMode, opFile) {
    if (opFile.size > FV.MAX_WEB_BYTES) {
      setStatus(t().tooLargeWeb, "err");
      return;
    }
    setBusy(true, opMode === "lock" ? t().busyLocking : t().busyUnlocking);
    try {
      const onProgress = (done, total) => setProgress(done, total);
      if (opMode === "lock") {
        const blob = await FV.encryptBlob(opFile.blob, password, opFile.name, { onProgress });
        download(blob, FV.encryptedName(opFile.name));
        setStatus(fill(t().successLockedWeb, { name: FV.encryptedName(opFile.name) }) +
          " " + t().originalKept, "ok");
      } else {
        const res = await FV.decryptBlob(opFile.blob, password, { onProgress });
        download(res.blob, res.name);
        setStatus(fill(t().successUnlockedWeb, { name: res.name }) +
          " " + t().originalKept, "ok");
      }
      clearPasswords();
    } finally {
      setBusy(false);
    }
  }

  function clearPasswords() {
    $("password").value = "";
    $("confirm").value = "";
    updateStrength();
  }

  async function run() {
    if (busy) return;
    if (!file) { setStatus(t().needFile, "err"); return; }
    const password = $("password").value;
    if (mode === "lock") {
      if (Array.from(password).length < FV.MIN_PASSWORD_CHARS) {
        setStatus(t().err_password_too_short, "err");
        return;
      }
      if (password !== $("confirm").value) {
        setStatus(t().passwordMismatch, "err");
        return;
      }
    } else if (!password) {
      setStatus(t().err_empty_password, "err");
      return;
    }
    try {
      const opMode = mode;
      const opFile = file;
      if (desktop) await runDesktop(password, opMode, opFile);
      else await runWeb(password, opMode, opFile);
    } catch (e) {
      setStatus(errorText(e), "err");
    }
  }

  $("lang-en").addEventListener("click", () => { lang = "en"; applyLang(); });
  $("lang-fa").addEventListener("click", () => { lang = "fa"; applyLang(); });
  $("mode-lock").addEventListener("click", () => { mode = "lock"; applyMode(); });
  $("mode-unlock").addEventListener("click", () => { mode = "unlock"; applyMode(); });
  $("choose").addEventListener("click", (e) => { e.stopPropagation(); chooseFile(); });
  $("drop").addEventListener("click", chooseFile);
  $("drop").addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); chooseFile(); }
  });
  $("file-input").addEventListener("change", (e) => {
    const f = e.target.files && e.target.files[0];
    if (f) acceptWebFile(f);
    e.target.value = "";
  });
  $("password").addEventListener("input", updateStrength);
  $("toggle-pw").addEventListener("click", () => {
    const pw = $("password");
    pw.type = pw.type === "password" ? "text" : "password";
    $("confirm").type = pw.type;
    $("toggle-pw").textContent = pw.type === "password" ? t().show : t().hide;
  });
  $("action").addEventListener("click", run);
  $("password").addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  $("confirm").addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  $("clear").addEventListener("click", () => {
    file = null;
    clearPasswords();
    setStatus("");
    applyMode();
  });

  const drop = $("drop");
  ["dragenter", "dragover"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", async (e) => {
    if (desktop || busy) return; // desktop paths arrive via Tauri events
    const files = e.dataTransfer && e.dataTransfer.files;
    if (!files || files.length === 0) return;
    acceptWebFile(files[0]);
    if (files.length > 1) setStatus(t().multipleFiles, "err");
  });

  if (desktop) {
    window.__TAURI__.event.listen("vault-progress", (e) => {
      if (e.payload) setProgress(e.payload.done, e.payload.total);
    });
    window.__TAURI__.event.listen("tauri://drag-drop", async (e) => {
      const paths = (e.payload && e.payload.paths) || [];
      if (paths.length === 0 || busy) return;
      try {
        await acceptDesktopPath(paths[0]);
        if (paths.length > 1) setStatus(t().multipleFiles, "err");
      } catch (err) {
        setStatus(errorText(err), "err");
      }
    });
    window.__TAURI__.event.listen("tauri://drag-enter", () => drop.classList.add("over"));
    window.__TAURI__.event.listen("tauri://drag-leave", () => drop.classList.remove("over"));
  } else if ("serviceWorker" in navigator &&
             (location.protocol === "https:" || location.hostname === "localhost")) {
    navigator.serviceWorker.register("sw.js").catch(() => { /* offline is a bonus */ });
  }

  applyLang();
}
