import { getLocale, initLocale, t } from './i18n.js';
// VAULT UI. The page moves through four views: pick -> job -> work -> done.
// The file's name stays at the top of all but the first, and the seal beside
// it shows what is happening: blank, being drawn, sealed, or broken open. All
// crypto lives in format.js; this file only wires it to the page.

import {
  archiveName,
  dedupePaths,
  fromDataTransfer,
  fromFileList,
  neutralName,
  formatBytes as rawBytes,
  formatDuration as rawDuration,
  safeFileName,
} from './files.js';
import { E, encrypt, encryptedSize, fileSource, inspect, unlock } from './format.js';
import { generatePassphrase, passphraseBits } from './passphrase.js';
import { createSeal, drawBand, sealNumber } from './seal.js';
import { openSink, preferredMode, registerServiceWorker, sweepLegacyStaging } from './sink.js';
import { attackerSentence, estimate, loadDictionaries, meterPhrase, rate } from './strength.js';
import { planZip, zipStream } from './zip.js';

// Above this, the in-memory fallback sink asks before continuing.
const MEMORY_WARN_BYTES = 512 * 1024 * 1024;
const MAX_LISTED_FILES = 500;
// Several selected files are checked for being VAULT files only up to this many.
const MAX_VAULT_BATCH = 50;
initLocale();

function formatBytes(bytes) {
  const value = rawBytes(bytes);
  return getLocale() === 'de' ? value.replace('.', ',').replace(/ bytes?$/, ' Byte') : value;
}

function formatDuration(seconds) {
  const value = rawDuration(seconds);
  return getLocale() === 'de' && value === 'less than a second' ? 'weniger als eine Sekunde' : value;
}

const $ = (id) => document.getElementById(id);
const ui = Object.fromEntries(
  [
    'main',
    'app',
    'insecure',
    'how',
    'pick',
    'pickError',
    'pickFiles',
    'pickFolder',
    'pickFilesBtn',
    'pickFolderBtn',
    'dropOverlay',
    'dropText',
    'stateTitle',
    'bar',
    'selName',
    'selMeta',
    'progress',
    'clearBtn',
    'seal',
    'sealNo',
    'plateKey',
    'band',
    'job',
    'fileList',
    'fileListSummary',
    'fileListItems',
    'vaultInfo',
    'encForm',
    'encPwd',
    'encCaps',
    'genLink',
    'genBtn',
    'encShow',
    'meter',
    'strengthText',
    'generated',
    'genPhrase',
    'copyBtn',
    'confirmField',
    'encPwd2',
    'confirmHelp',
    'hideName',
    'hideNameExample',
    'encGo',
    'saveAs',
    'decForm',
    'decPwd',
    'decCaps',
    'decShow',
    'decGo',
    'message',
    'messageText',
    'messageAction',
    'switchMode',
    'work',
    'workPhase',
    'workPct',
    'workStats',
    'cancelBtn',
    'done',
    'doneMeta',
    'doneDetail',
    'downloadAgain',
    'againBtn',
    'live',
  ].map((id) => [id, $(id)]),
);

const state = {
  view: 'pick',
  selection: null, // { files: [{ file, path }], dirs: [path] }
  info: null, // inspect() result for the .vault file being decrypted
  infoError: null, // why the selection can't be decrypted
  auto: 'encrypt', // what the selection implies
  mode: 'encrypt', // what the person is doing: 'encrypt' | 'decrypt'
  queue: [], // [{ file, info }]: .vault files still to decrypt, in order
  decrypted: [], // what this run has decrypted so far
  generated: null, // the generated passphrase, while unchanged
  saved: false, // the generated passphrase was copied out of the page
  proceed: null, // 'unsaved' | 'weak' | 'memory': the next click on the same action continues anyway
  session: null, // unlocked decrypt session waiting for a save location
  controller: null,
  sink: null,
  salt: null, // salt of the file being encrypted, once format.js has drawn it
  results: [], // in-memory results that can be downloaded again
  resume: null,
  dicts: null,
};

// ---------- small helpers ----------

function announce(text) {
  ui.live.textContent = '';
  requestAnimationFrame(() => {
    ui.live.textContent = text;
  });
}

function show(view) {
  state.view = view;
  $('language').disabled = view !== 'pick';
  ui.main.dataset.view = view;
  for (const v of ['pick', 'job', 'work', 'done']) ui[v].hidden = v !== view;
  ui.progress.hidden = view !== 'work';
  if (view !== 'work') {
    delete ui.bar.dataset.kdf;
    document.title = t('VAULT · Encrypt files in your browser');
  }
}

function setIcon(svg, id) {
  svg.querySelector('use').setAttribute('href', `#${id}`);
}

// action: { label, run, primary }. after: the element to sit under; by default
// the message sits right above the active form's main button.
function setMessage(kind, text, action, after) {
  if (!kind) {
    ui.message.hidden = true;
    state.resume = null;
    return;
  }
  const form = state.mode === 'decrypt' ? ui.decForm : ui.encForm;
  if (after) after.after(ui.message);
  else form.insertBefore(ui.message, form.querySelector('.actions'));
  ui.message.className = `notice notice-${kind}`;
  ui.message.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  setIcon(ui.message.querySelector('svg'), kind === 'info' ? 'i-info' : 'i-alert');
  ui.messageText.textContent = text;
  ui.messageAction.hidden = !action;
  ui.messageAction.className = action?.primary ? 'btn btn-ink' : 'btn btn-small';
  state.resume = action?.run ?? null;
  if (action) ui.messageAction.textContent = action.label;
  ui.message.hidden = false;
}

// While the weak-password gate shows, the risky choice is the quiet button (audit F5).
function setGoQuiet(quiet) {
  ui.encGo.classList.toggle('btn-lock', !quiet);
  ui.encGo.classList.toggle('btn-ghost', quiet);
}

function setButtonLabel(btn, text) {
  btn.querySelector('span').textContent = text;
}

function encryptLabel() {
  const n = state.selection?.files.length ?? 0;
  return n > 1 ? t`Encrypt ${n} files` : t('Encrypt');
}

const plural = (n) => (n === 1 ? t`${n} file` : t`${n} files`);
const sizeOf = (files) => files.reduce((n, f) => n + f.file.size, 0);

// ---------- the file and its seal ----------

const seal = createSeal(ui.seal);
document.addEventListener('vault:languagechange', () => setPlate(null));

// A long name loses its middle, never its extension: the tail never shrinks.
// Names with right-to-left text stay whole and shorten at the end instead.
function nameNodes(name) {
  const head = document.createElement('span');
  head.className = 'head';
  if (name.length <= 16 || /[֐-ࣿיִ-﷿ﹰ-ﻼ]/.test(name)) {
    head.textContent = name;
    return [head];
  }
  const dot = name.lastIndexOf('.');
  const ext = dot > 0 ? name.length - dot : 0;
  const keep = Math.min(Math.floor(name.length / 2), Math.max(10, ext + 4));
  const tail = document.createElement('span');
  tail.className = 'tail';
  head.textContent = name.slice(0, -keep);
  tail.textContent = name.slice(-keep);
  return [head, tail];
}

// 0 to 100: the line under the percentage.
function setFill(pct) {
  ui.progress.style.setProperty('--p', (pct / 100).toFixed(4));
}

// "58%", with a smaller sign; empty while there is nothing to count.
function setPct(pct) {
  if (pct === null) {
    ui.workPct.replaceChildren();
    return;
  }
  const sign = document.createElement('small');
  sign.textContent = '%';
  ui.workPct.replaceChildren(String(pct), sign);
}

// state: empty | open | sealing | sealed | opening | opened
function setBar({ state: s, name = '', meta = '' }) {
  ui.bar.dataset.state = s;
  ui.selName.replaceChildren(...nameNodes(name));
  ui.selName.title = name;
  ui.selMeta.textContent = meta;
}

// The four lines beside the seal. info: inspect() result of a .vault file, if any.
function setPlate(info, salt = info?.salt) {
  ui.sealNo.textContent = salt ? sealNumber(salt) : t('Drawn when the file is encrypted');
  ui.sealNo.className = salt ? 'num' : 'wait';
  if (!info) ui.plateKey.textContent = t('Argon2id, 64 MiB, 3 passes');
  else if (info.version === 3) {
    const { m, t: passes } = info.params;
    ui.plateKey.textContent =
      passes === 1
        ? t`Argon2id, ${Math.round(m / 1024)} MiB, ${passes} pass`
        : t`Argon2id, ${Math.round(m / 1024)} MiB, ${passes} passes`;
  } else ui.plateKey.textContent = t`PBKDF2-SHA-512, ${info.params.iterations.toLocaleString(getLocale())} rounds`;
}

// The seal follows the selection: a .vault file shows its own, anything else the blank one.
function renderSeal() {
  const info = state.mode === 'decrypt' && !state.infoError ? state.info : null;
  if (info) seal.sealed(info.salt);
  else seal.blank();
  setPlate(info);
}

// The word above the name says the state, so it never rests on colour alone.
function setTitle(text) {
  ui.stateTitle.textContent = text;
  ui.stateTitle.hidden = !text;
}

// ---------- errors ----------

function explain(err, context) {
  if (err?.name === 'AbortError') return { kind: 'info', text: t('Cancelled. Nothing was saved.') };
  const legacy = state.info && state.info.version < 3;
  switch (err?.code) {
    case E.NOT_VAULT:
      return { kind: 'error', text: t("This isn't a VAULT file.") };
    case E.UNSUPPORTED:
      return { kind: 'error', text: t('This file was made by a newer version of VAULT. Update VAULT to open it.') };
    case E.BAD_HEADER:
      return {
        kind: 'error',
        text: t('This looks like a VAULT file, but its header is damaged, so it can’t be opened.'),
      };
    case E.WRONG_PASSWORD:
      return {
        kind: 'error',
        text: legacy ? t('Wrong password, or the file is damaged.') : t('Wrong password. Check it and try again.'),
      };
    case E.CORRUPTED:
      return {
        kind: 'error',
        text:
          context === 'stream'
            ? t('The file is damaged or was changed after it was encrypted. The partial output was discarded.')
            : t('The file is damaged or was changed after it was encrypted, so it can’t be opened.'),
      };
    case E.LEGACY_EMPTY:
      return {
        kind: 'error',
        text: t(
          'This is an empty file from VAULT 1.x. That version didn’t protect empty files, so the password can’t be checked.',
        ),
      };
    case E.SOURCE_CHANGED:
      return {
        kind: 'error',
        text: t('A file changed while VAULT was reading it. Try again once it has finished changing.'),
      };
    case E.TOO_LARGE:
      return { kind: 'error', text: err.message };
  }
  if (err?.name === 'QuotaExceededError')
    return { kind: 'error', text: t('There isn’t enough free disk space to save the result.') };
  if (err?.name === 'NotReadableError' || err?.name === 'NotFoundError')
    return {
      kind: 'error',
      text: t('A file couldn’t be read. It may have been moved, deleted or locked by another app.'),
    };
  if (/grew|shrank/.test(err?.message ?? ''))
    return { kind: 'error', text: t`A file changed while VAULT was reading it: ${err.message}.` };
  return { kind: 'error', text: t`Something went wrong: ${err?.message || err}` };
}

// ---------- progress ----------

// The seal is drawn while encrypting ('seal') and its rings turn back while
// decrypting ('open'). salt: known up front for a .vault file; when encrypting,
// format.js reports the one it drew with the key phase.
function makeProgress(verb, name, salt = null) {
  const kind = verb === 'Encrypting' ? 'seal' : 'open';
  let started = 0;
  let painted = 0;
  let slowNote = 0;
  const phase = (p, detail) => {
    const kdf = p === 'kdf';
    clearTimeout(slowNote);
    if (detail?.salt) {
      salt = detail.salt;
      state.salt = salt;
      setPlate(null, salt);
    }
    if (kdf) {
      ui.bar.dataset.kdf = '';
      setFill(0);
      setPct(0);
      if (salt) seal.start(salt, kind);
      ui.workPhase.textContent =
        verb === 'Encrypting' ? t('Deriving a key from your password…') : t('Checking the password…');
      ui.workStats.textContent = '';
      ui.progress.removeAttribute('aria-valuenow');
      ui.progress.removeAttribute('aria-valuetext');
      document.title = t`${t(verb)} ${name} · VAULT`;
      // Only worth reading if the phase lasts long enough to read it.
      slowNote = setTimeout(() => {
        if (state.view === 'work' && 'kdf' in ui.bar.dataset)
          ui.workStats.textContent = t('This takes a moment on purpose: it makes guessing passwords slow.');
      }, 500);
    } else {
      delete ui.bar.dataset.kdf;
      started = performance.now();
      if (salt) seal.run(salt, kind);
      ui.workPhase.textContent = t`${t(verb)}…`;
      ui.workStats.textContent = '';
      update(0, 1, true);
    }
  };
  const update = (done, total, force = false) => {
    const now = performance.now();
    if (!force && now - painted < 100 && done < total) return;
    painted = now;
    const pct = total ? Math.min(100, (done / total) * 100) : 100;
    const rounded = Math.floor(pct);
    setFill(pct);
    seal.progress(pct / 100);
    ui.progress.setAttribute('aria-valuenow', String(rounded));
    ui.progress.setAttribute('aria-valuetext', `${rounded}%`);
    setPct(rounded);
    // The tab says how far it got, for people who switch away (audit F8).
    document.title = t`${rounded}% · ${t(verb)} ${name}`;
    const secs = (now - started) / 1000;
    if (secs > 0.5 && done > 0 && done < total) {
      const rate = done / secs;
      ui.workStats.textContent = t`${formatBytes(done)} of ${formatBytes(total)} · ${formatBytes(rate)}/s · ${formatDuration((total - done) / rate)} left`;
    } else if (done >= total) {
      ui.workStats.textContent = t`${formatBytes(total)} · finishing…`;
    }
  };
  return { phase, update };
}

// ---------- selection ----------

function outName() {
  const { files, dirs } = state.selection;
  if (ui.hideName.checked) return ui.hideNameExample.textContent;
  const single = files.length === 1 && !dirs.length;
  return `${safeFileName(single ? files[0].file.name : archiveName(state.selection))}.vault`;
}

function renderBar() {
  const { files, dirs } = state.selection;
  if (state.mode === 'decrypt') {
    const many = state.queue.length > 1;
    setBar({
      state: 'sealed',
      name: many ? t`${state.queue.length} VAULT files` : files[0].file.name,
      meta: many ? t`${formatBytes(sizeOf(files))} · VAULT files` : t`${formatBytes(sizeOf(files))} · a VAULT file`,
    });
    return;
  }
  const single = files.length === 1 && !dirs.length;
  const parts = [formatBytes(sizeOf(files))];
  if (!single) parts.unshift(plural(files.length, 'file'));
  setBar({
    state: 'open',
    name: single ? files[0].file.name : archiveName(state.selection).replace(/\.zip$/, ''),
    meta: parts.join(' · '),
  });
}

function renderFileList() {
  const { files, dirs } = state.selection;
  const single = files.length === 1 && !dirs.length;
  ui.fileList.hidden = single;
  // Short lists are open from the start; each row can be removed (audit F6).
  ui.fileList.open = !single && files.length + dirs.length <= 8;
  ui.fileListSummary.textContent = ui.fileList.open ? t('Hide files') : t('Show files');
  ui.fileListItems.replaceChildren(
    ...files.slice(0, MAX_LISTED_FILES).map((f, index) => {
      const li = document.createElement('li');
      const name = document.createElement('span');
      const size = document.createElement('span');
      const remove = document.createElement('button');
      name.className = 'file-path';
      size.className = 'file-size';
      name.textContent = f.path;
      size.textContent = formatBytes(f.file.size);
      remove.type = 'button';
      remove.className = 'icon-btn';
      remove.setAttribute('aria-label', t`Remove ${f.path}`);
      remove.title = t('Remove');
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
      svg.setAttribute('class', 'icon');
      svg.setAttribute('aria-hidden', 'true');
      use.setAttribute('href', '#i-x');
      svg.append(use);
      remove.append(svg);
      remove.addEventListener('click', () => removeFile(index));
      li.append(name, size, remove);
      return li;
    }),
  );
  if (files.length > MAX_LISTED_FILES) {
    const li = document.createElement('li');
    li.textContent = t`and ${files.length - MAX_LISTED_FILES} more`;
    ui.fileListItems.append(li);
  }
  for (const dir of dirs.slice(0, MAX_LISTED_FILES)) {
    const li = document.createElement('li');
    const name = document.createElement('span');
    const kind = document.createElement('span');
    name.className = 'file-path';
    kind.className = 'file-size';
    name.textContent = `${dir}/`;
    kind.textContent = t('empty folder');
    li.append(name, kind);
    ui.fileListItems.append(li);
  }
}

function renderVaultInfo() {
  const el = ui.vaultInfo;
  el.hidden = state.mode !== 'decrypt';
  if (el.hidden) return;
  if (state.infoError) {
    el.textContent = explain(state.infoError).text;
    el.className = 'vault-info help error';
    return;
  }
  el.className = 'vault-info';
  if (state.queue.length > 1) {
    const legacy = state.queue.some((q) => q.info.version < 3);
    el.textContent =
      t`${state.queue.length} VAULT files. Enter their password to open them one after another; each one is saved on its own.` +
      (legacy ? t(' Some were made with VAULT 1.x; encrypt them again afterwards to upgrade them.') : '');
    return;
  }
  const { version, legacy } = state.info;
  if (version === 3) {
    el.textContent = t(
      'A VAULT file. Enter its password to open it. Its original name and size stay hidden until then.',
    );
  } else {
    el.textContent =
      t`Encrypted with VAULT 1.x (format ${version}) · original name ${legacy.name} · ${formatBytes(legacy.size)}. ` +
      (version === 1
        ? t('This early format is less resistant to tampering. After opening it, encrypt it again to upgrade it.')
        : t('After opening it, you can encrypt it again to upgrade to the current, stronger format.'));
  }
}

// The app knows which mode applies; a quiet link covers the rare other case (audit F4).
function renderSwitch() {
  const many = state.selection.files.length > 1;
  ui.switchMode.hidden = state.auto !== 'decrypt';
  ui.switchMode.textContent =
    state.mode === 'decrypt'
      ? many
        ? t('Encrypt these files into one instead')
        : t('Encrypt this file again instead')
      : many
        ? t('Decrypt them instead')
        : t('Decrypt it instead');
}

// Also names each file to password managers, which otherwise see every file as
// the same account and offer to overwrite one with the next (audit F13).
function renderSaveAs() {
  const out = outName();
  ui.saveAs.textContent = t`saves ${out}`;
  ui.encForm.elements.username.value = out;
  ui.decForm.elements.username.value = state.queue[0]?.file.name ?? 'VAULT file';
}

function renderJob() {
  const many = state.queue.length > 1;
  setTitle(state.mode === 'decrypt' ? (many ? t`Decrypt ${state.queue.length} files` : t('Decrypt')) : t('Encrypt'));
  renderBar();
  ui.decGo.disabled = Boolean(state.infoError);
  setButtonLabel(ui.encGo, encryptLabel());
  setButtonLabel(ui.decGo, many ? t`Decrypt ${state.queue.length} files` : t('Decrypt'));
  renderVaultInfo();
  renderSwitch();
  renderSaveAs();
  renderSeal();
}

function setMode(mode) {
  state.mode = mode;
  state.proceed = null;
  state.session = null;
  ui.app.dataset.mode = mode;
  ui.encForm.hidden = mode !== 'encrypt';
  ui.decForm.hidden = mode !== 'decrypt';
  setGoQuiet(false);
  ui.hideNameExample.textContent = neutralName();
  renderJob();
  setMessage(null);
}

function releaseResults() {
  for (const r of state.results) r.release();
  state.results = [];
}

// Looks inside each file: a .vault file is recognised by its bytes, whatever its name.
async function classify() {
  const { files, dirs } = state.selection;
  state.info = null;
  state.infoError = null;
  state.queue = [];
  if (dirs.length || !files.length) return 'encrypt';
  if (files.length === 1) {
    try {
      state.info = await inspect(files[0].file);
      state.queue = [{ file: files[0].file, info: state.info }];
      return 'decrypt';
    } catch (err) {
      if (err?.name !== 'VaultError') throw err;
      if (err.code === E.NOT_VAULT) return 'encrypt';
      state.infoError = err;
      state.queue = [{ file: files[0].file, info: null }];
      return 'decrypt';
    }
  }
  if (files.length > MAX_VAULT_BATCH) return 'encrypt';
  const infos = await Promise.all(files.map((f) => inspect(f.file).catch(() => null)));
  if (!infos.every(Boolean)) return 'encrypt';
  state.queue = files.map((f, i) => ({ file: f.file, info: infos[i] }));
  state.info = infos[0];
  return 'decrypt';
}

// Ordinary files dropped or pasted onto ordinary files join them; anything
// involving .vault files starts again (audit F6).
const mergeable = () => state.view === 'job' && state.auto === 'encrypt' && state.mode === 'encrypt';

async function allVaults(selection) {
  const { files, dirs } = selection;
  if (dirs.length || !files.length || files.length > MAX_VAULT_BATCH) return false;
  const infos = await Promise.all(files.map((f) => inspect(f.file).then(Boolean, () => false)));
  return infos.every(Boolean);
}

async function add(incoming) {
  if (!mergeable() || !(incoming.files.length || incoming.dirs.length)) return select(incoming);
  if (await allVaults(incoming)) {
    await select(incoming);
    if (state.mode === 'decrypt') {
      const text = t('Started again with what you dropped: .vault files are decrypted on their own.');
      setMessage('info', text);
      announce(text);
    }
    return;
  }
  // The same file dropped twice is listed once.
  const key = (f) => `${f.path}\u0000${f.file.size}\u0000${f.file.lastModified}`;
  const have = new Set(state.selection.files.map(key));
  const files = [...state.selection.files, ...incoming.files.filter((f) => !have.has(key(f)))];
  const dirs = [...new Set([...state.selection.dirs, ...incoming.dirs])];
  const before = state.selection.files.length;
  await select({ files, dirs }, { keepFocus: true });
  announce(t`Added ${plural(files.length - before)}. ${plural(files.length)} selected.`);
}

function removeFile(index) {
  const files = state.selection.files.filter((_, i) => i !== index);
  if (!files.length && !state.selection.dirs.length) return reset();
  return select({ files, dirs: state.selection.dirs }, { keepFocus: true }).then(() => {
    // Keep the keyboard where it was: the next row's button, or the list.
    const buttons = ui.fileListItems.querySelectorAll('button');
    (buttons[Math.min(index, buttons.length - 1)] ?? (ui.fileList.hidden ? ui.encPwd : ui.fileListSummary)).focus();
  });
}

async function select(selection, { keepFocus = false } = {}) {
  if (state.view === 'work') {
    announce(t('Wait for the current file to finish, or cancel it first.'));
    return;
  }
  ui.pickError.hidden = true;
  if (!selection.files.length && !selection.dirs.length) {
    if (state.view !== 'pick') reset();
    ui.pickError.textContent = t('That folder is empty. There is nothing to encrypt.');
    ui.pickError.hidden = false;
    return;
  }
  releaseResults();
  state.selection = dedupePaths(selection);
  state.decrypted = [];
  try {
    state.auto = await classify();
  } catch {
    const name = state.selection.files[0].file.name;
    if (state.view !== 'pick') reset();
    ui.pickError.textContent = t`Couldn’t read “${name}”. To add a folder, drop it or use Choose a folder.`;
    ui.pickError.hidden = false;
    state.selection = null;
    return;
  }
  renderFileList();
  setMode(state.auto);
  show('job');
  if (keepFocus) return;
  const name = ui.selName.textContent;
  announce(
    state.mode === 'decrypt'
      ? state.queue.length > 1
        ? t`${name} selected. Enter the password to decrypt them.`
        : t`${name} selected. Enter the password to decrypt it.`
      : t`${name} selected. Choose a password to encrypt it.`,
  );
  (state.mode === 'decrypt' ? ui.decPwd : ui.encPwd).focus();
}

function clearSecrets() {
  ui.encPwd.value = '';
  ui.encPwd2.value = '';
  ui.decPwd.value = '';
  state.generated = null;
  state.saved = false;
  state.session = null;
  setShown(ui.encShow, [ui.encPwd, ui.encPwd2], false);
  setShown(ui.decShow, [ui.decPwd], false);
  updateEncryptFields();
}

function reset() {
  clearSecrets();
  releaseResults();
  state.selection = null;
  state.info = null;
  state.infoError = null;
  state.queue = [];
  state.decrypted = [];
  state.proceed = null;
  ui.hideName.checked = false;
  ui.pickError.hidden = true;
  setMessage(null);
  setBar({ state: 'empty' });
  setTitle('');
  seal.blank();
  setPlate(null);
  show('pick');
  ui.pickFilesBtn.focus();
}

// ---------- password fields ----------

function setShown(btn, inputs, shown) {
  for (const i of inputs) i.type = shown ? 'text' : 'password';
  btn.setAttribute('aria-pressed', String(shown));
  btn.setAttribute('aria-label', shown ? t('Hide password') : t('Show password'));
  btn.title = btn.getAttribute('aria-label');
  setIcon(btn.querySelector('svg'), shown ? 'i-eye-off' : 'i-eye');
}

function updateStrength() {
  const pw = ui.encPwd.value;
  // A passphrase VAULT generated is rated by the generator's entropy.
  const e = pw && pw === state.generated ? rate(passphraseBits()) : estimate(pw, state.dicts);
  if (!e) {
    ui.meter.dataset.empty = '';
    ui.strengthText.textContent = '';
    return;
  }
  delete ui.meter.dataset.empty;
  ui.meter.dataset.score = String(e.score);
  const label = document.createElement('b');
  label.textContent = t(e.label);
  ui.strengthText.replaceChildren(label, ` · ${meterPhrase(e.crackSeconds)}`);
}

function updateConfirm(final = false) {
  const pw = ui.encPwd.value;
  const confirm = ui.encPwd2.value;
  const mismatch = confirm && confirm !== pw && (final || confirm.length >= pw.length);
  ui.encPwd2.setAttribute('aria-invalid', String(Boolean(mismatch) || (final && !confirm)));
  if (mismatch) {
    ui.confirmHelp.textContent = t('The passwords don’t match.');
    ui.confirmHelp.className = 'help reserve error';
  } else if (confirm && confirm === pw) {
    ui.confirmHelp.textContent = t('The passwords match.');
    ui.confirmHelp.className = 'help reserve ok';
  } else if (final && !confirm) {
    ui.confirmHelp.textContent = t('Type the password again to confirm it.');
    ui.confirmHelp.className = 'help reserve error';
  } else {
    ui.confirmHelp.textContent = '';
    ui.confirmHelp.className = 'help reserve';
  }
}

function updateEncryptFields() {
  if (state.generated && ui.encPwd.value !== state.generated) {
    state.generated = null;
    state.saved = false;
  }
  ui.generated.hidden = !state.generated;
  ui.genPhrase.textContent = state.generated ?? '';
  ui.confirmField.hidden = Boolean(state.generated);
  ui.encPwd.removeAttribute('aria-invalid');
  if (state.proceed === 'weak' || state.proceed === 'unsaved') {
    state.proceed = null;
    setMessage(null);
    setButtonLabel(ui.encGo, encryptLabel());
  }
  setGoQuiet(false);
  updateStrength();
  updateConfirm();
}

async function ensureDictionaries() {
  if (state.dicts) return state.dicts;
  try {
    state.dicts = await loadDictionaries();
    updateStrength();
  } catch (err) {
    console.warn('Password dictionaries failed to load:', err);
  }
  return state.dicts;
}

const isMac = /Mac|iPhone|iPad/.test(navigator.userAgentData?.platform ?? navigator.platform ?? '');

async function copyPassphrase() {
  const label = ui.copyBtn.querySelector('span');
  try {
    await navigator.clipboard.writeText(ui.encPwd.value);
    state.saved = true;
    label.textContent = t('Copied');
    announce(t('Passphrase copied to the clipboard.'));
  } catch {
    const range = document.createRange();
    range.selectNodeContents(ui.genPhrase);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    label.textContent = isMac ? t('Press ⌘C') : t('Press Ctrl+C');
  }
  setTimeout(() => {
    label.textContent = t('Copy');
  }, 2500);
}

async function generatePhrase() {
  const phrase = await generatePassphrase();
  ui.encPwd.value = phrase;
  ui.encPwd2.value = '';
  state.generated = phrase;
  state.saved = false;
  // Shown once, whole, in the block below; the field keeps it masked.
  setShown(ui.encShow, [ui.encPwd, ui.encPwd2], false);
  updateEncryptFields();
  ui.encPwd.focus();
  announce(t('Passphrase generated and shown below the password field. Store it before you continue.'));
}

// ---------- running a job ----------

function begin(mode) {
  ui.app.dataset.mode = mode;
  setMessage(null);
  setPct(null);
  setFill(0);
  ui.workStats.textContent = '';
  ui.workPhase.textContent = t('Starting…');
  ui.cancelBtn.disabled = false;
  state.controller = new AbortController();
  setTitle(mode === 'encrypt' ? t('Encrypting') : t('Decrypting'));
  show('work');
  ui.cancelBtn.focus();
}

// Back to the form, with the file and its seal showing the selection again.
function backToJob() {
  show('job');
  renderJob();
}

// After a multi-file decrypt stops part-way, only the files still to do stay selected.
function keepRemaining() {
  const left = new Set(state.queue.map((q) => q.file));
  state.selection = {
    files: state.selection.files.filter((f) => left.has(f.file)),
    dirs: [],
  };
  state.info = state.queue[0]?.info ?? null;
  state.decrypted = [];
  releaseResults();
  renderFileList();
}

function fail(err, context) {
  if (err?.name !== 'VaultError' && err?.name !== 'AbortError') console.error(err);
  state.sink = null;
  let { kind, text } = explain(err, context);
  const done = state.decrypted.length;
  if (state.mode === 'decrypt' && done) {
    const total = done + state.queue.length;
    const next = state.queue[0]?.file.name;
    text =
      err?.code === E.WRONG_PASSWORD
        ? t`${done} of ${total} files decrypted and saved. “${next}” needs a different password.`
        : t`${done} of ${total} files decrypted and saved. ${text}`;
    keepRemaining();
  }
  backToJob();
  setMessage(kind, text);
  announce(text);
  if (err?.code === E.WRONG_PASSWORD) {
    seal.deny();
    // Keep it: the person is still here, and needs it to find the typo (audit F10).
    ui.decPwd.focus();
    ui.decPwd.select();
  } else if (state.mode === 'encrypt') ui.encGo.focus();
  else ui.decGo.focus();
}

// A download is handed to the browser; VAULT can't know what it did with it (audit F9).
const savedWhere = (mode) => (mode === 'fs' ? t('Saved where you chose') : t('Sent to your browser’s downloads'));

// notes: short sentences, one line each on a laptop.
function finish({ title, bar, size, where, notes = [], seal: showSeal }) {
  state.sink = null;
  state.controller = null;
  clearSecrets();
  setTitle(title);
  setBar(bar);
  showSeal();
  ui.doneMeta.textContent = where;
  ui.downloadAgain.hidden = !state.results.length;
  ui.downloadAgain.textContent = state.results.length > 1 ? t('Download them again') : t('Download again');
  ui.doneDetail.replaceChildren(
    ...notes.map((text) => {
      const p = document.createElement('p');
      p.textContent = text;
      return p;
    }),
  );
  show('done');
  ui.stateTitle.focus();
  announce(`${title}: ${bar.name}, ${formatBytes(size)}. ${where}. ${notes.join(' ')}`);
}

async function needsMemoryConfirm(bytes, run) {
  if (state.proceed === 'memory' || bytes <= MEMORY_WARN_BYTES || (await preferredMode()) !== 'blob') return false;
  state.proceed = 'memory';
  setMessage(
    'warn',
    t`This browser can’t save directly to disk here, so VAULT has to hold the whole result (${formatBytes(bytes)}) in memory. That may fail or slow the device down.`,
    { label: t('Continue anyway'), run },
  );
  return true;
}

function buildEncryptJob() {
  const { files, dirs } = state.selection;
  if (files.length === 1 && !dirs.length) {
    const { file } = files[0];
    return {
      meta: { name: file.name, type: 'file', mtime: file.lastModified },
      size: file.size,
      source: () => fileSource(file),
    };
  }
  const plan = planZip([
    ...files.map((f) => ({ path: f.path, size: f.file.size, lastModified: f.file.lastModified, file: f.file })),
    ...dirs.map((path) => ({ path, dir: true })),
  ]);
  return {
    meta: { name: archiveName(state.selection), type: 'zip', count: files.length },
    size: plan.size,
    source: () => zipStream(plan, (e) => fileSource(e.file)),
  };
}

async function startEncrypt() {
  const password = ui.encPwd.value;
  if (!password) {
    ui.encPwd.setAttribute('aria-invalid', 'true');
    setMessage('error', t('Enter a password, or generate a passphrase.'));
    ui.encPwd.focus();
    return;
  }
  if (!state.generated && ui.encPwd2.value !== password) {
    updateConfirm(true);
    ui.encPwd2.focus();
    announce(ui.confirmHelp.textContent);
    return;
  }
  // A generated passphrase skips the confirmation field, so ask once whether it
  // was stored: VAULT forgets it the moment the run ends (audit F1).
  if (state.generated && !state.saved && state.proceed !== 'unsaved') {
    state.proceed = 'unsaved';
    setMessage(
      'warn',
      t(
        'Have you saved this passphrase? VAULT forgets it as soon as the file is encrypted, and nobody can recover it.',
      ),
      { label: t('Copy passphrase'), run: copyPassphrase },
    );
    setButtonLabel(ui.encGo, t('I saved it. Encrypt'));
    announce(ui.messageText.textContent);
    return;
  }
  const strength = estimate(password, await ensureDictionaries());
  if (strength.weak && state.proceed !== 'weak') {
    state.proceed = 'weak';
    // Right under the meter it is about, with the safe choice as the big button (audit F5).
    setMessage(
      'warn',
      t`This password is ${t(strength.label).toLowerCase()}. ${attackerSentence(strength.crackSeconds)} Use a longer one or generate a passphrase, or encrypt anyway.`,
      { label: t('Use a generated passphrase'), run: generatePhrase, primary: true },
      ui.meter,
    );
    setButtonLabel(ui.encGo, t('Encrypt anyway'));
    setGoQuiet(true);
    announce(ui.messageText.textContent);
    return;
  }

  let job;
  try {
    job = buildEncryptJob();
  } catch (err) {
    setMessage('error', explain(err).text);
    return;
  }
  const name = outName();
  const outSize = encryptedSize({ meta: job.meta, size: job.size });
  if (await needsMemoryConfirm(outSize, startEncrypt)) return;
  state.proceed = null;
  setButtonLabel(ui.encGo, encryptLabel());
  setGoQuiet(false);

  begin('encrypt');
  const barName = ui.selName.title;
  setBar({ state: 'sealing', name: barName, meta: ui.selMeta.textContent });
  state.salt = null;
  const { signal } = state.controller;
  const progress = makeProgress('Encrypting', barName);
  try {
    state.sink = await openSink({ name, size: outSize });
    const out = encrypt({
      password,
      meta: job.meta,
      size: job.size,
      source: job.source(),
      signal,
      onPhase: progress.phase,
      onProgress: progress.update,
    });
    for await (const bytes of out) {
      signal.throwIfAborted();
      await state.sink.write(bytes);
    }
    signal.throwIfAborted();
    await state.sink.close();
    const { mode } = state.sink;
    if (mode === 'blob') state.results.push(state.sink);
    const many = job.meta.type === 'zip';
    finish({
      title: t('Encrypted'),
      bar: { state: 'sealed', name: state.sink.name, meta: formatBytes(outSize) },
      seal: () => seal.sealed(state.salt, { stamp: true }),
      size: outSize,
      where: savedWhere(mode),
      notes: [
        many
          ? t('Your original files are unchanged. Delete them yourself if you only want to keep the encrypted copy.')
          : t('Your original file is unchanged. Delete it yourself if you only want to keep the encrypted copy.'),
        t('Without the password, nobody can open it, not even you.'),
      ],
    });
  } catch (err) {
    await state.sink?.abort();
    if (err?.name === 'SecurityError' || err?.name === 'NotAllowedError') {
      state.sink = null;
      backToJob();
      setMessage('info', t('Your browser needs one more click before it can show the save dialog.'), {
        label: t('Choose where to save'),
        run: startEncrypt,
      });
      return;
    }
    fail(err, 'stream');
  }
}

async function startDecrypt() {
  const password = ui.decPwd.value;
  if (!password) {
    setMessage('error', t('Enter the password this file was encrypted with.'));
    ui.decPwd.focus();
    return;
  }
  state.decrypted = [];
  begin('decrypt');
  await unlockNext(password);
}

// Decrypts the .vault files in the queue one after another with one password.
async function unlockNext(password) {
  const { file, info } = state.queue[0];
  const total = state.decrypted.length + state.queue.length;
  state.info = info;
  setTitle(total > 1 ? t`Decrypting ${state.decrypted.length + 1} of ${total}` : t('Decrypting'));
  setBar({ state: 'sealed', name: file.name, meta: t`${formatBytes(file.size)} · a VAULT file` });
  setPlate(info);
  const progress = makeProgress('Decrypting', file.name, info.salt);
  try {
    state.session = await unlock(file, password, { info, onPhase: progress.phase });
  } catch (err) {
    fail(err, 'unlock');
    return;
  }
  await saveDecrypted(progress);
}

async function saveDecrypted(progress) {
  const { session } = state;
  if (!session) return;
  const name = safeFileName(session.meta.name);
  if (await needsMemoryConfirm(session.meta.size, () => saveDecrypted())) {
    backToJob();
    return;
  }
  state.proceed = null;
  if (state.view !== 'work') begin('decrypt');
  const total = state.decrypted.length + state.queue.length;
  if (total > 1) setTitle(t`Decrypting ${state.decrypted.length + 1} of ${total}`);
  // The original name is the first thing VAULT decrypts: show it while the rest follows.
  setBar({ state: 'opening', name, meta: formatBytes(session.meta.size) });
  const run = progress ?? makeProgress('Decrypting', name, state.info.salt);
  const { signal } = state.controller;
  try {
    signal.throwIfAborted();
    state.sink = await openSink({ name, size: session.meta.size });
    run.phase('decrypt');
    for await (const plain of session.chunks({ signal, onProgress: run.update })) {
      signal.throwIfAborted();
      await state.sink.write(plain);
    }
    signal.throwIfAborted();
    await state.sink.close();
    const sink = state.sink;
    state.sink = null;
    if (sink.mode === 'blob') state.results.push(sink);
    state.decrypted.push({
      name: sink.name,
      size: session.meta.size,
      zip: session.meta.type === 'zip' ? (session.meta.count ?? 'several') : 0,
      legacy: session.warnings.length > 0,
      mode: sink.mode,
    });
    state.session = null;
    state.queue.shift();
    if (state.queue.length) await unlockNext(ui.decPwd.value);
    else finishDecrypt();
  } catch (err) {
    await state.sink?.abort();
    if (err?.name === 'SecurityError' || err?.name === 'NotAllowedError') {
      state.sink = null;
      backToJob();
      setMessage(
        'info',
        t`Password correct. Your browser needs one more click to show the save dialog for “${name}”.`,
        {
          label: t`Save ${name}`,
          run: () => saveDecrypted(),
        },
      );
      return;
    }
    if (err?.name === 'AbortError') state.session = null;
    fail(err, 'stream');
  }
}

function finishDecrypt() {
  const items = state.decrypted;
  const size = items.reduce((n, i) => n + i.size, 0);
  const notes = [];
  for (const i of items)
    if (i.zip)
      notes.push(
        items.length > 1
          ? t`${i.name} is a ZIP archive with ${i.zip} files. Open it to extract them.`
          : t`A ZIP archive with ${i.zip} files. Open it to extract them.`,
      );
  if (items.some((i) => i.legacy)) notes.push(t('Made with an older VAULT format. Encrypt it again to upgrade it.'));
  if (items.length > 1) notes.unshift(t`Saved ${items.map((i) => i.name).join(', ')}.`);
  const one = items.length === 1;
  finish({
    title: t('Decrypted'),
    bar: {
      state: 'opened',
      name: one ? items[0].name : plural(items.length, 'file'),
      meta: formatBytes(size),
    },
    seal: () => seal.broken(state.info.salt),
    size,
    where: savedWhere(items.at(-1).mode),
    notes,
  });
}

// ---------- wiring ----------

function wire() {
  // Drag and drop anywhere on the page. Files dropped outside the tray must
  // never fall through to the browser, which would open them and leave VAULT.
  let depth = 0;
  const hasFiles = (e) => [...(e.dataTransfer?.types ?? [])].includes('Files');
  window.addEventListener('dragenter', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth++;
    if (state.view !== 'work') {
      ui.dropText.textContent =
        state.view === 'job' ? (mergeable() ? t('Drop to add') : t('Drop to replace')) : t('Drop to choose');
      ui.dropOverlay.hidden = false;
      document.body.classList.add('dragging');
    }
  });
  window.addEventListener('dragover', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = state.view === 'work' ? 'none' : 'copy';
  });
  const endDrag = () => {
    depth = 0;
    ui.dropOverlay.hidden = true;
    document.body.classList.remove('dragging');
  };
  window.addEventListener('dragleave', (e) => {
    if (!hasFiles(e)) return;
    depth = Math.max(0, depth - 1);
    if (!depth) endDrag();
  });
  window.addEventListener('drop', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    endDrag();
    if (state.view === 'work') {
      announce(t('Wait for the current file to finish, or cancel it first.'));
      return;
    }
    fromDataTransfer(e.dataTransfer).then(add, (err) => {
      if (state.view !== 'pick') reset();
      ui.pickError.textContent = t`Couldn’t read what was dropped: ${err.message}`;
      ui.pickError.hidden = false;
    });
  });

  ui.pickFilesBtn.addEventListener('click', () => ui.pickFiles.click());
  ui.pickFolderBtn.addEventListener('click', () => ui.pickFolder.click());
  for (const input of [ui.pickFiles, ui.pickFolder]) {
    input.addEventListener('change', () => {
      const selection = fromFileList(input.files);
      input.value = '';
      // An empty folder picked with the button arrives as no files at all.
      if (selection.files.length || input === ui.pickFolder) select(selection);
    });
  }

  ui.fileList.addEventListener('toggle', () => {
    ui.fileListSummary.textContent = ui.fileList.open ? t('Hide files') : t('Show files');
  });

  ui.clearBtn.addEventListener('click', reset);
  ui.againBtn.addEventListener('click', reset);
  ui.downloadAgain.addEventListener('click', () => {
    for (const r of state.results) r.again();
  });
  ui.switchMode.addEventListener('click', () => {
    setMode(state.mode === 'decrypt' ? 'encrypt' : 'decrypt');
    (state.mode === 'decrypt' ? ui.decPwd : ui.encPwd).focus();
  });
  ui.hideName.addEventListener('change', renderSaveAs);

  // Caps Lock, while a password field has focus (audit F10).
  for (const [input, hint] of [
    [ui.encPwd, ui.encCaps],
    [ui.encPwd2, ui.encCaps],
    [ui.decPwd, ui.decCaps],
  ]) {
    const check = (e) => {
      hint.hidden = !e.getModifierState?.('CapsLock');
    };
    input.addEventListener('keydown', check);
    input.addEventListener('keyup', check);
    input.addEventListener('blur', () => {
      hint.hidden = true;
    });
  }

  ui.encPwd.addEventListener('focus', ensureDictionaries, { once: true });
  ui.encPwd.addEventListener('input', updateEncryptFields);
  // Tab goes from Password to Confirm; Shift+Tab from Confirm still reaches the
  // generate and show buttons in between.
  ui.encPwd.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey || ui.confirmField.hidden) return;
    e.preventDefault();
    ui.encPwd2.focus();
  });
  ui.encPwd2.addEventListener('input', () => updateConfirm());
  ui.encPwd2.addEventListener('blur', () => ui.encPwd2.value && updateConfirm(true));
  ui.encShow.addEventListener('click', () =>
    setShown(ui.encShow, [ui.encPwd, ui.encPwd2], ui.encShow.getAttribute('aria-pressed') !== 'true'),
  );
  ui.decShow.addEventListener('click', () =>
    setShown(ui.decShow, [ui.decPwd], ui.decShow.getAttribute('aria-pressed') !== 'true'),
  );
  ui.decPwd.addEventListener('input', () => {
    if (!ui.message.hidden && state.resume === null) setMessage(null);
  });

  ui.genBtn.addEventListener('click', generatePhrase);
  ui.genLink.addEventListener('click', generatePhrase);

  ui.copyBtn.addEventListener('click', copyPassphrase);
  // Copying by hand counts as storing it too.
  for (const el of [ui.encPwd, ui.genPhrase]) {
    el.addEventListener('copy', () => {
      if (state.generated) state.saved = true;
    });
  }

  ui.encForm.addEventListener('submit', (e) => {
    e.preventDefault();
    startEncrypt();
  });
  ui.decForm.addEventListener('submit', (e) => {
    e.preventDefault();
    if (state.session) saveDecrypted();
    else startDecrypt();
  });
  ui.messageAction.addEventListener('click', () => state.resume?.());

  ui.cancelBtn.addEventListener('click', () => {
    ui.cancelBtn.disabled = true;
    ui.workPhase.textContent = t('Cancelling…');
    state.controller?.abort(new DOMException('Cancelled', 'AbortError'));
    state.sink?.abort();
  });

  // A copied file pasted anywhere is a selection; text pastes stay text (audit F12).
  document.addEventListener('paste', (e) => {
    const files = e.clipboardData?.files;
    if (!files?.length) return;
    e.preventDefault();
    if (state.view === 'work') announce(t('Wait for the current file to finish, or cancel it first.'));
    else add(fromFileList(files));
  });
  // Escape leaves a job nobody has typed into yet; during a run it reaches
  // Cancel without cancelling by itself.
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (state.view === 'work') ui.cancelBtn.focus();
    else if (state.view === 'job' && !ui.encPwd.value && !ui.encPwd2.value && !ui.decPwd.value) reset();
  });

  window.addEventListener('beforeunload', (e) => {
    if (state.view === 'work') e.preventDefault();
  });
}

function boot() {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    ui.main.dataset.view = 'insecure';
    ui.insecure.hidden = false;
    ui.app.hidden = true;
    ui.how.hidden = true;
    return;
  }
  wire();
  registerServiceWorker();
  sweepLegacyStaging();
  drawBand(ui.band);
  setBar({ state: 'empty' });
  seal.blank();
  show('pick');
  document.documentElement.dataset.ready = 'true';
}

boot();
