import { de } from './locales/de.js';

const KEY = 'vault-language';
const supported = ['en', 'de'];
let locale = 'en';

export function getLocale() {
  return locale;
}

// Use the English source as the fallback. Values are inserted as text only.
export function t(source, ...values) {
  const key =
    typeof source === 'string'
      ? source
      : source.reduce((key, part, index) => key + (index ? `{${index - 1}}` : '') + part, '');
  const message = (locale === 'de' && Object.hasOwn(de, key) ? de[key] : undefined) ?? key;
  return message.replace(/\{(\d+)\}/g, (match, index) => (index < values.length ? String(values[index]) : match));
}

export function setLocale(value) {
  locale = supported.includes(value) ? value : 'en';
}

export function initLocale() {
  let saved;
  try {
    saved = localStorage.getItem(KEY);
  } catch {}
  setLocale(supported.includes(saved) ? saved : navigator.language?.toLowerCase().startsWith('de') ? 'de' : 'en');
  const select = document.getElementById('language');
  const apply = () => {
    document.documentElement.lang = locale;
    for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
    for (const attr of ['title', 'aria-label', 'content']) {
      for (const el of document.querySelectorAll(`[data-i18n-${attr}]`)) {
        el.setAttribute(attr, t(el.getAttribute(`data-i18n-${attr}`)));
      }
    }
    select.value = locale;
    document.dispatchEvent(new Event('vault:languagechange'));
  };
  apply();
  select.addEventListener('change', () => {
    setLocale(select.value);
    try {
      localStorage.setItem(KEY, locale);
    } catch {}
    apply();
  });
}
