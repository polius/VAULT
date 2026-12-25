import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';
import { getLocale, setLocale, t } from '../src/js/i18n.js';
import { de } from '../src/js/locales/de.js';
import { attackerSentence, meterPhrase } from '../src/js/strength.js';

describe('UI languages', () => {
  it('falls back to English for unsupported languages and unknown messages', () => {
    setLocale('fr');
    assert.equal(getLocale(), 'en');
    assert.equal(t('Choose files'), 'Choose files');
    setLocale('de');
    assert.equal(t('Unknown message'), 'Unknown message');
    assert.equal(t('toString'), 'toString');
    setLocale('en');
  });

  it('translates messages and preserves interpolated filenames as plain text', () => {
    setLocale('de');
    const name = '<report>{0}.pdf';
    assert.equal(
      t`${name} selected. Choose a password to encrypt it.`,
      `${name} ausgewählt. Wähle ein Passwort zum Verschlüsseln.`,
    );
    assert.equal(t('Choose files'), 'Dateien auswählen');
    setLocale('en');
    assert.equal(t`${2} files`, '2 files');
  });

  it('provides the same placeholders in both languages', () => {
    const slots = (s) => [...s.matchAll(/\{\d+\}/g)].map((m) => m[0]).sort();
    for (const [source, translated] of Object.entries(de)) {
      assert.deepEqual(slots(translated), slots(source), source);
    }
  });

  it('has a German translation for every marked HTML string', async () => {
    const html = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
    const decode = (s) => s.replaceAll('&quot;', '"').replaceAll('&amp;', '&').replaceAll('&lt;', '<');
    for (const [, value] of html.matchAll(/data-i18n(?:-title|-aria-label|-content)?="([^"]*)"/g)) {
      assert.ok(Object.hasOwn(de, decode(value)), value);
    }
  });

  it('has a German translation for every literal message passed to t() in the app', async () => {
    const js = await readFile(new URL('../src/js/app.js', import.meta.url), 'utf8');
    const quoted = [...js.matchAll(/\bt\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*[,)]/gs)].map((m) => m[2]);
    const templates = [...js.matchAll(/\bt`([^`]*)`/g)].map((m) => {
      let slot = 0;
      return m[1].replace(/\$\{[^}]*\}/g, () => `{${slot++}}`);
    });
    for (const key of new Set([...quoted, ...templates])) assert.ok(Object.hasOwn(de, key), key);
  });

  it('localizes password estimates without changing the estimator', () => {
    setLocale('de');
    assert.equal(meterPhrase(0), 'sofort zu erraten');
    assert.match(attackerSentence(120), /Angreifer/);
    setLocale('en');
    assert.equal(meterPhrase(0), 'guessed instantly');
  });

  it('uses correct German forms for large crack times', () => {
    setLocale('de');
    const year = 365.25 * 86400;
    for (const [years, phrase] of [
      [1000, 'etwa 1.000 Jahren'],
      [2000, 'etwa 2.000 Jahren'],
      [1e6, 'etwa 1 Million Jahren'],
      [2e6, 'etwa 2 Millionen Jahren'],
      [1e9, 'etwa 1 Milliarde Jahren'],
      [2e9, 'etwa 2 Milliarden Jahren'],
    ]) {
      assert.equal(meterPhrase(years * year), `in ${phrase} zu erraten`);
      assert.equal(attackerSentence(years * year), `Ein gut ausgestatteter Angreifer könnte es in ${phrase} erraten.`);
    }
    setLocale('en');
  });
});
