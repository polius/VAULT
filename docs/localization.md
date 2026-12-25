# Interface localization

VAULT supports English and German. The initial language follows the browser's
language when it is German, and otherwise defaults to English. The language
selector on the start screen saves the choice in local storage. It is disabled
while a file is selected or a job is running, so changing language cannot
interrupt a file operation.

## Editing translations

- German messages live in `src/js/locales/de.js`. English source text is the
  key and the German translation is the value.
- Mark static text in `src/index.html` with `data-i18n`. For attributes use
  `data-i18n-title`, `data-i18n-aria-label` or `data-i18n-content` with the
  original English text as the value.
- In JavaScript use `t('English text')` or a tagged template such as
  ``t`Remove ${path}```. The corresponding dictionary key is
  `Remove {0}`. Keep all numbered placeholders in the translation.
- Keep filenames, passwords and other user data as values, never as
  translation keys. Messages are inserted as text.
- Password strength estimates and the passphrase word list remain unchanged.
  Only their interface messages are localized.

Run `node --test test/i18n.test.mjs` to check translations and placeholders.
Run `npm test` for the full suite. No build step is required.
