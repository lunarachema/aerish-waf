'use strict';
// fail(status, sentence, params, extra): an HttpError whose sentence can be translated.
// `sentence` is the key in i18n/id/*.json. When it has {placeholders} the answer also
// carries `key` and `params`, so the page can show t(key, params) instead of `error`.
const { HttpError } = require('./http');
const { fill } = require('./i18n');

function fail(status, sentence, params, extra) {
  return new HttpError(status, fill(sentence, params), { ...(params ? { key: sentence, params } : {}), ...extra });
}
module.exports = { fail };
