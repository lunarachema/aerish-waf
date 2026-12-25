'use strict';
// Writes a list of addresses in the form both engines read:
//   geo $name { default 0; 203.0.113.0/24 1; }
const fs = require('fs');
const path = require('path');
const { normalizeIpOrCidr } = require('./net');

function writeGeoMap(file, name, addresses, comment) {
  const lines = [...new Set(addresses.map(normalizeIpOrCidr).filter(Boolean))].map((a) => '    ' + a + ' 1;');
  const text = ['# ' + comment + '. Written by the Console; changes made here are lost.', 'geo $' + name + ' {', '    default 0;', ...lines, '}', ''].join('\n');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text); fs.renameSync(tmp, file);
}
module.exports = { writeGeoMap };
