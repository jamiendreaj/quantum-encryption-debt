// Node's built-in crypto. The algorithm sits in a string argument, which is
// the opposite problem from Python: easy for a text search, awkward for an AST
// walk that does not follow the literal.
const crypto = require('crypto');

function makeRsa() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

function makeEc() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function makeEd() {
  return crypto.generateKeyPairSync('ed25519');
}

function agree() {
  return crypto.createECDH('prime256v1');
}

function legacyHash(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}

function goodHash(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function token(payload, key) {
  // jsonwebtoken style
  return sign(payload, key, { algorithm: 'RS256' });
}

module.exports = { makeRsa, makeEc, makeEd, agree, legacyHash, goodHash, token };
