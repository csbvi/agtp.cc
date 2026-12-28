// AGTP 3.0: the published files, the reference implementation, the page and the frozen 2.1 publication.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import jsonld from 'jsonld';
import * as agtp from '../reference/agtp.mjs';
import {expand} from '../reference/scoring-cases.mjs';

const text = path => fs.readFileSync(path, 'utf8'), load = path => JSON.parse(text(path));
const {documents} = load('v3/vectors/did-documents.json'), example = name => load(`v3/examples/${name}.json`);
const signed = ['space', 'experience', 'experience-other', 'signal', 'signal-human', 'reply', 'withdrawal'];
const page = text('index.html');

test('the W3C eddsa-jcs-2022 vector verifies with the reference implementation', () => {
  const root = 'test-fixtures/w3c-eddsa-jcs-2022/', document = load(root + 'signedJCS.json'), key = document.proof.verificationMethod.split('#')[0];
  const {proof, ...unsecured} = document;
  assert.equal(agtp.jcs(unsecured).toString(), text(root + 'canonDocJCS.txt'));
  assert.equal(agtp.contentDigest(document), 'sha256:' + text(root + 'docHashJCS.txt').trim());
  assert(agtp.proofHolds(document, proof, agtp.publicKey(key.slice('did:key:'.length))));
  assert(!agtp.proofHolds({...document, name: 'Other'}, proof, agtp.publicKey(key.slice('did:key:'.length))));
  assert.throws(() => agtp.verifyDocument(document, {}), /does not belong/); // its issuer is a web address, not the key's DID
});

test('every signed example verifies, and changing any value breaks it', () => {
  function* leaves(value, path = []) { if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) yield* leaves(v, [...path, k]); else yield [path, value]; }
  for (const name of signed) {
    const document = example(name), {proof, ...content} = document;
    assert.match(agtp.verifyDocument(document, documents), /^sha256:/);
    for (const [path, value] of leaves(content)) {
      const changed = structuredClone(document), owner = path.slice(0, -1).reduce((o, k) => o[k], changed);
      owner[path.at(-1)] = typeof value === 'number' ? value + 1 : typeof value === 'boolean' ? !value : value + 'x';
      assert.throws(() => agtp.verifyDocument(changed, documents), `${name}: ${path.join('.')}`);
    }
  }
});

test('a second proof with an unknown cryptosuite changes neither the digest nor the result', () => {
  const document = example('signal'), two = {...document, proof: [document.proof, {...document.proof, cryptosuite: 'future-pq-suite'}]};
  assert.equal(agtp.verifyDocument(two, documents), agtp.contentDigest(document));
  assert.throws(() => agtp.verifyDocument({...document, proof: two.proof.slice(1)}, documents), /No eddsa-jcs-2022/);
});

test('decisions and receipts verify, are gapless, and refuse tampering', () => {
  const {space, log, items, signals} = load('v3/vectors/decisions.json'), options = {documents, space, log};
  items.forEach((item, i) => {
    const raw = Buffer.from(item.transparent, 'hex'), {decision, registered} = agtp.verifyDecision(raw, options);
    assert.deepEqual(decision, item.decision);
    assert.equal(decision.seq, i + 1);
    assert.equal(registered, item.registered);
    assert(agtp.decisionMatches(decision, signals[i]));
    assert(!agtp.decisionMatches(decision, {...signals[i], proof: {...signals[i].proof, created: '2020-01-01T00:00:00Z'}}), 'the signature is logged too');
    assert(agtp.mayRegister(decision, items[i - 1]?.decision, registered));
    assert.equal(decision.rules, agtp.contentDigest(example('space')));
  });
  const [one, two, three] = items.map(i => i.decision), clock = items[1].registered;
  assert(!agtp.mayRegister(two, two, clock), 'a second decision with the same seq');
  assert(!agtp.mayRegister(three, one, items[2].registered), 'a gap');
  assert(!agtp.mayRegister(two, one, clock + 3600), 'an old decision');
  assert(!agtp.mayRegister(two, one, clock - 60), 'a decision from the future');
  assert(!agtp.mayRegister({...two, decidedAt: '2026-12-20T09:59:00Z'}, one, clock), 'time going back');
  const raw = Buffer.from(items[3].transparent, 'hex');
  for (let i = 0; i < raw.length; i += 7) { const bad = Buffer.from(raw); bad[i] ^= 1; assert.throws(() => agtp.verifyDecision(bad, options), `byte ${i}`); }
  assert.throws(() => agtp.verifyDecision(raw, {...options, log: 'did:web:stranger.example'}), /not from the log/);
  assert.throws(() => agtp.verifyDecision(Buffer.from(items[3].statement, 'hex'), options), /No receipt/);
});

test('admission gives the documented reason for each refused signal, and none for the examples', () => {
  const space = example('space'), experiences = [example('experience'), example('experience-other')], earlier = example('signal');
  const known = new Map(['signal', 'signal-human'].map(example).map(d => [d.id, agtp.contentDigest(d)])), context = {experiences, earlier, known, documents};
  for (const name of ['signal', 'signal-human', 'withdrawal']) assert.equal(agtp.admissionReason(example(name), space, context), null, name);
  for (const {name, reason, document} of load('v3/vectors/invalid.json').filter(row => !['malformed', 'bad-proof'].includes(row.reason)))
    assert.equal(agtp.admissionReason(document, space, context), reason, name);
  assert.equal(agtp.admissionReason(example('signal'), space, {}), 'incomplete');
});

test('only the party that was judged can reply, and it can withdraw the reply', () => {
  const reply = example('reply'), disputed = example('signal'), by = issuer => ({...reply, issuer});
  assert(agtp.isReply(reply, disputed));
  assert(!agtp.isReply(reply, disputed, new Map([[reply.id, 'sha256:other']])), 'an id already used here');
  assert(agtp.isReply(by('did:webvh:QmScid:solver.example'), disputed));
  for (const issuer of ['did:web:rival.example', 'did:web:solver.example:users:x', 'did:web:sub.solver.example', 'did:web:solver.example.evil', 'did:webvh:QmScid:solver.example:users:x']) assert(!agtp.isReply(by(issuer), disputed), issuer);
  assert(!agtp.isReply(reply, example('signal-human')));
  const web = {...disputed, credentialSubject: {...disputed.credentialSubject, id: 'https://user@solver.example:8080/agent'}}, about = {...reply.credentialSubject, release: {digest: agtp.contentDigest(web)}};
  assert(agtp.isReply({...reply, credentialSubject: about}, web));
  assert(!agtp.isReply({...reply, issuer: 'did:web:solver.example:8080', credentialSubject: about}, web), 'that DID is a path on the host, not a port');
  const s = reply.credentialSubject, withdrawn = {...reply, id: 'urn:x:reply-withdrawal', credentialSubject: {id: s.id, space: s.space, relation: 'self', release: s.release, judgments: [], supersedes: {id: reply.id, digest: agtp.contentDigest(reply)}}};
  assert.equal(agtp.admissionReason(withdrawn, example('space'), {earlier: reply}), null);
});

test('an open Space gives no score until the reader chooses whom to trust', () => {
  const {space, entries, query} = expand(load('v3/vectors/scoring.json').find(c => c.open), example('space')), {evaluators, ...rest} = query;
  assert.throws(() => agtp.partyMedian(space, entries, rest), /has to choose/);
  assert.throws(() => agtp.partyMedian(space, entries, {...query, minParties: 2}), /has to choose/);
  assert.deepEqual(agtp.partyMedian(space, entries, query).evaluators, evaluators);
});

test('commitments open only with the right salt and bytes', () => {
  for (const {utf8, salt, commitment} of load('v3/vectors/commitments.json')) {
    assert.equal(agtp.commitment(Buffer.from(salt, 'hex'), Buffer.from(utf8)), commitment);
    assert.notEqual(agtp.commitment(Buffer.from(salt, 'hex'), Buffer.from(utf8 + ' ')), commitment);
    assert.notEqual(agtp.commitment(Buffer.alloc(32), Buffer.from(utf8)), commitment);
  }
  assert.throws(() => agtp.commitment(Buffer.alloc(16), Buffer.from('x')));
});

test('scoring vectors, and the 2.1 comparison quoted in section 7.2', () => {
  const cases = load('v3/vectors/scoring.json');
  for (const c of cases) {
    const {space, entries, query} = expand(c, example('space')), {value, low, high, parties, experiences, missing} = agtp.partyMedian(space, entries, query);
    assert.deepEqual({...(value !== undefined && {value, low, high}), parties, experiences, missing}, c.expected, c.name);
    const shuffled = [...entries].reverse();
    assert.deepEqual(agtp.partyMedian(space, shuffled, query).value, value, 'input order must not matter');
  }
  const attack = cases.find(c => c.name.includes('100 signals')), weight = new Map(), sum = new Map();
  for (const {issuer, value} of attack.rows) { weight.set(issuer, (weight.get(issuer) ?? 0) + 1); sum.set(issuer, (sum.get(issuer) ?? 0) + value); }
  const total = [...weight.values()].reduce((a, b) => a + b); let top = 0, bottom = 0; // AGTP 2.1, section 11.1, with its 0.4 cap per issuer
  for (const [issuer, w] of weight) { const keep = Math.min(1, 0.4 * total / w); top += sum.get(issuer) * keep; bottom += w * keep; }
  assert.equal((top / bottom).toFixed(2), '0.95');
  assert.equal(attack.expected.value, 0.2);
});

test('an independent Python implementation agrees on every file', () => {
  const run = spawnSync('.test-venv/bin/python', ['tests/independent_v3.py'], {encoding: 'utf8'});
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), {examples: 9, signing: 6, commitments: 4, decisions: 5, scoring: 20, invalid: 26});
});

test('the JSON-LD context defines every member the examples use', async () => {
  const contexts = {'https://www.w3.org/ns/credentials/v2': load('test-fixtures/contexts/credentials-v2.jsonld'), 'https://agtp.cc/v3/context.jsonld': load('v3/context.jsonld')};
  const documentLoader = async url => ({contextUrl: null, documentUrl: url, document: contexts[url] ?? assert.fail(url)});
  for (const name of signed) {
    const document = example(name), [expanded] = await jsonld.expand(document, {safe: true, documentLoader});
    const [subject] = expanded['https://www.w3.org/2018/credentials#credentialSubject'];
    assert.equal(Object.keys(subject).length, Object.keys(document.credentialSubject).length, name);
  }
});

test('the text covers every schema member, reason and term, and shows the published examples', () => {
  const names = new Set(), walk = node => { if (!node || typeof node !== 'object') return; if (node.properties) Object.keys(node.properties).forEach(n => names.add(n)); Object.values(node).forEach(walk); };
  for (const file of fs.readdirSync('v3').filter(f => f.endsWith('.schema.json'))) { walk(load('v3/' + file)); assert(page.includes(`https://agtp.cc/v3/${file}`), file); }
  for (const name of names) assert(page.includes(`<code>${name}</code>`) || page.includes(`"${name}"`), `not in the text: ${name}`);
  for (const reason of load('v3/decision.schema.json').properties.reason.enum) assert(page.includes(`<td><code>${reason}</code></td>`), reason);
  const terms = text('v3/terms.html');
  for (const term of [...Object.keys(load('v3/context.jsonld')['@context']).filter(k => k[0] !== '@'), ...[...page.matchAll(/v3\/terms#([\w-]+)/g)].map(m => m[1])]) assert(terms.includes(`id="${term}"`), term);
  for (const [path, digest] of Object.entries(load('v3/manifest.json').files)) assert.equal(agtp.digestBytes(fs.readFileSync('v3/' + path)), digest, path);
  for (const [, path] of page.matchAll(/https:\/\/agtp\.cc\/((?:v3|2026)\/[\w./-]*)/g)) {
    const file = path.endsWith('/') ? path + 'index.html' : path === 'v3/terms' ? 'v3/terms.html' : path;
    assert(fs.existsSync(file), `broken link: ${path}`);
  }
});

test('the site uses Ground Sans, Ground Mono, black, white and off-white only', () => {
  for (const html of [page, text('v3/terms.html')]) {
    const colours = new Set([...html.matchAll(/(?<!&)#([0-9a-f]{6}|[0-9a-f]{3})\b(?=["';\s)])/gi)].map(m => m[1].toLowerCase()));
    for (const colour of colours) assert(['000', 'fff', '000000', 'ffffff', 'f5f5f3'].includes(colour), colour);
    const css = html.match(/<style>([\s\S]*?)<\/style>/)[1];
    assert.doesNotMatch(css, /rgba?\(|hsla?\(|oklch|color-mix|opacity|gradient/);
    for (const [, family] of html.matchAll(/font-family:\s*([^;}"]+)/g)) assert.match(family, /^var\(--(sans|mono)\)$/);
    assert.deepEqual([...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map(m => m[1]), ['https://ground.cx/_garden/fonts/ground-hosted.css']);
  }
});

test('every published draft and 2.1 file keeps its exact bytes', () => {
  for (const [path, digest] of Object.entries(load('tests/frozen.json'))) assert.equal(createHash('sha256').update(fs.readFileSync(path)).digest('hex'), digest, path);
});
