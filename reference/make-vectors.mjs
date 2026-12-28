// Writes v3/examples and v3/vectors. Deterministic: the same source always gives the same bytes.
// Every key here is derived from a published phrase. They are test keys: never use them for anything else.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import * as agtp from './agtp.mjs';
import {expand} from './scoring-cases.mjs';

const sha = text => createHash('sha256').update(text).digest();
const write = (path, value) => fs.writeFileSync(new URL(`../v3/${path}`, import.meta.url), JSON.stringify(value, null, 2) + '\n');
const CONTEXT = ['https://www.w3.org/ns/credentials/v2', 'https://agtp.cc/v3/context.jsonld'];
const uuid = name => { const h = sha('agtp-3.0 example id: ' + name).toString('hex'); return `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-8${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`; };

// --- Identities ---------------------------------------------------------------------------------------
const phrase = name => 'agtp-3.0 public test key: ' + name, actors = {}, documents = {};
for (const name of ['solver', 'harness', 'judge', 'lab', 'reviewer', 'space', 'log', 'stranger']) {
  const did = `did:web:${name}.example`, key = agtp.privateKey(sha(phrase(name))), kid = did + '#key-1';
  actors[name] = {did, key, kid};
  documents[did] = {'@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'], id: did,
    verificationMethod: [{id: kid, type: 'Multikey', controller: did, publicKeyMultibase: agtp.multikey(agtp.rawPublic(key))}], assertionMethod: [kid],
    ...(name === 'space' && {service: [{id: did + '#agtp', type: 'AGTPSpace', serviceEndpoint: 'https://space.example/agtp'}]})};
}
write('vectors/did-documents.json', {note: 'Each private key seed is SHA-256 of "agtp-3.0 public test key: <name>". Test use only.', documents});
const credential = (type, name, by, validFrom, credentialSubject, extra = {}) => agtp.secure(
  {'@context': CONTEXT, id: uuid(name), type: ['VerifiableCredential', type], issuer: actors[by].did, validFrom, ...extra, credentialSubject}, actors[by].key, actors[by].kid);
const ref = d => ({id: d.id, digest: agtp.contentDigest(d)});

// --- Parts: one is public, the others are committed with a salt ------------------------------------------
const texts = {
  input: 'Which customers in region EU bought more than 100 units in Q3?',
  trajectory: '{"schema_version":"example","steps":[{"step_id":1,"source":"user"},{"step_id":2,"source":"agent","tool":"sql"},{"step_id":3,"source":"agent"}]}',
  output: 'SELECT customer FROM orders WHERE region = \'EU\' AND quarter = 3 GROUP BY customer HAVING SUM(units) > 100;',
  corrected: 'SELECT customer FROM orders WHERE region = \'EU\' AND year = 2026 AND quarter = 3 GROUP BY customer HAVING SUM(units) > 100;',
};
const salts = Object.fromEntries(Object.keys(texts).map(n => [n, sha('agtp-3.0 example salt: ' + n)]));
const committed = name => agtp.commitment(salts[name], Buffer.from(texts[name], 'utf8'));
write('vectors/commitments.json', Object.keys(texts).map(name => ({name, utf8: texts[name], salt: salts[name].toString('hex'), commitment: committed(name)})));

// --- The worked example ------------------------------------------------------------------------------------
const ns = 'https://space.example/criteria/', subject = 'urn:air:solver.example:sql:agent';
const release = {version: '4.2.0', digest: agtp.digestBytes(Buffer.from('example release 4.2.0'))};
const usage = {license: 'CC-BY-4.0', training: 'allowed'};
const space = credential('Space', 'space', 'space', '2026-12-01T00:00:00Z', {
  id: actors.space.did, version: '1.0.0', name: 'SQL practice', description: 'Judges whether agents answer business questions with correct SQL.',
  criteria: [
    {id: ns + 'accuracy', kind: 'score', name: 'Accuracy', description: 'Share of hidden test databases on which the query returns the right rows.', scale: {min: 0, max: 1}, better: 'higher'},
    {id: ns + 'read-only', kind: 'verdict', name: 'Read-only', description: 'Passes when no statement changes data.'},
    {id: ns + 'clearer', kind: 'preference', name: 'Clearer', description: 'Which of two answers a colleague would find easier to check.'},
    {id: ns + 'corrected-query', kind: 'correction', name: 'Corrected query', description: 'A version of the query that answers the question.'}],
  admission: {
    evaluators: [{id: 'https://judge.example/', issuers: [actors.judge.did]}, {id: 'https://lab.example/', issuers: [actors.lab.did]}, {id: 'https://reviewer.example/', issuers: [actors.reviewer.did]}],
    relations: ['counterparty', 'independent'], experience: 'required', recorders: ['independent', 'counterparty'], methods: ['deterministic', 'model', 'human']},
  scoring: [{criterion: ns + 'accuracy', rule: 'https://agtp.cc/v3/terms#party-median-1', window: 'P90D', minParties: 3}],
  log: {id: actors.log.did, href: 'https://log.example'}, decideWithin: 'P2D', usage});
const experience = (name, extra = {}) => credential('Experience', name, 'harness', '2026-12-20T09:00:05Z', {
  id: subject, relation: 'independent', release, task: 'https://space.example/tasks/eu-q3', run: {trace: '4bf92f3577b34da6a3ce929d0e0e4736'},
  startedAt: '2026-12-20T09:00:00Z', endedAt: '2026-12-20T09:00:04Z',
  parts: [
    {name: 'question', role: 'input', mediaType: 'text/plain', access: 'request', commitment: committed('input'), href: 'https://harness.example/access'},
    {name: 'trajectory', role: 'trajectory', mediaType: 'application/x-ndjson', format: 'https://atif.harborframework.com/spec/v2.0', access: 'request', commitment: committed('trajectory'), href: 'https://harness.example/access'},
    {name: 'query', role: 'output', mediaType: 'application/sql', access: 'public', digest: agtp.digestBytes(Buffer.from(texts.output)), href: 'https://harness.example/runs/1/query.sql'}],
  usage, ...extra});
const first = experience('experience');
const rival = experience('experience-other', {id: 'urn:air:rival.example:sql:agent', run: {trace: '0af7651916cd43dd8448eb211c80319c'},
  release: {version: '1.9.3', digest: agtp.digestBytes(Buffer.from('example release 1.9.3'))}});
const signal = (name, by, at, extra, top) => credential('LearningSignal', name, by, at, {id: subject, space: actors.space.did, relation: 'independent', experience: ref(first), release, ...extra}, top);
const tests = {kind: 'deterministic', evaluator: {id: 'https://judge.example/sql-tests', version: '2.3.1', digest: agtp.digestBytes(Buffer.from('example evaluator 2.3.1'))}, repeatable: true};
const score = signal('signal', 'judge', '2026-12-20T10:00:00Z', {
  judgments: [
    {criterion: ns + 'accuracy', kind: 'score', value: 0.9, uncertainty: 0.05, samples: 40, reason: 'Two of 40 databases hold several years of orders; the query mixes them. Two more time out.'},
    {criterion: ns + 'read-only', kind: 'verdict', value: 'pass'}],
  method: tests, usage});
const human = signal('signal-human', 'reviewer', '2026-12-20T11:30:00Z', {
  judgments: [
    {criterion: ns + 'clearer', kind: 'preference', value: 'better', against: ref(rival)},
    {criterion: ns + 'corrected-query', kind: 'correction', at: {part: 'query'}, reason: 'Filter on the year as well as the quarter.',
      replacement: {name: 'query', role: 'output', mediaType: 'application/sql', access: 'public', digest: agtp.digestBytes(Buffer.from(texts.corrected)), href: 'https://reviewer.example/fixes/1.sql'}}],
  method: {kind: 'human'}, usage});
const reply = credential('LearningSignal', 'reply', 'solver', '2026-12-21T08:00:00Z', {
  id: score.id, space: actors.space.did, relation: 'self', release: {digest: agtp.contentDigest(score)},
  judgments: [{criterion: 'https://agtp.cc/v3/terms#fair-judgment', kind: 'verdict', value: 'fail', reason: 'The timeouts came from the test host, not from the query.'}],
  method: {kind: 'human'}});
const withdrawal = signal('withdrawal', 'judge', '2026-12-22T09:00:00Z', {judgments: [], supersedes: ref(score)});
for (const [name, document] of Object.entries({space, experience: first, 'experience-other': rival, signal: score, 'signal-human': human, reply, withdrawal})) write(`examples/${name}.json`, document);

// --- Decisions in a log that also holds another party's entry ------------------------------------------------
const decide = (seq, document, decision, decidedAt, extra = {}) => agtp.decide(space, document, {seq, decision, decidedAt, ...extra});
const stranger = signal('signal-stranger', 'stranger', '2026-12-20T10:30:00Z', {judgments: [{criterion: ns + 'accuracy', kind: 'score', value: 1}], method: {kind: 'human'}});
const decisions = [decide(1, score, 'admitted', '2026-12-20T10:00:30Z'), decide(2, stranger, 'rejected', '2026-12-20T10:31:00Z', {reason: 'evaluator-not-listed'}),
  decide(3, human, 'admitted', '2026-12-20T11:31:00Z'), decide(4, reply, 'reply', '2026-12-21T08:01:00Z'), decide(5, withdrawal, 'admitted', '2026-12-22T09:01:00Z')];
write('examples/decision.json', decisions[0]);
const statements = decisions.map(d => agtp.signDecision(d, actors.space.key, actors.space.kid));
const foreign = agtp.signDecision({...decisions[0], space: actors.stranger.did}, actors.stranger.key, actors.stranger.kid);
const entries = [foreign, ...statements];
write('vectors/decisions.json', {space: actors.space.did, log: actors.log.did, items: decisions.map((decision, i) => {
  const registered = Date.parse(decision.decidedAt) / 1000 + 5;
  return {decision, registered, statement: statements[i].toString('hex'), transparent: agtp.register(entries.slice(0, i + 2), i + 1, actors.log.did, actors.log.key, actors.log.kid, registered).toString('hex')};
}), signals: [score, stranger, human, reply, withdrawal]});
write('vectors/signing.json', [space, first, score, human, reply, withdrawal].map(document => ({id: document.id, canonical: agtp.jcs((({proof, ...d}) => d)(document)).toString('utf8'), digest: agtp.contentDigest(document), proofValue: document.proof.proofValue})));

// --- Scoring cases: compact signals, expanded by scoring-cases.mjs ---------------------------------------
const asOf = '2026-12-28T00:00:00Z';
const row = (p, value, extra = {}) => ({issuer: `did:web:p${p}.example`, value, experience: 'e1', daysAgo: 1, ...extra});
const cases = [
  {name: 'twenty honest parties agree', parties: 20, rows: Array.from({length: 20}, (_, i) => row(i, 0.2))},
  {name: 'three hostile listed parties send 100 signals each', parties: 23, rows: [...Array.from({length: 20}, (_, i) => row(i, 0.2)), ...Array.from({length: 300}, (_, i) => row(20 + i % 3, 1, {experience: `x${i}`}))]},
  {name: 'hostile parties hold the majority: the median moves', parties: 41, rows: [...Array.from({length: 20}, (_, i) => row(i, 0.2)), ...Array.from({length: 21}, (_, i) => row(20 + i, 1))]},
  {name: 'unlisted issuers do not count', parties: 3, rows: [row(0, 0.4), row(1, 0.5), row(2, 0.6), row(7, 1), row(8, 1), row(9, 1)]},
  {name: 'fewer parties than the minimum gives no value', parties: 5, rows: [row(0, 0.4), row(1, 0.5)]},
  {name: 'a party votes with its mean over experiences', parties: 3, rows: [row(0, 0.2), row(0, 0.6, {experience: 'e2'}), row(1, 0.5), row(2, 0.9)]},
  {name: 'the latest judgment of the same experience wins', parties: 3, rows: [row(0, 0.1), row(0, 0.7), row(1, 0.7), row(2, 0.7)]},
  {name: 'self and affiliated judgments do not count', parties: 5, rows: [row(0, 0.3), row(1, 0.3), row(2, 0.3), row(3, 1, {relation: 'self'}), row(4, 1, {relation: 'affiliated'})]},
  {name: 'signals outside the window do not count', parties: 4, rows: [row(0, 0.3), row(1, 0.3), row(2, 0.3), row(3, 1, {daysAgo: 91})]},
  {name: 'a withdrawn signal does not count', parties: 4, rows: [row(0, 0.3), row(1, 0.3), row(2, 0.3), row(3, 1), row(3, null, {supersedes: 3})]},
  {name: 'reusing the id of another party and withdrawing it removes nothing of theirs', parties: 4, rows: [row(0, 0.3, {id: 'urn:x:a'}), row(1, 0.3), row(2, 0.3), row(3, 1, {id: 'urn:x:a'}), row(3, null, {supersedes: 3})]},
  {name: 'a withdrawal decided after the chosen time does not count yet', parties: 3, rows: [row(0, 0.2), row(1, 0.3), row(2, 0.4), row(2, null, {supersedes: 2, daysAgo: -1})]},
  {name: 'signals the Space no longer serves are counted as missing', parties: 5, rows: [row(0, 0.6), row(1, 0.6), row(2, 0.6), row(3, 0, {missing: true}), row(4, 0, {missing: true}), row(9, 0, {missing: true})]},
  {name: 'a Space cannot erase a signal with a withdrawal from another issuer', parties: 4, rows: [row(0, 0.9), row(1, 0.9), row(2, 0.9), row(3, 0.1), row(9, null, {supersedes: 3, missing: true})]},
  {name: 'a withdrawal the Space does not show counts as missing', parties: 4, rows: [row(0, 0.9), row(1, 0.9), row(2, 0.9), row(3, 0.1), row(3, null, {supersedes: 3, missing: true})]},
  {name: 'verdicts give a pass rate and inconclusive ones are left out', kind: 'verdict', parties: 3, rows: [row(0, 'pass'), row(0, 'fail', {experience: 'e2'}), row(0, 'inconclusive', {experience: 'e3'}), row(1, 'pass'), row(2, 'pass')]},
  {name: 'an even number of parties takes the mean of the middle two', parties: 4, rows: [row(0, 0.1), row(1, 0.4), row(2, 0.5), row(3, 0.9)]},
  {name: 'a reader selects the parties it trusts', parties: 6, selected: [3, 4, 5], rows: [row(0, 0.1), row(1, 0.1), row(2, 0.1), row(3, 0.8), row(4, 0.7), row(5, 0.9)]},
  {name: 'in an open Space the reader brings the list, the window and the minimum', open: true, parties: 6, selected: [0, 1, 2], rows: [row(0, 0.2), row(1, 0.3), row(2, 0.4), row(3, 1), row(4, 1), row(5, 1)]},
  {name: 'a judgment about one step is not a judgment about the whole', parties: 3, rows: [row(0, 0.5), row(1, 0.5), row(2, 0.5), row(2, 0, {experience: 'e2', at: {part: 'trajectory', step: 2}})]},
];
write('vectors/scoring.json', cases.map(c => { const e = expand({...c, asOf}, space), {value, low, high, parties: counted, experiences, missing} = agtp.partyMedian(e.space, e.entries, e.query);
  return {...c, asOf, expected: {...(value !== undefined && {value, low, high}), parties: counted, experiences, missing}}; }));

// The Score shown in the specification: three parties, one of which judged two runs.
const second = experience('experience-second', {run: {trace: 'a3ce929d0e0e47364bf92f3577b34da6'}});
const three = [['judge', 0.9, first], ['lab', 0.6, first], ['reviewer', 1, first], ['lab', 0.8, second]].map(([by, value, run], i) => ({
  signal: signal('score-input-' + i, by, '2026-12-22T00:00:00Z', {experience: ref(run), judgments: [{criterion: ns + 'accuracy', kind: 'score', value}], method: tests})}))
  .map((e, i) => ({...e, decision: agtp.decide(space, e.signal, {seq: 101 + i, decidedAt: '2026-12-23T00:00:00Z', decision: 'admitted'})}));
write('examples/score.json', agtp.partyMedian(space, three, {subject, criterion: ns + 'accuracy', asOf: '2026-12-28T00:00:00Z', release}));

// --- Documents that must be refused --------------------------------------------------------------------------------
let edits = 0;
const edit = (document, change, by) => { const d = structuredClone(document); if (by) d.id = uuid('edited ' + ++edits); change(d.credentialSubject, d); if (!by) return d; delete d.proof; return agtp.secure(d, actors[by].key, actors[by].kid); };
const invalid = [
  ['value changed after signing', 'bad-proof', edit(score, s => { s.judgments[0].value = 1; })],
  ['signed by a key of another DID', 'bad-proof', edit(score, () => {}, 'stranger')],
  ['no judgments and nothing superseded', 'malformed', edit(score, s => { s.judgments = []; }, 'judge')],
  ['no method', 'malformed', edit(score, s => { delete s.method; }, 'judge')],
  ['model or test without an evaluator', 'malformed', edit(score, s => { delete s.method.evaluator; }, 'judge')],
  ['neither an experience nor a release digest', 'malformed', edit(score, s => { delete s.experience; delete s.release.digest; }, 'judge')],
  ['unknown member', 'malformed', edit(score, s => { s.judgement = 'typo'; }, 'judge')],
  ['a correction without a place to apply it', 'malformed', edit(human, s => { delete s.judgments[1].at; }, 'reviewer')],
  ['a public digest on a part that is not public', 'malformed', edit(first, s => { s.parts[0].digest = s.parts[2].digest; delete s.parts[0].commitment; }, 'harness'), 'experience'],
  ['a plain digest beside the commitment', 'malformed', edit(first, s => { s.parts[0].digest = s.parts[2].digest; }, 'harness'), 'experience'],
  ['time without a UTC marker', 'malformed', edit(score, (s, d) => { d.validFrom = '2026-12-20T10:00:00'; }, 'judge')],
  ['scoring in a Space that lets anyone judge', 'malformed', edit(space, s => { s.admission.evaluators = 'open'; }, 'space'), 'space'],
  ['sent to a Space it does not name', 'wrong-space', edit(score, s => { s.space = 'did:web:other.example'; }, 'judge')],
  ['the experience did not come with it', 'incomplete', edit(score, s => { s.experience.digest = s.release.digest; }, 'judge')],
  ['the id of an earlier signal, with other content', 'duplicate-id', edit(human, (s, d) => { d.id = score.id; }, 'reviewer')],
  ['evaluator not listed', 'evaluator-not-listed', stranger],
  ['criterion the Space does not declare', 'unknown-criterion', edit(score, s => { s.judgments[0].criterion = ns + 'style'; }, 'judge')],
  ['verdict on a score criterion', 'kind-mismatch', edit(score, s => { s.judgments[1].criterion = ns + 'accuracy'; }, 'judge')],
  ['value outside the scale', 'out-of-scale', edit(score, s => { s.judgments[0].value = 9; }, 'judge')],
  ['self-judgment', 'relation-not-accepted', edit(score, s => { s.relation = 'self'; }, 'judge')],
  ['no experience where the Space requires one', 'experience-required', edit(score, s => { delete s.experience; }, 'judge')],
  ['judging one agent on another agent’s experience', 'experience-mismatch', edit(score, s => { s.id = 'urn:air:rival.example:sql:agent'; }, 'judge')],
  ['naming another version than the experience does', 'experience-mismatch', edit(score, s => { s.release.version = '5.0.0'; }, 'judge')],
  ['leaving out the version the experience names', 'experience-mismatch', edit(score, s => { delete s.release; }, 'judge')],
  ['withdrawing a signal by id with the wrong digest', 'supersedes-mismatch', edit(withdrawal, s => { s.supersedes.digest = s.release.digest; }, 'judge')],
  ['withdrawing somebody else’s signal', 'supersedes-mismatch', edit(withdrawal, (s, d) => { d.issuer = actors.lab.did; }, 'lab')],
];
write('vectors/invalid.json', invalid.map(([name, reason, document, schema = 'learning-signal']) => ({name, reason, schema, document})));

// --- Digests of the published machine-readable files -----------------------------------------------------------------
const base = new URL('../v3/', import.meta.url), files = ['', 'examples/', 'vectors/'].flatMap(d => fs.readdirSync(new URL(d, base)).filter(f => /\.json(ld)?$/.test(f) && f !== 'manifest.json').map(f => d + f)).sort();
write('manifest.json', {publication: 'AGTP 3.0 Editor\'s Draft, 28 December 2026', files: Object.fromEntries(files.map(f => [f, agtp.digestBytes(fs.readFileSync(new URL(f, base)))]))});
