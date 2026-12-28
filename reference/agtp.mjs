// Reference implementation of the checks in AGTP 3.0 (https://agtp.cc/).
// It favours being short and readable over being fast. Section numbers refer to the specification.
import {createHash, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';
import canonicalize from 'canonicalize';

const sha = data => createHash('sha256').update(data).digest();
const hex = bytes => Buffer.from(bytes).toString('hex');
const fail = message => { throw new Error(message); };

// --- Digests and commitments (sections 3.3 and 4.3) ---------------------------------------------
export const jcs = value => Buffer.from(canonicalize(value), 'utf8');
export const digestBytes = bytes => 'sha256:' + hex(sha(bytes));
export const contentDigest = ({proof, ...document}) => digestBytes(jcs(document));
export const commitment = (salt, bytes) => {
  if (salt.length !== 32) fail('A salt is exactly 32 bytes');
  return digestBytes(Buffer.concat([Buffer.from('AGTP-PART-v1\0', 'utf8'), salt, sha(bytes)]));
};

// --- Keys -----------------------------------------------------------------------------------------
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export const base58 = bytes => {
  let n = BigInt('0x' + (hex(bytes) || '0')), out = '';
  while (n) { out = ALPHABET[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b) break; out = '1' + out; }
  return out;
};
export const unbase58 = text => {
  let n = 0n;
  for (const c of text) { const i = ALPHABET.indexOf(c); if (i < 0) fail('bad base58'); n = n * 58n + BigInt(i); }
  let h = n.toString(16); if (h.length % 2) h = '0' + h;
  const zeros = [...text].findIndex(c => c !== '1');
  return Buffer.concat([Buffer.alloc(zeros < 0 ? text.length : zeros), n ? Buffer.from(h, 'hex') : Buffer.alloc(0)]);
};
export const privateKey = seed => createPrivateKey({key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), type: 'pkcs8', format: 'der'});
export const rawPublic = key => createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-32);
export const multikey = raw => 'z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), raw]));
export const publicKey = text => {
  const bytes = unbase58(text.slice(1));
  if (text[0] !== 'z' || bytes.length !== 34 || bytes[0] !== 0xed || bytes[1] !== 1) fail('Not an Ed25519 Multikey');
  return createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), bytes.subarray(2)]), type: 'spki', format: 'der'});
};
// `documents` maps a DID to its DID document. A real verifier resolves them, at the time of section 3.4.
const assertionKey = (documents, method, controller) => {
  const did = method.split('#')[0], document = documents[did];
  if (did !== controller) fail('The key does not belong to the issuer');
  if (!document) fail('Unknown DID: ' + did);
  if (!document.assertionMethod?.includes(method)) fail('The key may not sign assertions');
  return publicKey(document.verificationMethod.find(m => m.id === method)?.publicKeyMultibase ?? fail('Unknown key'));
};

// --- Signed documents (section 3.2): Data Integrity with eddsa-jcs-2022 ----------------------------
const hashData = (document, options) => {
  const {proof, ...unsecured} = document, {proofValue, ...config} = options;
  return Buffer.concat([sha(jcs(config)), sha(jcs(unsecured))]);
};
export const secure = (document, key, verificationMethod, created = document.validFrom) => {
  const options = {type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', created, verificationMethod, proofPurpose: 'assertionMethod', '@context': document['@context']};
  return {...document, proof: {...options, proofValue: 'z' + base58(sign(null, hashData(document, options), key))}};
};
export const proofHolds = (document, proof, key) => verify(null, hashData(document, proof), key, unbase58(proof.proofValue.slice(1)));
export const verifyDocument = (document, documents) => {
  const proofs = [document.proof ?? []].flat().filter(p => p.cryptosuite === 'eddsa-jcs-2022');
  if (!proofs.length) fail('No eddsa-jcs-2022 proof');
  for (const proof of proofs) {
    if (proof.type !== 'DataIntegrityProof' || proof.proofPurpose !== 'assertionMethod') fail('Wrong kind of proof');
    if (!proof['@context'] || !jcs(proof['@context']).equals(jcs(document['@context']))) fail('Proof context mismatch');
    const key = assertionKey(documents, proof.verificationMethod, document.issuer);
    if (!proofHolds(document, proof, key)) fail('Bad signature');
  }
  return contentDigest(document);
};

// --- Minimal CBOR: integers, byte strings, text, arrays, maps, null and tag 18 ----------------------
export class Tag { constructor(value) { this.value = value; } }
const head = (major, n) => n < 24 ? Buffer.from([major << 5 | n]) : n < 256 ? Buffer.from([major << 5 | 24, n])
  : n < 65536 ? Buffer.from([major << 5 | 25, n >> 8, n & 255]) : Buffer.from([major << 5 | 26, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]);
export const cbor = v => {
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === 'number') return v < 0 ? head(1, -1 - v) : head(0, v);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)]);
  if (v instanceof Tag) return Buffer.concat([head(6, 18), cbor(v.value)]);
  const entries = [...v].map(([k, x]) => [cbor(k), cbor(x)]).sort((a, b) => Buffer.compare(a[0], b[0]));
  return Buffer.concat([head(5, entries.length), ...entries.flat()]);
};
export const uncbor = bytes => {
  let at = 0;
  const take = n => { if (at + n > bytes.length) fail('Truncated CBOR'); return bytes.subarray(at, at += n); };
  const read = () => {
    const first = take(1)[0], major = first >> 5, info = first & 31;
    if (first === 0xf6) return null;
    if (major === 7 || info > 26) fail('Unsupported CBOR');
    const n = info < 24 ? info : take(1 << info - 24).readUIntBE(0, 1 << info - 24);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2) return Buffer.from(take(n));
    if (major === 3) return take(n).toString('utf8');
    if (major === 4) return Array.from({length: n}, read);
    if (major === 5) { const m = new Map(); for (let i = 0; i < n; i++) { const k = read(); if (m.has(k)) fail('Duplicate key'); m.set(k, read()); } return m; }
    if (n !== 18) fail('Unexpected tag');
    return new Tag(read());
  };
  const value = read();
  if (at !== bytes.length) fail('Trailing bytes');
  return value;
};

// --- Decisions and receipts (sections 6.3 and 6.4): COSE_Sign1, SCITT and RFC 9162 trees ------------
const ED25519 = -19, CLAIMS = 15, RECEIPTS = 394, VDS = 395, PROOFS = 396;
const toSign = (protectedHeader, payload) => cbor(['Signature1', protectedHeader, Buffer.alloc(0), payload]);
const sign1 = (header, unprotected, payload, key, detached = false) => {
  const h = cbor(header);
  return cbor(new Tag([h, unprotected, detached ? null : payload, sign(null, toSign(h, payload), key)]));
};
const open1 = bytes => {
  const tag = uncbor(bytes);
  if (!(tag instanceof Tag) || tag.value.length !== 4) fail('Not a COSE_Sign1');
  const [h, unprotected, payload, signature] = tag.value;
  return {h, header: uncbor(h), unprotected, payload, signature};
};
const seconds = time => Math.floor(Date.parse(time) / 1000);
export const proofDigest = document => digestBytes(jcs(document.proof));
// Builds the decision on a signal. `seq` and `decidedAt` come from the Space, `decision` and `reason` from admission.
export const decide = (space, signal, {seq, decidedAt, decision, reason, detail}) => ({type: 'AGTPDecision', space: space.issuer, rules: contentDigest(space), seq,
  signal: signal.id, digest: contentDigest(signal), proofDigest: proofDigest(signal), issuer: signal.issuer, subject: signal.credentialSubject.id,
  ...(signal.credentialSubject.supersedes && {supersedes: signal.credentialSubject.supersedes.digest}), decision, ...(reason && {reason}), ...(detail && {detail}), decidedAt});
// Section 7.1, step 2: is this the decision on exactly this signal, signature included?
export const decisionMatches = (decision, signal) => decision.space === signal.credentialSubject.space && decision.signal === signal.id && decision.digest === contentDigest(signal)
  && decision.proofDigest === proofDigest(signal) && decision.issuer === signal.issuer && decision.subject === signal.credentialSubject.id && decision.supersedes === signal.credentialSubject.supersedes?.digest;
export const signDecision = (decision, key, kid) => sign1(new Map([[1, ED25519], [3, 'application/json'], [4, Buffer.from(kid)],
  [CLAIMS, new Map([[1, decision.space], [2, decision.signal], [6, seconds(decision.decidedAt)]])]]), new Map(), jcs(decision), key);

const leafHash = entry => sha(Buffer.concat([Buffer.from([0]), entry]));
const nodeHash = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
const split = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };
export const treeRoot = l => l.length === 1 ? l[0] : nodeHash(treeRoot(l.slice(0, split(l.length))), treeRoot(l.slice(split(l.length))));
const path = (i, l) => { if (l.length === 1) return []; const k = split(l.length);
  return i < k ? [...path(i, l.slice(0, k)), treeRoot(l.slice(k))] : [...path(i - k, l.slice(k)), treeRoot(l.slice(0, k))]; };
const rootFrom = (leaf, index, size, nodes) => { // RFC 9162, section 2.1.3.2
  if (index >= size) fail('Leaf outside the tree');
  let fn = index, sn = size - 1, r = leaf;
  for (const p of nodes) {
    if (sn === 0) fail('Path too long');
    if (fn & 1 || fn === sn) { r = nodeHash(p, r); while (!(fn & 1) && fn !== 0) { fn >>>= 1; sn >>>= 1; } } else r = nodeHash(r, p);
    fn >>>= 1; sn >>>= 1;
  }
  if (sn !== 0) fail('Path too short');
  return r;
};
// The registration policy of section 6.4. `previous` is the last decision registered for the same Space, `clock` the log's time in seconds.
export const mayRegister = (decision, previous, clock) => decision.seq === (previous?.seq ?? 0) + 1 && (!previous || Date.parse(decision.decidedAt) >= Date.parse(previous.decidedAt))
  && seconds(decision.decidedAt) <= clock && clock - seconds(decision.decidedAt) <= 3600;
// Registers `entries[index]` in a log that holds `entries`, and returns the Transparent Statement.
export const register = (entries, index, log, key, kid, time) => {
  const leaves = entries.map(leafHash), statement = open1(entries[index]);
  const receipt = sign1(new Map([[1, ED25519], [4, Buffer.from(kid)], [VDS, 1],
    [CLAIMS, new Map([[1, log], [2, statement.header.get(CLAIMS).get(2)], [6, time]])]]),
    new Map([[PROOFS, new Map([[-1, [cbor([entries.length, index, path(index, leaves)])]]])]]), treeRoot(leaves), key, true);
  return cbor(new Tag([statement.h, new Map([[RECEIPTS, [receipt]]]), statement.payload, statement.signature]));
};
export const verifyDecision = (transparent, {documents, space, log}) => {
  const s = open1(transparent), claims = s.header.get(CLAIMS), decision = JSON.parse(s.payload.toString('utf8'));
  if (s.header.get(1) !== ED25519) fail('Unexpected algorithm');
  if (!jcs(decision).equals(s.payload)) fail('Decision is not canonical');
  if (decision.space !== space || claims.get(1) !== space || claims.get(2) !== decision.signal || claims.get(6) !== seconds(decision.decidedAt)) fail('Decision and claims disagree');
  if (!verify(null, toSign(s.h, s.payload), assertionKey(documents, s.header.get(4).toString(), space), s.signature)) fail('Bad Space signature');
  const receipt = open1((s.unprotected.get(RECEIPTS) ?? fail('No receipt'))[0]);
  if (receipt.header.get(1) !== ED25519 || receipt.header.get(VDS) !== 1 || receipt.header.get(CLAIMS).get(1) !== log) fail('Receipt is not from the log');
  const [size, index, nodes] = uncbor(receipt.unprotected.get(PROOFS).get(-1)[0]);
  const entry = cbor(new Tag([s.h, new Map(), s.payload, s.signature])), root = rootFrom(leafHash(entry), index, size, nodes);
  if (!verify(null, toSign(receipt.h, root), assertionKey(documents, receipt.header.get(4).toString(), log), receipt.signature)) fail('Bad log signature');
  const registered = receipt.header.get(CLAIMS).get(6);
  if (Date.parse(decision.decidedAt) > registered * 1000) fail('Decided after it was registered');
  return {decision, registered};
};

// --- Admission (section 6.2). Returns a problem or a reason, or null when the signal is acceptable. ---
// `experiences` came with the signal. `earlier` is the signal it supersedes. `known` maps each id already used in the Space to its digest.
export const admissionReason = (signal, space, {experiences = [], earlier, known = new Map(), documents} = {}) => {
  const s = signal.credentialSubject, rules = space.credentialSubject, a = rules.admission, find = r => experiences.find(e => e.id === r.id && contentDigest(e) === r.digest);
  if (s.space !== rules.id) return 'wrong-space';
  for (const r of [s.experience, ...s.judgments.map(j => j.against)].filter(Boolean)) {
    if (!s.judgments.length) break;
    const e = find(r);
    if (!e) return 'incomplete';
    if (documents) verifyDocument(e, documents);
  }
  if (s.supersedes) {
    const e = earlier?.credentialSubject;
    if (!e || earlier.id !== s.supersedes.id || contentDigest(earlier) !== s.supersedes.digest || earlier.issuer !== signal.issuer || e.id !== s.id || e.space !== s.space) return 'supersedes-mismatch';
  }
  if (known.has(signal.id) && known.get(signal.id) !== contentDigest(signal)) return 'duplicate-id';
  if (!s.judgments.length) return null;
  if (a.evaluators !== 'open' && !a.evaluators.some(p => p.issuers.includes(signal.issuer))) return 'evaluator-not-listed';
  if (!a.relations.includes(s.relation)) return 'relation-not-accepted';
  if (!a.methods.includes(s.method.kind)) return 'method-not-accepted';
  if (a.experience === 'required' && !s.experience) return 'experience-required';
  if (s.experience) {
    const e = find(s.experience).credentialSubject;
    if (e.id !== s.id || !jcs(e.release ?? null).equals(jcs(s.release ?? null))) return 'experience-mismatch';
    if (a.recorders && !a.recorders.includes(e.relation)) return 'recorder-not-accepted';
  }
  for (const j of s.judgments) {
    const c = rules.criteria.find(c => c.id === j.criterion);
    if (!c) return 'unknown-criterion';
    if (c.kind !== j.kind) return 'kind-mismatch';
    if (j.kind === 'score' && (j.value < c.scale.min || j.value > c.scale.max)) return 'out-of-scale';
  }
  return null;
};
// Section 5.6: may this signal be recorded as a reply to `disputed`?
export const isReply = (signal, disputed, known = new Map()) => {
  const s = signal.credentialSubject, subject = disputed.credentialSubject.id;
  const host = subject.match(/^urn:air:([^:]+):/)?.[1] ?? (subject.startsWith('https://') ? new URL(subject).hostname : undefined);
  const speaks = signal.issuer === subject || host && (signal.issuer === `did:web:${host}` || /^did:webvh:[^:]+:([^:]+)$/.exec(signal.issuer)?.[1] === host);
  return Boolean(speaks) && !known.has(signal.id) && s.id === disputed.id && s.space === disputed.credentialSubject.space && s.relation === 'self' && s.release?.digest === contentDigest(disputed)
    && !s.supersedes && s.judgments.length === 1 && s.judgments[0].kind === 'verdict' && s.judgments[0].criterion === 'https://agtp.cc/v3/terms#fair-judgment';
};

// --- The default scoring rule, party-median-1 (section 7.2) ------------------------------------------
// `entries` holds one {decision, signal} per decision; `signal` is absent when the Space does not serve one that matches the decision.
// A reader can replace the Space's `evaluators`, `window` and `minParties`. An open Space leaves them all to the reader.
export const partyMedian = (space, entries, {subject, criterion, asOf, release, evaluators, window, minParties}) => {
  const rules = space.credentialSubject, setting = rules.scoring.find(s => s.criterion === criterion), list = evaluators ?? rules.admission.evaluators;
  window ??= setting?.window; minParties ??= setting?.minParties;
  if (list === 'open' || !window || !(minParties >= 3)) fail('The reader has to choose evaluators, a window and minParties');
  const end = Date.parse(asOf), start = end - Number(window.slice(1, -1)) * 86400000;
  const upTo = entries.filter(e => Date.parse(e.decision.decidedAt) <= end).sort((a, b) => a.decision.seq - b.decision.seq), admitted = upTo.filter(e => e.decision.decision === 'admitted');
  const replacedBy = new Map(admitted.map(e => [`${e.decision.supersedes} ${e.decision.issuer} ${e.decision.subject}`, e])), votes = new Map(), experiences = new Set();
  let missing = 0;
  for (const {decision, signal} of admitted) {
    const party = list.find(p => p.issuers.includes(decision.issuer))?.id;
    if (decision.subject !== subject || !party || replacedBy.has(`${decision.digest} ${decision.issuer} ${subject}`) || Date.parse(decision.decidedAt) <= start) continue;
    if (!signal) { missing++; continue; }
    const s = signal.credentialSubject;
    if (signal.validUntil && Date.parse(signal.validUntil) <= end) continue;
    if (!['counterparty', 'independent'].includes(s.relation) || release && release.digest !== s.release?.digest) continue;
    const j = s.judgments.find(j => j.criterion === criterion && !j.at);
    if (!j || !['score', 'verdict'].includes(j.kind) || j.value === 'inconclusive') continue;
    if (!votes.has(party)) votes.set(party, new Map());
    votes.get(party).set(s.experience?.digest ?? s.release.digest, j.kind === 'score' ? j.value : j.value === 'pass' ? 1 : 0);
  }
  const ascending = (a, b) => a - b, means = [];
  for (const vote of votes.values()) {
    for (const key of vote.keys()) experiences.add(key);
    means.push([...vote.values()].sort(ascending).reduce((a, b) => a + b, 0) / vote.size);
  }
  means.sort(ascending);
  const n = means.length, m = n >> 1;
  return {type: 'AGTPScore', space: rules.id, rules: contentDigest(space), rule: setting?.rule ?? 'https://agtp.cc/v3/terms#party-median-1', subject, ...(release && {release}), criterion,
    ...(n >= minParties && {value: n % 2 ? means[m] : (means[m - 1] + means[m]) / 2, low: means[0], high: means[n - 1]}),
    parties: n, minParties, experiences: experiences.size, missing, window, asOf, seq: upTo.at(-1)?.decision.seq ?? 0, ...(evaluators && {evaluators})};
};
