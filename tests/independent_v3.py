"""Second implementation of the AGTP 3.0 checks, sharing no code with reference/agtp.mjs.

It uses Python's own JSON, the c14n JCS encoder, cbor2, cryptography and jsonschema. Run on its own it
checks every published example and vector and prints one line of JSON with what it counted."""
import base64, hashlib, json, pathlib, sys
from datetime import datetime, timedelta
import cbor2
from c14n.Canonicalize import canonicalize
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

V3 = pathlib.Path(__file__).resolve().parents[1] / 'v3'
load = lambda name: json.loads((V3 / name).read_text())
sha = lambda data: hashlib.sha256(data).digest()
jcs = lambda value: canonicalize(value)
digest = lambda data: 'sha256:' + sha(data).hex()
instant = lambda text: datetime.fromisoformat(text.replace('Z', '+00:00'))
bare = lambda document: {k: v for k, v in document.items() if k != 'proof'}

schemas = {p.name.removesuffix('.schema.json'): json.loads(p.read_text()) for p in V3.glob('*.schema.json')}
registry = Registry().with_resources((s['$id'], Resource.from_contents(s)) for s in schemas.values())
for schema in schemas.values():
    Draft202012Validator.check_schema(schema)
validator = lambda name: Draft202012Validator(schemas[name], registry=registry, format_checker=FormatChecker())
valid = lambda name, document: validator(name).is_valid(document)

DIDS = load('vectors/did-documents.json')['documents']
def base58(text):
    n = 0
    for c in text:
        n = n * 58 + '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.index(c)
    return b'\0' * (len(text) - len(text.lstrip('1'))) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
def key(method, controller):
    did = method.split('#')[0]
    if did != controller or method not in DIDS[did]['assertionMethod']:
        raise ValueError('key is not authorised for the issuer')
    raw = base58(next(m for m in DIDS[did]['verificationMethod'] if m['id'] == method)['publicKeyMultibase'][1:])
    if raw[:2] != b'\xed\x01':
        raise ValueError('not Ed25519')
    return Ed25519PublicKey.from_public_bytes(raw[2:])

def verify(document):
    proofs = document['proof'] if isinstance(document['proof'], list) else [document['proof']]
    proofs = [p for p in proofs if p['cryptosuite'] == 'eddsa-jcs-2022']
    if not proofs:
        raise ValueError('no usable proof')
    for proof in proofs:
        if proof['@context'] != document['@context']:
            raise ValueError('proof context')
        config = {k: v for k, v in proof.items() if k != 'proofValue'}
        key(proof['verificationMethod'], document['issuer']).verify(base58(proof['proofValue'][1:]), sha(jcs(config)) + sha(jcs(bare(document))))
    return digest(jcs(bare(document)))

def merkle(leaf, index, size, nodes):
    """Recursive form of the RFC 9162 audit path, unlike the iterative one in the reference."""
    if size == 1:
        assert index == 0 and not nodes
        return leaf
    k = 1 << (size - 1).bit_length() - 1
    if index < k:
        return sha(b'\1' + merkle(leaf, index, k, nodes[:-1]) + nodes[-1])
    return sha(b'\1' + nodes[-1] + merkle(leaf, index - k, size - k, nodes[:-1]))

def verify_decision(raw, space, log):
    tag = cbor2.loads(raw)
    protected, unprotected, payload, signature = tag.value
    header, decision = cbor2.loads(protected), json.loads(payload)
    assert tag.tag == 18 and header[1] == -19 and header[15][1] == decision['space'] == space and header[15][2] == decision['signal']
    assert header[15][6] == int(instant(decision['decidedAt']).timestamp())
    assert jcs(decision) == bytes(payload)
    key(header[4].decode(), space).verify(signature, cbor2.dumps(['Signature1', protected, b'', payload]))
    r_protected, r_unprotected, r_payload, r_signature = cbor2.loads(unprotected[394][0]).value
    r_header = cbor2.loads(r_protected)
    size, index, nodes = cbor2.loads(r_unprotected[396][-1][0])
    assert r_payload is None and r_header[1] == -19 and r_header[395] == 1 and r_header[15][1] == log and index < size
    root = merkle(sha(b'\0' + cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)), index, size, list(nodes))
    key(r_header[4].decode(), log).verify(r_signature, cbor2.dumps(['Signature1', r_protected, b'', root]))
    assert instant(decision['decidedAt']).timestamp() <= r_header[15][6]
    return decision, r_header[15][6]

def score(case):
    """The party-median-1 rule written from the text of section 7.2."""
    end = instant(case['asOf'])
    withdrawn = {r['supersedes'] for r in case['rows'] if 'supersedes' in r and r['daysAgo'] >= 0 and case['rows'][r['supersedes']]['issuer'] == r['issuer']}
    votes, missing = {}, 0
    for i, r in enumerate(case['rows']):
        party = int(r['issuer'].split(':p')[1].split('.')[0])
        listed = party < case['parties'] and (party in case['selected'] if 'selected' in case else True)
        fresh = end - timedelta(days=90) < end - timedelta(days=r['daysAgo']) <= end
        if listed and fresh and i not in withdrawn and r.get('missing'):
            missing += 1
            continue
        if not listed or not fresh or i in withdrawn or r['value'] in (None, 'inconclusive') or 'at' in r:
            continue
        if r.get('relation', 'independent') in ('self', 'affiliated'):
            continue
        votes.setdefault(party, {})[r['experience']] = {'pass': 1, 'fail': 0}.get(r['value'], r['value'])
    out = {'parties': len(votes), 'experiences': len({e for v in votes.values() for e in v}), 'missing': missing}
    if len(votes) >= 3:
        means = sorted(sum(sorted(v.values())) / len(v) for v in votes.values())
        middle = len(means) // 2
        out.update(value=means[middle] if len(means) % 2 else (means[middle - 1] + means[middle]) / 2, low=means[0], high=means[-1])
    return out

def main():
    done = {}
    kinds = {'space': 'space', 'experience': 'experience', 'experience-other': 'experience', 'decision': 'decision', 'score': 'score'}
    for path in sorted((V3 / 'examples').glob('*.json')):
        document, kind = json.loads(path.read_text()), kinds.get(path.stem, 'learning-signal')
        errors = [e.message for e in validator(kind).iter_errors(document)]
        assert not errors, (path.name, errors)
        if 'proof' in document:
            verify(document)
        done['examples'] = done.get('examples', 0) + 1
    for row in load('vectors/signing.json'):
        assert digest(row['canonical'].encode()) == row['digest'] and jcs(json.loads(row['canonical'])) == row['canonical'].encode()
        done['signing'] = done.get('signing', 0) + 1
    for row in load('vectors/commitments.json'):
        assert digest(b'AGTP-PART-v1\0' + bytes.fromhex(row['salt']) + sha(row['utf8'].encode())) == row['commitment']
        done['commitments'] = done.get('commitments', 0) + 1
    log = load('vectors/decisions.json')
    for i, (item, signal) in enumerate(zip(log['items'], log['signals'], strict=True)):
        decision, registered = verify_decision(bytes.fromhex(item['transparent']), log['space'], log['log'])
        assert decision == item['decision'] and decision['seq'] == i + 1 and registered == item['registered']
        assert valid('decision', decision) and decision['digest'] == digest(jcs(bare(signal))) and decision['signal'] == signal['id']
        assert decision['proofDigest'] == digest(jcs(signal['proof'])) and decision['issuer'] == signal['issuer'] and decision['subject'] == signal['credentialSubject']['id']
        assert decision.get('supersedes') == signal['credentialSubject'].get('supersedes', {}).get('digest')
        assert decision['rules'] == digest(jcs(bare(load('examples/space.json'))))
        assert valid('item', {'signal': signal}) and valid('item', {'statement': base64.urlsafe_b64encode(bytes.fromhex(item['transparent'])).decode().rstrip('=')})
        done['decisions'] = done.get('decisions', 0) + 1
    for case in load('vectors/scoring.json'):
        got, expected = score(case), case['expected']
        assert got.keys() == expected.keys() and all(abs(got[k] - expected[k]) <= 1e-9 for k in got), (case['name'], got, expected)
        done['scoring'] = done.get('scoring', 0) + 1
    for row in load('vectors/invalid.json'):
        well_formed = valid(row['schema'], row['document'])
        assert well_formed == (row['reason'] != 'malformed'), row['name']
        try:
            verify(row['document'])
            proven = True
        except (InvalidSignature, ValueError):
            proven = False
        assert proven == (row['reason'] != 'bad-proof'), row['name']
        done['invalid'] = done.get('invalid', 0) + 1
    print(json.dumps(done))

if __name__ == '__main__':
    main()
