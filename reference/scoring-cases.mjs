// Turns a compact case from v3/vectors/scoring.json into the input of partyMedian.
import {contentDigest, digestBytes} from './agtp.mjs';

const parties = numbers => numbers.map(i => ({id: `https://p${i}.example/`, issuers: [`did:web:p${i}.example`]})), upTo = n => Array.from({length: n}, (_, i) => i);
export const expand = (c, space) => {
  const subject = 'urn:air:solver.example:sql:agent', criterion = 'https://space.example/criteria/' + (c.kind === 'verdict' ? 'read-only' : 'accuracy');
  const {proof, ...document} = structuredClone(space), rules = document.credentialSubject;
  rules.admission.evaluators = c.open ? 'open' : parties(upTo(c.parties));
  if (c.open) rules.scoring = []; else rules.scoring[0].criterion = criterion;
  const signals = [];
  for (const [i, r] of c.rows.entries()) signals.push({id: r.id ?? `urn:x:${i}`, issuer: r.issuer, credentialSubject: {id: subject, relation: r.relation ?? 'independent', experience: {digest: digestBytes(Buffer.from(r.experience))},
    ...(r.supersedes !== undefined && {supersedes: {id: signals[r.supersedes].id, digest: contentDigest(signals[r.supersedes])}}),
    judgments: r.value === null ? [] : [{criterion, kind: c.kind ?? 'score', value: r.value, ...(r.at && {at: r.at})}]}});
  const entries = c.rows.map((r, i) => ({
    decision: {decision: 'admitted', seq: i + 1, issuer: r.issuer, subject, digest: contentDigest(signals[i]), supersedes: signals[i].credentialSubject.supersedes?.digest, decidedAt: new Date(Date.parse(c.asOf) - r.daysAgo * 86400000).toISOString()},
    ...(!r.missing && {signal: signals[i]})}));
  return {space: document, entries, query: {subject, criterion, asOf: c.asOf, ...(c.selected && {evaluators: parties(c.selected)}), ...(c.open && {window: 'P90D', minParties: 3})}};
};
