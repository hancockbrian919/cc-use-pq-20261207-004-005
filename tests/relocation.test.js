import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyEnvelope } from '../src/protocol/envelope.js';
import { digest } from '../src/protocol/canonical.js';
import {
  environment, addSite, addDevice, envelope, rules, subscribe, lease, ack, NOW,
} from './support.js';

function twoSites(ledger) {
  addSite(ledger, 'east');
  addSite(ledger, 'west');
}

function relocate(ledger, device, overrides = {}) {
  return ledger.relocateDevice({
    id: 'rel-1',
    device: device.id,
    fromSite: 'east',
    toSite: 'west',
    boundary: 4,
    backfillFrom: 3,
    backfillUntil: NOW + 50_000,
    reason: 'line rebalance',
    expectedRevision: 1,
    ...overrides,
  });
}

test('relocation registers an authorized boundary while preserving device identity and key', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  const result = relocate(ledger, device);
  assert.equal(result.status, 'active');
  assert.deepEqual(result.missing, [{ from: 3, to: 3 }]);
  const stored = ledger.device('sensor');
  assert.equal(stored.site, 'west');
  assert.equal(stored.revision, 2);
  assert.equal(stored.migrations[0].id, 'rel-1');
  assert.equal(stored.migrations[0].boundary, 4);
  // Existing accepted records keep their old-site ownership and evidence.
  assert.equal(ledger.record('sensor', 1).site, 'east');
  assert.equal(ledger.record('sensor', 2).site, 'east');
  assert.equal(ledger.record('sensor', 4).site, 'east');
  assert.throws(() => relocate(ledger, device), { code: 'CONFLICT' });
});

test('a no-gap relocation completes immediately with a single revision increment', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  const result = relocate(ledger, device, { boundary: 2, backfillFrom: 3 });
  assert.equal(result.status, 'completed');
  assert.equal(result.completedAt, NOW);
  assert.equal(ledger.device('sensor').revision, 2);
  const accepted = ledger.ingest(envelope(device, 3, { site: 'west' }));
  assert.equal(accepted.status, 'released');
  assert.equal(ledger.record('sensor', 3).site, 'west');
});

test('west contiguous batches release and deliver before the old-site gap is repaired', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'west-only', ['west']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  assert.equal(ledger.ingest(envelope(device, 5, { site: 'west' })).status, 'released');
  assert.equal(ledger.ingest(envelope(device, 6, { site: 'west' })).status, 'released');

  const progress = ledger.progress('sensor');
  assert.equal(progress.through, 2); // global prefix blocked at the east gap
  assert.deepEqual(progress.pending, [4]);
  const marker = progress.continuity[0];
  assert.equal(marker.status, 'active');
  assert.equal(marker.complete, false);
  assert.equal(marker.newThrough, 6);
  assert.deepEqual(marker.missing, [{ from: 3, to: 3 }]);

  const delivery = lease(ledger, 'west-only');
  assert.deepEqual(delivery.items.map((item) => item.sequence), [5, 6]);
  assert.ok(delivery.items.every((item) => item.site === 'west'));
  assert.equal(delivery.continuity.state, 'incomplete');
  assert.equal(delivery.continuity.migrations[0].id, 'rel-1');
  const receipt = ack(ledger, 'west-only', delivery);
  assert.equal(receipt.cursor, delivery.through);
});

test('neither site can claim the other segment and sequence conflicts never overwrite', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  ledger.ingest(envelope(device, 5, { site: 'west' }));

  assert.equal(ledger.ingest(envelope(device, 3, { site: 'west' })).reason, 'IDENTITY_MISMATCH');
  assert.equal(ledger.ingest(envelope(device, 5, { site: 'east' })).reason, 'IDENTITY_MISMATCH');

  const original = envelope(device, 3);
  const conflicting = envelope(device, 3, {
    capturedAt: NOW - 500,
    readings: [{ time: NOW - 500, metric: 'pressure', unit: 'kpa', value: 88 }],
  });
  const decision = ledger.ingest(conflicting);
  assert.equal(decision.reason, 'CAPTURE_ORDER_CONFLICT');
  assert.equal(decision.quarantined, true);
  assert.deepEqual(ledger.quarantine(decision.id).envelope, conflicting);
  const repaired = ledger.ingest(original);
  assert.equal(repaired.outcome, 'accepted');
  assert.deepEqual(ledger.record('sensor', 3).envelope, original);
  assert.notEqual(ledger.record('sensor', 3).digest, digest(conflicting));
});

test('late old-site backfill completes continuity without re-delivering west batches', (t) => {
  const { ledger, reopen } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'east-only', ['east']);
  subscribe(ledger, 'west-only', ['west']);
  subscribe(ledger, 'all', ['east', 'west']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  ledger.ingest(envelope(device, 5, { site: 'west' }));
  ledger.ingest(envelope(device, 6, { site: 'west' }));

  const westLease = lease(ledger, 'west-only');
  ack(ledger, 'west-only', westLease);
  const eastFirst = lease(ledger, 'east-only');
  assert.deepEqual(eastFirst.items.map((item) => item.sequence), [1, 2]);
  ack(ledger, 'east-only', eastFirst);

  // The gap arrives late through the old gateway.
  const backfill = ledger.ingest(envelope(device, 3));
  assert.deepEqual(backfill.released.map((item) => item.sequence), [3, 4]);
  const progress = ledger.progress('sensor');
  assert.equal(progress.through, 6);
  assert.equal(progress.continuity[0].status, 'completed');
  assert.equal(ledger.relocations('sensor')[0].status, 'completed');

  // East cursor does not skip the late local records; west is not delivered a first batch again.
  const eastNext = lease(ledger, 'east-only');
  assert.deepEqual(eastNext.items.map((item) => item.sequence), [3, 4]);
  assert.ok(eastNext.items.every((item) => item.site === 'east'));
  ack(ledger, 'east-only', eastNext);
  assert.equal(lease(ledger, 'west-only').status, 'empty');
  assert.equal(lease(ledger, 'east-only').status, 'empty');

  const allDelivery = lease(ledger, 'all');
  assert.deepEqual(allDelivery.items.map((item) => [item.site, item.sequence]), [
    ['east', 1], ['east', 2], ['west', 5], ['west', 6], ['east', 3], ['east', 4],
  ]);
  assert.equal(allDelivery.continuity.state, 'complete');
  // Reload from disk: the completed migration and ownership survive persistence.
  const restarted = reopen();
  assert.equal(restarted.progress('sensor').continuity[0].status, 'completed');
  assert.equal(restarted.record('sensor', 3).site, 'east');
  assert.equal(restarted.record('sensor', 5).site, 'west');
});

test('a west-only subscriber cannot read east-only telemetry through continuity or leases', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'west-only', ['west']);
  subscribe(ledger, 'east-only', ['east']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  ledger.ingest(envelope(device, 5, { site: 'west' }));

  const west = lease(ledger, 'west-only');
  assert.deepEqual(west.items.map((item) => item.sequence), [5]);
  assert.equal(west.continuity.state, 'incomplete');
  // The west marker exposes only continuation metadata, never east originals.
  assert.equal(west.continuity.migrations[0].fromSite, 'east');
  assert.equal(west.continuity.migrations[0].toSite, 'west');
  const payload = west.payload[0];
  assert.equal(verifyEnvelope(payload.envelope, device.publicKey), true);
  assert.equal(payload.envelope.body.site, 'west');

  const east = lease(ledger, 'east-only');
  assert.deepEqual(east.items.map((item) => item.sequence), [1, 2]);
  // An east-only client sees no migration continuation for a device now at west.
  assert.equal(east.continuity.state, 'complete');
  assert.deepEqual(east.continuity.migrations, []);
});

test('completing a migration through backfill bumps the device revision exactly once', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  assert.equal(ledger.device('sensor').revision, 2);
  ledger.ingest(envelope(device, 3));
  assert.equal(ledger.device('sensor').revision, 3);
  assert.equal(ledger.progress('sensor').continuity[0].status, 'completed');
  // Replaying the backfill after completion stays a duplicate without another revision bump.
  assert.equal(ledger.ingest(envelope(device, 3)).outcome, 'duplicate');
  assert.equal(ledger.device('sensor').revision, 3);
});

test('backfill outside the authorized deadline or range is quarantined without advancing state', (t) => {
  const { ledger, advance } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device, { backfillUntil: NOW + 1000 });
  ledger.ingest(envelope(device, 5, { site: 'west' }));
  advance(2000);
  const expired = ledger.ingest(envelope(device, 3));
  assert.equal(expired.reason, 'BACKFILL_WINDOW_CLOSED');
  assert.equal(expired.quarantined, true);
  assert.equal(ledger.progress('sensor').through, 2);
  assert.equal(ledger.progress('sensor').continuity[0].status, 'active');
  assert.throws(() => ledger.completeRelocation({ id: 'rel-1', device: 'sensor' }),
    { code: 'CONFLICT' });
  // West delivery remains safe even though the old segment never finishes.
  advance(1);
  const later = ledger.ingest(envelope(device, 6, { site: 'west' }));
  assert.equal(later.status, 'released');
});

test('isolating the old site keeps identity continuation and new-site delivery working', (t) => {
  const { ledger, reopen } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'west-only', ['west']);
  subscribe(ledger, 'all', ['east', 'west']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  ledger.ingest(envelope(device, 5, { site: 'west' }));
  const inFlight = lease(ledger, 'all');
  assert.ok(inFlight.items.some((item) => item.site === 'east'));

  const disabled = ledger.disableSite({ id: 'east', expectedRevision: 1, reason: 'isolate east' });
  assert.deepEqual(disabled.affectedSubscriptions, ['all']);
  assert.equal(ledger.ingest(envelope(device, 3)).reason, 'SITE_DISABLED');

  const restarted = reopen();
  // Queries describing real continuation still answer.
  const progress = restarted.progress('sensor');
  assert.equal(progress.currentSite, 'west');
  assert.equal(progress.continuity[0].status, 'active');
  assert.equal(restarted.device('sensor').site, 'west');
  // West keeps receiving and delivering.
  assert.equal(restarted.ingest(envelope(device, 6, { site: 'west' })).status, 'released');
  const westDelivery = lease(restarted, 'west-only');
  assert.deepEqual(westDelivery.items.map((item) => item.sequence), [5, 6]);
  assert.equal(westDelivery.continuity.state, 'incomplete');
  // The all-site lease containing east data was cancelled; only west data remains leasable.
  assert.throws(() => ack(restarted, 'all', inFlight), { code: 'CONFLICT' });
  const safe = lease(restarted, 'all');
  assert.ok(safe.items.every((item) => item.site === 'west'));
});

test('historical queries preserve signed originals, ownership and receipt attribution', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'east-only', ['east']);
  subscribe(ledger, 'west-only', ['west']);
  ledger.ingest(envelope(device, 1));
  const eastLease = lease(ledger, 'east-only');
  const eastReceipt = ack(ledger, 'east-only', eastLease);
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  ledger.ingest(envelope(device, 5, { site: 'west' }));
  const westLease = lease(ledger, 'west-only');
  const westReceipt = ack(ledger, 'west-only', westLease);

  // Historical receipts keep their business attribution after the site change.
  const eastHistory = ledger.history('east-only');
  const westHistory = ledger.history('west-only');
  assert.equal(eastHistory[0].status, 'acknowledged');
  assert.equal(westHistory[0].status, 'acknowledged');
  assert.equal(eastReceipt.leaseId, eastHistory[0].id);
  assert.equal(westReceipt.leaseId, westHistory[0].id);

  // Original signed envelopes remain verifiable under the unchanged device key.
  const oldRecord = ledger.record('sensor', 1);
  const newRecord = ledger.record('sensor', 5);
  assert.equal(verifyEnvelope(oldRecord.envelope, device.publicKey), true);
  assert.equal(verifyEnvelope(newRecord.envelope, device.publicKey), true);
  assert.equal(oldRecord.evidence.segment, null);
  assert.equal(oldRecord.evidence.segmentKind, null);
  assert.equal(newRecord.evidence.segment, 'rel-1');
  assert.equal(newRecord.evidence.segmentKind, 'continuation');
  assert.equal(oldRecord.digest, digest(oldRecord.envelope));
  assert.equal(newRecord.digest, digest(newRecord.envelope));

  // Attempt history records both sides and rejection outcomes for the same device.
  const attempts = ledger.attempts({ device: 'sensor' });
  assert.ok(attempts.some((item) => item.outcome === 'accepted'));
  assert.deepEqual(ledger.relocations().map((item) => item.id), ['rel-1']);
});

test('relocation input is validated against registry and revision state', (t) => {
  const { ledger } = environment(t);
  twoSites(ledger);
  const device = addDevice(ledger, 'east', 'sensor');
  const base = {
    id: 'rel-1', device: device.id, fromSite: 'east', toSite: 'west',
    boundary: 1, backfillFrom: 1, backfillUntil: NOW + 1000, reason: 'x', expectedRevision: 1,
  };
  assert.throws(() => ledger.relocateDevice({ ...base, expectedRevision: 9 }), { code: 'CONFLICT' });
  assert.throws(() => ledger.relocateDevice({ ...base, fromSite: 'west' }), { code: 'CONFLICT' });
  assert.throws(() => ledger.relocateDevice({ ...base, toSite: 'east' }), { code: 'CONFLICT' });
  assert.throws(() => ledger.relocateDevice({ ...base, backfillUntil: NOW - 1 }),
    { code: 'INVALID_INPUT' });
  assert.throws(() => ledger.relocateDevice({ ...base, device: 'unknown' }), { code: 'NOT_FOUND' });
  assert.deepEqual(ledger.relocations(), []);
  assert.equal(ledger.audit().length, 3); // two sites + device registration, no relocation event
});

test('a second relocation chains ownership while retaining every prior segment', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  addSite(ledger, 'west');
  addSite(ledger, 'north');
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  relocate(ledger, device, { boundary: 2, backfillFrom: 3 });
  ledger.ingest(envelope(device, 3, { site: 'west' }));
  ledger.ingest(envelope(device, 5, { site: 'west' })); // gap at 4
  const second = ledger.relocateDevice({
    id: 'rel-2', device: 'sensor', fromSite: 'west', toSite: 'north',
    boundary: 5, backfillFrom: 4, backfillUntil: NOW + 30_000,
    reason: 'second move', expectedRevision: 2,
  });
  assert.equal(second.status, 'active');
  assert.equal(ledger.device('sensor').site, 'north');
  assert.equal(ledger.ingest(envelope(device, 6, { site: 'north' })).status, 'released');
  assert.equal(ledger.record('sensor', 1).site, 'east');
  assert.equal(ledger.record('sensor', 3).site, 'west');
  assert.equal(ledger.record('sensor', 5).site, 'west');
  assert.equal(ledger.record('sensor', 6).site, 'north');
  // Backfill through the west old gateway repairs the west segment.
  const repaired = ledger.ingest(envelope(device, 4, { site: 'west' }));
  assert.deepEqual(repaired.released.map((item) => item.sequence), [4, 5]);
  const continuity = ledger.progress('sensor').continuity;
  assert.deepEqual(continuity.map((item) => item.status), ['completed', 'completed']);
  assert.equal(ledger.progress('sensor').through, 6);
});

test('site policy still governs the new segment while backfill keeps old-site metrics', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east', rules());
  addSite(ledger, 'west', rules({
    metrics: [{ metric: 'pressure', unit: 'kpa', minimum: 0, maximum: 200 }],
  }));
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  ledger.ingest(envelope(device, 4));
  relocate(ledger, device);
  // West policy does not define temperature: new-site reading rejected on west rules.
  const wrongMetric = ledger.ingest(envelope(device, 5, { site: 'west' }));
  assert.equal(wrongMetric.reason, 'UNKNOWN_METRIC');
  assert.equal(wrongMetric.evidence.site, 'west');
  // Old-site backfill still uses east metric policy, not west's.
  const backfill = ledger.ingest(envelope(device, 3));
  assert.equal(backfill.outcome, 'accepted');
  assert.equal(ledger.record('sensor', 3).site, 'east');
});
