import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';
import { TelemetryLedger } from './service.js';
import { PROTOCOL } from './protocol/envelope.js';
import { jsonBytes } from './protocol/canonical.js';

function sample(device, site, sequence, capturedAt, privateKey) {
  const body = {
    protocol: PROTOCOL,
    device,
    site,
    keyId: 'factory-key',
    sequence,
    capturedAt,
    readings: [{
      time: capturedAt,
      metric: 'surface-temperature',
      unit: 'celsius',
      value: 70 + sequence,
    }],
  };
  return { body, signature: sign(null, jsonBytes(body), privateKey).toString('base64') };
}

function configure(ledger, now, site, device) {
  const keys = generateKeyPairSync('ed25519');
  ledger.registerSite({
    id: site,
    label: site,
    rules: {
      maxAgeMs: 60_000,
      maxFutureMs: 1000,
      maxGap: 10,
      maxPending: 10,
      metrics: [{ metric: 'surface-temperature', unit: 'celsius', minimum: -10, maximum: 150 }],
    },
  });
  ledger.registerDevice({
    id: device,
    site,
    keyId: 'factory-key',
    publicKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    validFrom: now - 120_000,
    validUntil: now + 120_000,
  });
  return keys.privateKey;
}

function demonstrate(path) {
  let now = 1_800_000_000_000;
  const ledger = new TelemetryLedger(path, { clock: () => now });
  const east = configure(ledger, now, 'east', 'east-sensor');
  const west = configure(ledger, now, 'west', 'west-sensor');
  ledger.registerSubscription({ id: 'forecast', label: 'Forecast service', sites: ['east', 'west'] });

  const delayed = ledger.ingest(sample('east-sensor', 'east', 2, now - 1000, east));
  assert.equal(delayed.status, 'pending');
  assert.equal(ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 500 }).status, 'empty');

  const westAccepted = ledger.ingest(sample('west-sensor', 'west', 1, now - 2000, west));
  assert.equal(westAccepted.status, 'released');
  const earlier = sample('east-sensor', 'east', 1, now - 2000, east);
  const recovered = ledger.ingest(earlier);
  assert.deepEqual(recovered.released.map((record) => record.sequence), [1, 2]);
  const replay = ledger.ingest(earlier);
  assert.equal(replay.outcome, 'duplicate');

  const firstLease = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 500 });
  assert.deepEqual(firstLease.payload.map((item) => item.site), ['west', 'east', 'east']);
  const changed = ledger.disableSite({ id: 'west', reason: 'Site isolated for maintenance', expectedRevision: 1 });
  assert.deepEqual(changed.affectedSubscriptions, ['forecast']);
  assert.throws(() => ledger.ack({ id: 'forecast', leaseId: firstLease.id, manifest: firstLease.manifest }));

  now += 10;
  const restarted = new TelemetryLedger(path, { clock: () => now });
  const lease = restarted.lease({ id: 'forecast', maximum: 10, ttlMs: 500 });
  assert.deepEqual(lease.payload.map((item) => item.sequence), [1, 2]);
  assert.ok(lease.payload.every((item) => item.site === 'east'));
  const receipt = restarted.ack({ id: 'forecast', leaseId: lease.id, manifest: lease.manifest });
  assert.equal(receipt.received, 2);
  assert.equal(restarted.backlog('forecast').total, 0);

  return {
    delayed,
    releasedAfterGap: recovered.released,
    duplicate: replay.outcome,
    invalidatedLeases: changed.affectedSubscriptions,
    delivered: lease.payload.map(({ device, sequence, digest }) => ({ device, sequence, digest })),
    receipt,
    state: restarted.status(),
  };
}

function demonstrateRelocation(path) {
  let now = 1_800_000_000_000;
  const ledger = new TelemetryLedger(path, { clock: () => now });
  const eastKey = configure(ledger, now, 'east', 'moving-sensor');
  configure(ledger, now, 'west', 'west-anchor');
  ledger.registerSubscription({ id: 'west-forecast', label: 'West forecast', sites: ['west'] });
  ledger.registerSubscription({ id: 'east-archive', label: 'East archive', sites: ['east'] });

  // East accepts 1, 2 and 4; sequence 3 is still buffered at the old gateway.
  ledger.ingest(sample('moving-sensor', 'east', 1, now - 3000, eastKey));
  ledger.ingest(sample('moving-sensor', 'east', 2, now - 2000, eastKey));
  ledger.ingest(sample('moving-sensor', 'east', 4, now - 1000, eastKey));

  // Authorized relocation: boundary 4, east may backfill sequence 3 until the deadline.
  const relocation = ledger.relocateDevice({
    id: 'move-1',
    device: 'moving-sensor',
    fromSite: 'east',
    toSite: 'west',
    boundary: 4,
    backfillFrom: 3,
    backfillUntil: now + 60_000,
    reason: 'production line rebalanced to west',
    expectedRevision: 1,
  });
  assert.equal(relocation.status, 'active');

  // West batches 5 and 6 deliver while global continuity is still marked incomplete.
  const westBatch = ledger.ingest(sample('moving-sensor', 'west', 5, now - 500, eastKey));
  ledger.ingest(sample('moving-sensor', 'west', 6, now, eastKey));
  assert.equal(westBatch.status, 'released');
  const westLease = ledger.lease({ id: 'west-forecast', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(westLease.items.map((item) => item.sequence), [5, 6]);
  assert.equal(westLease.continuity.state, 'incomplete');
  const westReceipt = ledger.ack({
    id: 'west-forecast', leaseId: westLease.id, manifest: westLease.manifest,
  });

  // Neither gateway may claim the other side's authority.
  assert.equal(ledger.ingest(sample('moving-sensor', 'west', 3, now - 1500, eastKey)).reason,
    'IDENTITY_MISMATCH');

  // The late east buffer arrives through the old gateway and closes the continuity gap.
  const backfill = ledger.ingest(sample('moving-sensor', 'east', 3, now - 1500, eastKey));
  assert.deepEqual(backfill.released.map((item) => item.sequence), [3, 4]);
  assert.equal(ledger.progress('moving-sensor').continuity[0].status, 'completed');

  // The east archive cursor picks up the late local records without skipping them.
  const eastLease = ledger.lease({ id: 'east-archive', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(eastLease.items.map((item) => [item.site, item.sequence]), [
    ['east', 1], ['east', 2], ['east', 3], ['east', 4],
  ]);
  const eastReceipt = ledger.ack({
    id: 'east-archive', leaseId: eastLease.id, manifest: eastLease.manifest,
  });
  assert.equal(ledger.lease({ id: 'west-forecast', maximum: 10, ttlMs: 5000 }).status, 'empty');

  return {
    relocation: { id: relocation.id, boundary: relocation.boundary, missing: relocation.missing },
    westDelivery: westReceipt,
    backfilled: backfill.released,
    eastDelivery: eastReceipt,
    ownership: [1, 3, 5, 6].map((sequence) => ({
      sequence,
      site: ledger.record('moving-sensor', sequence).site,
    })),
    continuity: ledger.progress('moving-sensor').continuity,
  };
}

const directory = mkdtempSync(join(tmpdir(), 'telemetry-trust-demo-'));
try {
  const result = demonstrate(join(directory, 'ledger.json'));
  const relocation = demonstrateRelocation(join(directory, 'relocation.json'));
  console.log(JSON.stringify({ siteIsolation: result, deviceRelocation: relocation }, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
