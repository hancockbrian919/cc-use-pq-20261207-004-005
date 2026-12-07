import {
  fields, identifier, integer, text, timestamp, lookup, clone, requireCondition,
} from '../protocol/validation.js';

// Returns true once every old-segment sequence up to the boundary has been released.
export function oldSegmentSatisfied(state, migration) {
  const stream = state.streams[migration.device];
  if (!stream) {
    return false;
  }
  const segment = stream.segments?.find((item) => item.id === migration.id);
  return Boolean(segment && segment.oldThrough >= migration.boundary);
}

// Marks an active migration complete when its old segment has been fully delivered.
// Returns true when the migration transitioned to the completed state.
export function completeIfSatisfied(state, migration, now) {
  if (migration.status === 'active' && oldSegmentSatisfied(state, migration)) {
    migration.status = 'completed';
    migration.completedAt = now;
    state.devices[migration.device].revision++;
    return true;
  }
  return false;
}

export class Relocation {
  constructor(state, registry) {
    this.state = state;
    this.registry = registry;
  }

  streamFor(device) {
    if (!Object.hasOwn(this.state.streams, device)) {
      this.state.streams[device] = {
        device,
        through: 0,
        lastCapturedAt: null,
        records: {},
        pending: 0,
        segments: [],
      };
    } else if (!this.state.streams[device].segments) {
      // Streams created before relocation support existed never cross a boundary.
      this.state.streams[device].segments = [];
    }
    return this.state.streams[device];
  }

  register(input, now) {
    fields(input, ['id', 'device', 'fromSite', 'toSite', 'boundary', 'backfillFrom', 'backfillUntil',
      'reason', 'expectedRevision']);
    const id = identifier(input.id, 'relocation');
    const device = lookup(this.state.devices, identifier(input.device, 'device'), 'device');
    const fromSite = lookup(this.state.sites, identifier(input.fromSite, 'fromSite'), 'site');
    const toSite = lookup(this.state.sites, identifier(input.toSite, 'toSite'), 'site');
    integer(input.expectedRevision, 'expectedRevision', 1);
    integer(input.boundary, 'boundary', 1);
    integer(input.backfillFrom, 'backfillFrom', 1);
    timestamp(input.backfillUntil, 'backfillUntil');
    text(input.reason, 'reason');
    requireCondition(device.revision === input.expectedRevision, 'CONFLICT', 'device revision changed');
    requireCondition(device.revokedAt === null, 'CONFLICT', 'device is revoked');
    requireCondition(device.site === fromSite.id, 'CONFLICT', 'device is not registered at fromSite');
    requireCondition(toSite.id !== fromSite.id, 'CONFLICT', 'fromSite and toSite must differ');
    requireCondition(fromSite.active && toSite.active, 'CONFLICT', 'a site involved in relocation is disabled');
    requireCondition(!device.migrations.some((migration) => migration.status === 'active'),
      'CONFLICT', 'device already has an active relocation');
    requireCondition(!device.migrations.some((migration) => migration.id === id),
      'CONFLICT', 'relocation id already used');
    requireCondition(input.backfillFrom <= input.boundary + 1, 'INVALID_INPUT',
      'backfillFrom must not exceed the sequence after the boundary');
    requireCondition(input.backfillUntil > now, 'INVALID_INPUT', 'backfillUntil must be in the future');

    const stream = this.streamFor(device.id);
    const highest = stream ? Math.max(0, ...Object.keys(stream.records).map(Number)) : 0;
    requireCondition(input.boundary >= highest, 'CONFLICT',
      'boundary cannot precede already accepted sequences');
    // A migration starts where the device actually continues; the authorized backfill
    // range begins immediately after the already contiguous prefix and ends at the boundary.
    requireCondition(input.backfillFrom === stream.through + 1,
      'INVALID_INPUT', 'backfillFrom must equal the next sequence after the contiguous watermark');

    const migration = {
      id,
      device: device.id,
      fromSite: fromSite.id,
      toSite: toSite.id,
      boundary: input.boundary,
      backfillFrom: input.backfillFrom,
      backfillUntil: input.backfillUntil,
      reason: input.reason,
      authorizedAt: now,
      completedAt: null,
      status: 'active',
    };
    device.migrations.push(migration);
    device.site = toSite.id;

    // The new segment starts virtually at the boundary: its first own sequence is boundary + 1.
    stream.segments.push({
      id,
      boundary: migration.boundary,
      oldThrough: stream.through,
      newThrough: migration.boundary,
    });

    // Exactly one revision bump per transaction, whether the migration finishes at once or not.
    if (!completeIfSatisfied(this.state, migration, now)) {
      device.revision++;
    }
    return this.view(migration);
  }

  complete(input, now) {
    fields(input, ['id', 'device']);
    identifier(input.id, 'relocation');
    const device = lookup(this.state.devices, identifier(input.device, 'device'), 'device');
    const migration = device.migrations.find((item) => item.id === input.id);
    requireCondition(migration, 'NOT_FOUND', 'relocation not found', { id: input.id });
    requireCondition(migration.status === 'active', 'CONFLICT', 'relocation is not active');
    requireCondition(oldSegmentSatisfied(this.state, migration), 'CONFLICT',
      'old segment still has missing sequences');
    completeIfSatisfied(this.state, migration, now);
    return this.view(migration);
  }

  // Continuity description for one device, covering every migration still visible.
  continuity(deviceId) {
    const device = lookup(this.state.devices, deviceId, 'device');
    const stream = this.state.streams[deviceId];
    return device.migrations.map((migration) => {
      const segment = stream?.segments?.find((item) => item.id === migration.id);
      const oldThrough = segment?.oldThrough ?? 0;
      const missing = [];
      if (oldThrough < migration.boundary) {
        const pending = new Set((stream ? Object.values(stream.records) : [])
          .filter((record) => record.status === 'pending' && record.sequence <= migration.boundary)
          .map((record) => record.sequence));
        let cursor = oldThrough + 1;
        for (const sequence of [...pending].sort((a, b) => a - b)) {
          if (cursor < sequence) {
            missing.push({ from: cursor, to: sequence - 1 });
          }
          cursor = sequence + 1;
        }
        if (cursor <= migration.boundary) {
          missing.push({ from: cursor, to: migration.boundary });
        }
      }
      return {
        id: migration.id,
        fromSite: migration.fromSite,
        toSite: migration.toSite,
        boundary: migration.boundary,
        backfillFrom: migration.backfillFrom,
        backfillUntil: migration.backfillUntil,
        status: migration.status,
        authorizedAt: migration.authorizedAt,
        completedAt: migration.completedAt,
        oldThrough,
        missing,
      };
    });
  }

  view(migration) {
    return clone({
      ...migration,
      missing: this.continuity(migration.device).find((item) => item.id === migration.id)?.missing ?? [],
    });
  }

  list(device) {
    if (device !== undefined) {
      lookup(this.state.devices, identifier(device, 'device'), 'device');
    }
    return Object.values(this.state.devices)
      .filter((entry) => device === undefined || entry.id === device)
      .flatMap((entry) => this.continuity(entry.id))
      .sort((a, b) => a.authorizedAt - b.authorizedAt || a.id.localeCompare(b.id));
  }
}
