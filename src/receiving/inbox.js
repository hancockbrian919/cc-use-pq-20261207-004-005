import { summarize, validateEnvelope } from '../protocol/envelope.js';
import { clone, identifier, integer, lookup, requireCondition } from '../protocol/validation.js';
import { completeIfSatisfied } from '../trust/relocation.js';

export class Inbox {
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

  // Watermark and policy context for the segment a sequence belongs to. Each migration
  // boundary splits the stream into an old segment (own contiguous watermark) and the
  // current segment so either side can release without waiting for the other.
  segmentContext(stream, device, sequence) {
    for (let index = device.migrations.length - 1; index >= 0; index--) {
      const migration = device.migrations[index];
      const segment = stream.segments.find((item) => item.id === migration.id);
      if (sequence <= migration.boundary) {
        return { watermark: segment.oldThrough, backfill: migration, segment };
      }
    }
    // The current segment is the newest boundary whose own range starts after it and ends
    // at the next boundary (or open-ended for the most recent migration).
    const lastSegment = stream.segments.at(-1);
    return { watermark: lastSegment ? lastSegment.newThrough : stream.through, backfill: null, segment: lastSegment };
  }

  recordAttempt(summary, decision, now) {
    const entry = {
      id: this.state.nextAttempt++,
      receivedAt: now,
      summary: clone(summary),
      ...clone(decision),
    };
    this.state.attempts.push(entry);
    return clone(entry);
  }

  rejected(summary, reason, now, evidence, envelope) {
    const result = { outcome: 'rejected', reason };
    if (evidence) {
      result.evidence = evidence;
      result.quarantined = true;
    }
    const attempt = this.recordAttempt(summary, result, now);
    if (envelope && evidence) {
      this.state.quarantine[attempt.id] = {
        attemptId: attempt.id,
        envelope: clone(envelope),
        evidence: clone(evidence),
        reason,
      };
    }
    return attempt;
  }

  ingest(envelope, now) {
    validateEnvelope(envelope);
    const summary = summarize(envelope);
    const stream = this.state.streams[summary.device];
    const previous = stream && stream.records[summary.sequence];
    if (previous && previous.digest === summary.digest) {
      return this.recordAttempt(summary, {
        outcome: 'duplicate',
        recordId: previous.id,
        status: previous.status,
      }, now);
    }

    const auth = this.registry.inspect(envelope, now);
    if (!auth.allowed) {
      return this.rejected(summary, auth.reason, now, auth.evidence, envelope);
    }
    const device = this.state.devices[summary.device];
    const current = this.streamFor(summary.device);
    const context = this.segmentContext(current, device, summary.sequence);
    if (previous) {
      return this.rejected(summary, 'SEQUENCE_CONFLICT', now, auth.evidence, envelope);
    }
    if (summary.sequence <= context.watermark) {
      return this.rejected(summary, 'SEQUENCE_ALREADY_CLOSED', now, auth.evidence, envelope);
    }
    const ahead = summary.sequence - context.watermark - 1;
    if (ahead > auth.rules.maxGap) {
      return this.rejected(summary, 'GAP_EXCEEDS_POLICY', now, auth.evidence, envelope);
    }
    const pendingInSegment = Object.values(current.records)
      .filter((record) => record.status === 'pending'
        && this.segmentContext(current, device, record.sequence).backfill === context.backfill).length;
    if (ahead > 0 && pendingInSegment >= auth.rules.maxPending) {
      return this.rejected(summary, 'PENDING_LIMIT_REACHED', now, auth.evidence, envelope);
    }

    // Compare against both accepted neighbors; arrival order must not change the capture chronology.
    const earlier = this.neighbor(current, summary.sequence, -1);
    const later = this.neighbor(current, summary.sequence, 1);
    if ((earlier && earlier.capturedAt > summary.capturedAt)
        || (later && later.capturedAt < summary.capturedAt)) {
      return this.rejected(summary, 'CAPTURE_ORDER_CONFLICT', now, auth.evidence, envelope);
    }
    const record = {
      ...summary,
      id: this.state.nextRecord++,
      receivedAt: now,
      envelope: clone(envelope),
      evidence: clone(auth.evidence),
      status: 'pending',
      releasedAt: null,
      releaseIndex: null,
    };
    current.records[record.sequence] = record;
    current.pending++;
    const released = this.releaseContiguous(current, now);
    for (const migration of device.migrations) {
      completeIfSatisfied(this.state, migration, now);
    }
    return this.recordAttempt(summary, {
      outcome: 'accepted',
      recordId: record.id,
      status: record.status,
      evidence: record.evidence,
      released,
    }, now);
  }

  neighbor(stream, sequence, direction) {
    let result;
    for (const record of Object.values(stream.records)) {
      if (direction === -1 && record.sequence < sequence
          && (!result || record.sequence > result.sequence)) {
        result = record;
      }
      if (direction === 1 && record.sequence > sequence
          && (!result || record.sequence < result.sequence)) {
        result = record;
      }
    }
    return result;
  }

  publish(record, stream, now) {
    record.status = 'released';
    record.releasedAt = now;
    record.releaseIndex = this.state.nextRelease++;
    this.state.released.push({ device: stream.device, sequence: record.sequence });
    stream.pending--;
    return {
      recordId: record.id,
      sequence: record.sequence,
      releaseIndex: record.releaseIndex,
    };
  }

  releaseContiguous(stream, now) {
    const released = [];
    const device = this.state.devices[stream.device];
    if (!stream.segments.length) {
      let next = stream.records[stream.through + 1];
      while (next && next.status === 'pending') {
        const entry = this.publish(next, stream, now);
        stream.through = next.sequence;
        stream.lastCapturedAt = next.capturedAt;
        released.push(entry);
        next = stream.records[stream.through + 1];
      }
      return released;
    }

    // Advance every old segment independently: late backfill releases without touching
    // the new-site watermark, and contiguous west batches release before the gap closes.
    for (const segment of stream.segments) {
      let next = stream.records[segment.oldThrough + 1];
      while (next && next.status === 'pending' && next.sequence <= segment.boundary) {
        released.push(this.publish(next, stream, now));
        segment.oldThrough = next.sequence;
        next = stream.records[segment.oldThrough + 1];
      }
    }

    // Advance the current (new-site) segment watermark independently of old gaps.
    const lastSegment = stream.segments.at(-1);
    let next = stream.records[lastSegment.newThrough + 1];
    while (next && next.status === 'pending') {
      released.push(this.publish(next, stream, now));
      lastSegment.newThrough = next.sequence;
      next = stream.records[lastSegment.newThrough + 1];
    }

    // The global contiguous prefix can advance across an already satisfied boundary.
    // It never jumps a missing sequence, so incomplete migrations keep it at the gap.
    let probe = stream.records[stream.through + 1];
    while (probe && probe.status === 'released') {
      stream.through = probe.sequence;
      stream.lastCapturedAt = probe.capturedAt;
      probe = stream.records[stream.through + 1];
    }
    return released;
  }

  progress(device) {
    identifier(device, 'device');
    this.registry.device(device);
    const stream = this.state.streams[device];
    if (!stream) {
      return {
        device, through: 0, pending: [], missing: [], lastCapturedAt: null,
        currentSite: this.state.devices[device].site, continuity: [],
      };
    }
    const pending = Object.values(stream.records)
      .filter((record) => record.status === 'pending')
      .map((record) => record.sequence)
      .sort((a, b) => a - b);
    const missing = [];
    let cursor = stream.through + 1;
    for (const seq of pending) {
      if (cursor < seq) {
        missing.push({ from: cursor, to: seq - 1 });
      }
      cursor = seq + 1;
    }
    const entry = this.state.devices[device];
    const continuity = entry.migrations.map((migration) => {
      const segment = stream.segments.find((item) => item.id === migration.id);
      const oldThrough = segment?.oldThrough ?? 0;
      const oldMissing = [];
      if (oldThrough < migration.boundary) {
        const oldPending = new Set(pending.filter((sequence) => sequence <= migration.boundary));
        let mark = oldThrough + 1;
        for (const sequence of [...oldPending].sort((a, b) => a - b)) {
          if (mark < sequence) {
            oldMissing.push({ from: mark, to: sequence - 1 });
          }
          mark = sequence + 1;
        }
        if (mark <= migration.boundary) {
          oldMissing.push({ from: mark, to: migration.boundary });
        }
      }
      return {
        id: migration.id,
        status: migration.status,
        fromSite: migration.fromSite,
        toSite: migration.toSite,
        boundary: migration.boundary,
        backfillFrom: migration.backfillFrom,
        backfillUntil: migration.backfillUntil,
        oldThrough,
        newThrough: segment?.newThrough ?? migration.boundary,
        missing: oldMissing,
        complete: migration.status === 'completed',
      };
    });
    return {
      device,
      through: stream.through,
      pending,
      missing,
      lastCapturedAt: stream.lastCapturedAt,
      currentSite: entry.site,
      continuity,
    };
  }

  record(device, sequence) {
    identifier(device, 'device');
    integer(sequence, 'sequence', 1);
    const stream = lookup(this.state.streams, device, 'device stream');
    return clone(lookup(stream.records, sequence, 'record'));
  }

  releasedAfter(index, sites, maximum) {
    integer(index, 'release index');
    integer(maximum, 'maximum', 1, 1000);
    const siteSet = new Set(sites);
    const result = [];
    for (let offset = index; offset < this.state.released.length; offset++) {
      const location = this.state.released[offset];
      const stream = this.state.streams[location.device];
      const record = stream.records[location.sequence];
      if (siteSet.has(record.site)) {
        result.push(clone(record));
      }
      if (result.length === maximum) {
        break;
      }
    }
    return result;
  }

  attempts(query = {}) {
    if (query.device !== undefined) {
      identifier(query.device, 'device');
    }
    if (query.outcome !== undefined) {
      requireCondition(['accepted', 'rejected', 'duplicate'].includes(query.outcome),
        'INVALID_INPUT', 'invalid outcome filter');
    }
    const after = query.after ?? 0;
    const limit = query.limit ?? 100;
    integer(after, 'after');
    integer(limit, 'limit', 1, 1000);
    return this.state.attempts
      .filter((item) => item.id > after && (query.device === undefined || item.summary.device === query.device)
        && (query.outcome === undefined || item.outcome === query.outcome))
      .slice(0, limit)
      .map(clone);
  }

  quarantine(id) {
    integer(id, 'attempt id', 1);
    return clone(lookup(this.state.quarantine, id, 'quarantined envelope'));
  }

  status() {
    const counter = { accepted: 0, rejected: 0, duplicate: 0 };
    const reasons = {};
    for (const attempt of this.state.attempts) {
      counter[attempt.outcome]++;
      if (attempt.reason) {
        reasons[attempt.reason] = (reasons[attempt.reason] ?? 0) + 1;
      }
    }
    const streams = Object.keys(this.state.streams).sort().map((device) => this.progress(device));
    return {
      attempts: counter,
      rejectionReasons: reasons,
      quarantined: Object.keys(this.state.quarantine).length,
      released: this.state.released.length,
      streams,
    };
  }
}
