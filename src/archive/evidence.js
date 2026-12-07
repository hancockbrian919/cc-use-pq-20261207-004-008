import { verify } from 'node:crypto';
import { ArchiveStore } from '../storage/archive-store.js';
import { digest, jsonBytes } from '../protocol/canonical.js';
import { parsePublicKey } from '../protocol/envelope.js';
import {
  fields, identifier, integer, text, lookup, requireCondition, clone,
} from '../protocol/validation.js';

const DEFAULT_BATCH = 100;
const MAX_BATCH = 1000;

// Entry identity is globally unique across kinds so a segment can mix records
// and quarantined material while every entry stays addressable.
function recordEntryId(record) {
  return 'record-' + record.id;
}

function quarantineEntryId(item) {
  return 'quarantine-' + item.attemptId;
}

export class EvidenceArchive {
  constructor(state, registry, inbox, subscriptions, stores, hooks = null) {
    this.state = state;
    this.registry = registry;
    this.inbox = inbox;
    this.subscriptions = subscriptions;
    // Map of root id -> ArchiveStore, injected by the service so the same
    // offline roots survive ledger restarts.
    this.stores = stores;
    // Test seam: { afterCopy(job, now) } runs inside the pump transaction after
    // durable copies commit but before online eviction.
    this.hooks = hooks;
  }

  storeFor(rootId) {
    const store = this.stores.get(rootId);
    requireCondition(store, 'ARCHIVE_UNAVAILABLE', 'archive root is not attached to this process', { rootId });
    return store;
  }

  registerRoot(input, now) {
    fields(input, ['id', 'label', 'path']);
    const id = identifier(input.id, 'archive root');
    text(input.label, 'label');
    text(input.path, 'path', 4096);
    requireCondition(!Object.hasOwn(this.state.archiveRoots, id), 'CONFLICT', 'archive root already exists');
    const root = {
      id,
      label: input.label,
      path: input.path,
      createdAt: now,
    };
    this.state.archiveRoots[id] = root;
    this.stores.set(id, new ArchiveStore(input.path));
    return clone(root);
  }

  listRoots() {
    return Object.values(this.state.archiveRoots).map(clone).sort((a, b) => a.id.localeCompare(b.id));
  }

  // A released record is deliverable history. It may only leave online storage
  // once every active subscription that can still claim it has already moved
  // its cursor past it, and no live lease is holding it. An already-copied
  // record still keeps its online original until these obligations clear.
  recordBlockers(record) {
    const blockers = [];
    if (record.archived) {
      blockers.push('ALREADY_ARCHIVED');
    }
    if (record.status !== 'released') {
      blockers.push('NOT_RELEASED');
      return blockers;
    }
    for (const subscription of Object.values(this.state.subscriptions)) {
      if (!subscription.sites.includes(record.site)) {
        continue;
      }
      if (!subscription.active) {
        // Deactivated subscriptions can never claim more data; their receipts stay queryable.
        continue;
      }
      if (subscription.cursor < record.releaseIndex) {
        blockers.push({ reason: 'SUBSCRIPTION_UNDELIVERED', subscription: subscription.id });
      }
      const lease = this.subscriptions.active(subscription);
      if (lease && lease.items.some((item) => item.recordId === record.id)) {
        blockers.push({ reason: 'LEASE_IN_FLIGHT', subscription: subscription.id, leaseId: lease.id });
      }
    }
    return blockers;
  }

  quarantineBlockers(item) {
    if (item.archived) {
      return ['ALREADY_ARCHIVED'];
    }
    return item.status === 'resolved' ? [] : ['QUARANTINE_OPEN'];
  }

  // Candidate determination is a pure read: it reports both what could be
  // archived now and exactly what holds the rest back. Nothing mutates here.
  plan(input = {}) {
    fields(input, [], ['rootId', 'site', 'limit']);
    if (input.rootId !== undefined) {
      identifier(input.rootId, 'rootId');
      lookup(this.state.archiveRoots, input.rootId, 'archive root');
    }
    if (input.site !== undefined) {
      identifier(input.site, 'site');
      lookup(this.state.sites, input.site, 'site');
    }
    const limit = input.limit ?? MAX_BATCH;
    integer(limit, 'limit', 1, MAX_BATCH);
    const candidates = [];
    const blocked = [];
    for (const location of this.state.released) {
      const record = this.state.streams[location.device].records[location.sequence];
      if (input.site !== undefined && record.site !== input.site) {
        continue;
      }
      // Already-archived records are neither candidates nor open blockers.
      if (record.archived) {
        continue;
      }
      const blockers = this.recordBlockers(record);
      const entry = {
        kind: 'record',
        recordId: record.id,
        device: record.device,
        site: record.site,
        sequence: record.sequence,
        releaseIndex: record.releaseIndex,
        digest: record.digest,
        storage: this.storageOf(record),
      };
      if (blockers.length === 0) {
        candidates.push(entry);
      } else {
        blocked.push({ ...entry, blockers });
      }
    }
    const quarantineCandidates = [];
    const quarantineBlocked = [];
    for (const item of Object.values(this.state.quarantine)) {
      if (input.site !== undefined && item.evidence.site !== input.site) {
        continue;
      }
      if (item.archived) {
        continue;
      }
      const blockers = this.quarantineBlockers(item);
      const entry = {
        kind: 'quarantine',
        attemptId: item.attemptId,
        site: item.evidence.site,
        digest: item.archived ? item.digest : digest(item.envelope),
        reason: item.reason,
        storage: this.storageOf(item),
      };
      if (blockers.length === 0) {
        quarantineCandidates.push(entry);
      } else {
        quarantineBlocked.push({ ...entry, blockers });
      }
    }
    return {
      eligibleRecords: candidates.slice(0, limit),
      blockedRecords: blocked,
      eligibleQuarantine: quarantineCandidates.slice(0, limit),
      blockedQuarantine: quarantineBlocked,
      totals: {
        eligibleRecords: candidates.length,
        blockedRecords: blocked.length,
        archivedRecords: this.countArchivedRecords(),
        eligibleQuarantine: quarantineCandidates.length,
        blockedQuarantine: quarantineBlocked.length,
        archivedQuarantine: this.countArchivedQuarantine(),
      },
    };
  }

  countArchivedRecords() {
    let count = 0;
    for (const stream of Object.values(this.state.streams)) {
      for (const record of Object.values(stream.records)) {
        if (record.archived) {
          count++;
        }
      }
    }
    return count;
  }

  countArchivedQuarantine() {
    return Object.values(this.state.quarantine).filter((item) => item.archived).length;
  }

  resolveQuarantine(input, now) {
    fields(input, ['attemptId', 'resolution']);
    integer(input.attemptId, 'attemptId', 1);
    text(input.resolution, 'resolution');
    const item = lookup(this.state.quarantine, input.attemptId, 'quarantined envelope');
    requireCondition(item.status !== 'resolved', 'CONFLICT', 'quarantine item already resolved');
    requireCondition(!item.archived, 'INTEGRITY_FAILURE', 'unresolved item cannot be archived');
    item.status = 'resolved';
    item.resolvedAt = now;
    item.resolution = input.resolution;
    return clone(item);
  }

  jobDescriptor(job) {
    return {
      id: job.id,
      rootId: job.rootId,
      status: job.status,
      createdAt: job.createdAt,
      updatedAt: job.updatedAt,
      segmentSize: job.segmentSize,
      copied: job.archived.length,
      pending: job.pending.length,
      evicted: job.evicted,
      segments: [...new Set(job.archived.map((done) => done.segmentId))],
      pendingWork: clone(job.pending),
      archivedWork: clone(job.archived),
    };
  }

  // Begin an archiving job. The candidate list is frozen into the job so an
  // interrupted run always knows its original scope; eligibility is rechecked
  // for every unit of work before it is actually copied or evicted.
  startJob(input, now) {
    fields(input, ['rootId'], ['site', 'segmentSize', 'limit']);
    const rootId = identifier(input.rootId, 'rootId');
    const root = lookup(this.state.archiveRoots, rootId, 'archive root');
    const store = this.storeFor(rootId);
    store.ensure();
    const segmentSize = input.segmentSize ?? DEFAULT_BATCH;
    integer(segmentSize, 'segmentSize', 1, MAX_BATCH);
    const limit = input.limit ?? MAX_BATCH;
    integer(limit, 'limit', 1, MAX_BATCH);
    for (const job of Object.values(this.state.archiveJobs)) {
      requireCondition(job.status === 'completed', 'CONFLICT', 'an archive job is already in progress', {
        jobId: job.id,
      });
    }
    const plan = this.plan({ site: input.site, limit });
    const pending = [
      ...plan.eligibleRecords.map((entry) => this.recordRef(entry)),
      ...plan.eligibleQuarantine.map((entry) => ({ kind: 'quarantine', attemptId: entry.attemptId })),
    ];
    requireCondition(pending.length > 0, 'CONFLICT', 'no eligible evidence to archive');
    const job = {
      id: this.state.nextArchiveJob++,
      rootId: root.id,
      site: input.site ?? null,
      status: 'copying',
      segmentSize,
      createdAt: now,
      updatedAt: now,
      pending,
      archived: [],
      evicted: 0,
    };
    this.state.archiveJobs[job.id] = job;
    return this.jobDescriptor(job);
  }

  recordRef(entry) {
    return { kind: 'record', device: entry.device, sequence: entry.sequence };
  }

  getJob(id) {
    integer(id, 'job id', 1);
    return lookup(this.state.archiveJobs, id, 'archive job');
  }

  jobStatus(id) {
    return this.jobDescriptor(this.getJob(id));
  }

  listJobs() {
    return Object.values(this.state.archiveJobs)
      .map((job) => this.jobDescriptor(job))
      .sort((a, b) => a.id - b.id);
  }

  targetOf(ref) {
    if (ref.kind === 'record') {
      return this.state.streams[ref.device]?.records[ref.sequence] ?? null;
    }
    return this.state.quarantine[ref.attemptId] ?? null;
  }

  // Reclaim online originals for entries whose offline segment is already
  // committed. Never evicts an entry that a live subscription obligation still
  // covers; those stay online and are retried on the next pump.
  evictionPass(job, maximum, now, onlyEntries = null) {
    let budget = maximum;
    for (const done of job.archived) {
      if (budget === 0) {
        break;
      }
      if (done.evicted || (onlyEntries !== null && !onlyEntries.has(done.entryId))) {
        continue;
      }
      const target = this.targetOf(done);
      requireCondition(target && target.archived, 'INTEGRITY_FAILURE', 'archived work lost its storage marker');
      if (done.kind === 'record') {
        const blockers = this.recordBlockers(target).filter((blocker) => blocker !== 'ALREADY_ARCHIVED');
        if (blockers.length > 0) {
          done.evictionBlocked = blockers;
          continue;
        }
      }
      delete done.evictionBlocked;
      this.evict(target, done.kind, now);
      done.evicted = true;
      done.evictedAt = now;
      job.evicted++;
      budget--;
    }
  }

  // One bounded, crash-safe step. Copying lands durable segment files and only
  // then commits their index entries; eviction removes online bytes only for
  // entries whose committed segment is already proven. Every step is idempotent.
  pump(input, now) {
    fields(input, ['jobId'], ['maximum']);
    const job = this.getJob(input.jobId);
    const maximum = input.maximum ?? DEFAULT_BATCH;
    integer(maximum, 'maximum', 1, MAX_BATCH);
    const store = this.storeFor(job.rootId);

    // First pass only reclaims entries copied by an earlier pump (or whose copy
    // survived a crash). Work copied in this step is reclaimed by the second
    // pass, so a bounded step can still observe copy-before-evict ordering.
    const alreadyCopied = new Set(job.archived.map((done) => done.entryId));
    this.evictionPass(job, maximum, now, alreadyCopied);

    // Copy remaining eligible evidence into content-addressed segments. The
    // segment file is durable before any ledger index entry is committed.
    let copyBudget = maximum;
    while (copyBudget > 0 && job.pending.length > 0) {
      const refs = [];
      const entries = [];
      while (refs.length < job.segmentSize && job.pending.length > 0 && copyBudget > 0) {
        const ref = job.pending[0];
        const target = this.targetOf(ref);
        if (!target || target.archived) {
          job.pending.shift();
          continue;
        }
        const blockers = ref.kind === 'record'
          ? this.recordBlockers(target)
          : this.quarantineBlockers(target);
        if (blockers.length > 0) {
          // Obligations changed since planning; keep it online and report it.
          job.skipped = job.skipped ?? [];
          job.skipped.push({ ref: clone(ref), blockers });
          job.pending.shift();
          continue;
        }
        entries.push(this.segmentEntry(ref, target));
        refs.push(job.pending.shift());
        copyBudget--;
      }
      if (entries.length === 0) {
        break;
      }
      const committed = store.commitSegment(entries, now);
      this.commitSegmentIndex(job, committed, refs, now);
    }

    // Test seam between the durable copy/index phase and online eviction.
    if (this.hooks?.afterCopy) {
      this.hooks.afterCopy(job, now, this);
    }

    // Fresh budget: reclaiming this step's copies must not be blocked by the
    // budget spent on copying, while each pump still stays bounded by maximum.
    this.evictionPass(job, maximum, now);

    if (job.pending.length === 0
      && job.archived.every((entry) => entry.evicted || entry.evictionBlocked)) {
      job.status = job.archived.some((entry) => entry.evictionBlocked) ? 'evicting' : 'completed';
    } else if (job.archived.some((entry) => !entry.evicted)) {
      job.status = 'evicting';
    } else {
      job.status = 'copying';
    }
    if (job.status === 'completed') {
      job.completedAt = now;
    }
    job.updatedAt = now;
    return this.jobDescriptor(job);
  }

  segmentEntry(ref, target) {
    if (ref.kind === 'record') {
      return {
        entryId: recordEntryId(target),
        kind: 'record',
        recordId: target.id,
        device: target.device,
        site: target.site,
        sequence: target.sequence,
        releaseIndex: target.releaseIndex,
        digest: target.digest,
        envelope: clone(target.envelope),
        evidence: clone(target.evidence),
        receivedAt: target.receivedAt,
        releasedAt: target.releasedAt,
      };
    }
    return {
      entryId: quarantineEntryId(target),
      kind: 'quarantine',
      attemptId: target.attemptId,
      site: target.evidence.site,
      reason: target.reason,
      digest: digest(target.envelope),
      envelope: clone(target.envelope),
      evidence: clone(target.evidence),
    };
  }

  // Only called after the segment file is durable and independently readable.
  commitSegmentIndex(job, committed, refs, now) {
    const indexEntries = committed.entries.map(({ envelope, ...metadata }) => metadata);
    const segment = {
      id: committed.segmentId,
      rootId: job.rootId,
      jobId: job.id,
      createdAt: now,
      status: 'committed',
      payloadDigest: committed.payloadDigest,
      manifest: digest(indexEntries),
      entries: indexEntries,
    };
    if (!Object.hasOwn(this.state.archiveSegments, segment.id)) {
      this.state.archiveSegments[segment.id] = segment;
    }
    refs.forEach((ref, index) => {
      const target = this.targetOf(ref);
      const entry = committed.entries[index];
      if (ref.kind === 'record') {
        requireCondition(target && !target.archived && target.digest === entry.digest,
          'INTEGRITY_FAILURE', 'archive entry no longer matches its online original');
      } else {
        requireCondition(target && !target.archived && digest(target.envelope) === entry.digest,
          'INTEGRITY_FAILURE', 'quarantine archive entry no longer matches its online original');
        target.digest = entry.digest;
      }
      target.archived = true;
      target.archiveRootId = job.rootId;
      target.archiveSegmentId = segment.id;
      target.archiveEntryId = entry.entryId;
      target.archivedAt = now;
      job.archived.push({
        ...clone(ref),
        segmentId: segment.id,
        entryId: entry.entryId,
        digest: entry.digest,
        evicted: false,
      });
    });
  }

  evict(target, kind, now) {
    requireCondition(target.envelope !== undefined, 'INTEGRITY_FAILURE', 'online original already missing');
    delete target.envelope;
    target.online = false;
    target.onlineEvictedAt = now;
  }

  storageOf(target) {
    if (!target.archived) {
      return { location: 'online', online: true };
    }
    const root = this.state.archiveRoots[target.archiveRootId];
    return {
      location: 'archive',
      online: target.envelope !== undefined,
      rootId: target.archiveRootId,
      rootPath: root.path,
      segmentId: target.archiveSegmentId,
      entryId: target.archiveEntryId,
      archivedAt: target.archivedAt,
      evictedAt: target.onlineEvictedAt ?? null,
    };
  }

  // Evidence query: explain where an original lives and how to verify it, and
  // prove the archived signature still validates against the registered key.
  recordEvidence(device, sequence) {
    identifier(device, 'device');
    integer(sequence, 'sequence', 1);
    const stream = lookup(this.state.streams, device, 'device stream');
    const record = lookup(stream.records, sequence, 'record');
    const base = {
      recordId: record.id,
      device: record.device,
      site: record.site,
      sequence: record.sequence,
      releaseIndex: record.releaseIndex,
      status: record.status,
      digest: record.digest,
      storage: this.storageOf(record),
      acceptanceEvidence: clone(record.evidence),
      receivedAt: record.receivedAt,
      releasedAt: record.releasedAt,
    };
    if (!record.archived) {
      return { ...base, envelopeAvailable: true, verification: this.verifySignature(record.envelope, record.device) };
    }
    const store = this.storeFor(record.archiveRootId);
    const segment = store.verifySegment(record.archiveSegmentId);
    const entry = segment.entries.find((item) => item.entryId === record.archiveEntryId);
    requireCondition(entry && entry.digest === record.digest, 'INTEGRITY_FAILURE', 'archive entry does not match index');
    return {
      ...base,
      envelopeAvailable: true,
      archivedEnvelope: entry.envelope,
      verification: {
        ...this.verifySignature(entry.envelope, record.device),
        segmentPayloadDigest: segment.payloadDigest,
        segmentFile: store.segmentPath(record.archiveSegmentId),
      },
    };
  }

  verifySignature(envelope, deviceId) {
    const device = this.state.devices[deviceId];
    try {
      const valid = verify(null, jsonBytes(envelope.body), parsePublicKey(device.publicKey),
        Buffer.from(envelope.signature, 'base64'));
      return { signatureValid: valid, keyFingerprint: device.keyFingerprint, digest: digest(envelope) };
    } catch (error) {
      return { signatureValid: false, error: error.message, keyFingerprint: device.keyFingerprint };
    }
  }

  quarantineEvidence(attemptId) {
    integer(attemptId, 'attemptId', 1);
    const item = lookup(this.state.quarantine, attemptId, 'quarantined envelope');
    const base = {
      attemptId: item.attemptId,
      site: item.evidence.site,
      reason: item.reason,
      status: item.status ?? 'open',
      resolution: item.resolution ?? null,
      storage: this.storageOf(item),
      evidence: clone(item.evidence),
    };
    if (!item.archived) {
      return { ...base, envelopeAvailable: true, envelope: clone(item.envelope) };
    }
    const store = this.storeFor(item.archiveRootId);
    const segment = store.verifySegment(item.archiveSegmentId);
    const entry = segment.entries.find((candidate) => candidate.entryId === item.archiveEntryId);
    requireCondition(entry && entry.digest === item.digest, 'INTEGRITY_FAILURE', 'archive entry does not match index');
    return {
      ...base,
      envelopeAvailable: true,
      envelope: entry.envelope,
      verification: {
        entryDigest: entry.digest,
        segmentPayloadDigest: segment.payloadDigest,
        segmentFile: store.segmentPath(item.archiveSegmentId),
      },
    };
  }

  // The archived prefix for a site is contiguous by construction.
  archivedThroughFor(site) {
    let through = 0;
    for (const location of this.state.released) {
      const record = this.state.streams[location.device].records[location.sequence];
      if (record.site === site && record.archived) {
        through = Math.max(through, record.releaseIndex);
      }
    }
    return through;
  }

  // Offline continuation: a subscriber verifies the named segments out of band,
  // then acknowledges the contiguous archived prefix under the same contract as
  // a lease acknowledgement, receiving a persistent receipt.
  acknowledgeArchived(input, now) {
    fields(input, ['id', 'through', 'segments']);
    const subscription = this.subscriptions.find(input.id);
    integer(input.through, 'through', 1);
    requireCondition(Array.isArray(input.segments) && input.segments.length > 0,
      'INVALID_INPUT', 'segments must name the verified archive segments');
    const named = new Set();
    for (const segmentId of input.segments) {
      identifier(segmentId, 'segmentId');
      requireCondition(Object.hasOwn(this.state.archiveSegments, segmentId), 'NOT_FOUND', 'archive segment not found');
      named.add(segmentId);
    }
    // Re-derive exactly which archived entries this scope can claim and demand
    // that the caller verified every segment covering them through `through`.
    const required = new Set();
    let scopeArchivedThrough = 0;
    for (const location of this.state.released) {
      const record = this.state.streams[location.device].records[location.sequence];
      if (!subscription.sites.includes(record.site) || !record.archived) {
        continue;
      }
      scopeArchivedThrough = Math.max(scopeArchivedThrough, record.releaseIndex);
      if (record.releaseIndex <= input.through) {
        required.add(record.archiveSegmentId);
      }
    }
    requireCondition(scopeArchivedThrough >= input.through, 'CONFLICT', 'through exceeds archived history', {
      archivedThrough: scopeArchivedThrough,
    });
    requireCondition([...required].every((segmentId) => named.has(segmentId)),
      'CONFLICT', 'all segments covering the archived range must be verified', { required: [...required] });
    requireCondition(input.through > subscription.cursor, 'CONFLICT', 'archived range already acknowledged', {
      cursor: subscription.cursor,
    });
    // The archived prefix must be contiguous: no unarchived in-scope record below through.
    for (const location of this.state.released.slice(0, input.through)) {
      const record = this.state.streams[location.device].records[location.sequence];
      if (subscription.sites.includes(record.site) && record.releaseIndex <= input.through && !record.archived) {
        requireCondition(false, 'CONFLICT', 'archived acknowledgement is not contiguous', {
          releaseIndex: record.releaseIndex,
        });
      }
    }
    const segments = [...required].sort();
    const receipt = {
      kind: 'archive',
      subscription: subscription.id,
      previousCursor: subscription.cursor,
      cursor: input.through,
      segments,
      segmentManifest: digest(segments),
      acknowledgedAt: now,
    };
    subscription.cursor = input.through;
    subscription.receipts.push(clone(receipt));
    return clone(receipt);
  }
}
