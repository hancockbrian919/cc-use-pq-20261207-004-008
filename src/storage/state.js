import { digest } from '../protocol/canonical.js';
import { requireCondition } from '../protocol/validation.js';

export function initialState() {
  return {
    version: 1,
    sites: {},
    devices: {},
    streams: {},
    released: [],
    attempts: [],
    quarantine: {},
    subscriptions: {},
    leases: {},
    archiveRoots: {},
    archiveSegments: {},
    archiveJobs: {},
    nextAttempt: 1,
    nextRecord: 1,
    nextRelease: 1,
    nextArchiveJob: 1,
    audit: [],
  };
}

function integrity(condition, message) {
  requireCondition(condition, 'INTEGRITY_FAILURE', message);
}

export function auditEvent(state, { action, input, result, now }) {
  const previous = state.audit.at(-1);
  integrity(!previous || now >= previous.time, 'transaction time precedes previous transaction');
  const event = {
    sequence: state.audit.length + 1,
    time: now,
    action,
    requestDigest: digest(input),
    resultDigest: digest(result),
    previous: previous?.hash ?? null,
  };
  event.hash = digest(event);
  state.audit.push(event);
  return event;
}

function verifyAudit(state) {
  let previous = null;
  let time = 0;
  for (const [index, entry] of state.audit.entries()) {
    const { hash, ...body } = entry;
    integrity(entry.sequence === index + 1, 'audit sequence mismatch');
    integrity(entry.previous === previous && digest(body) === hash, 'audit chain mismatch');
    integrity(entry.time >= time, 'audit time is not monotonic');
    previous = hash;
    time = entry.time;
  }
}

function verifyTrust(state) {
  for (const [id, site] of Object.entries(state.sites)) {
    integrity(site.id === id && Number.isSafeInteger(site.revision), 'site identity mismatch');
  }
  for (const [id, device] of Object.entries(state.devices)) {
    integrity(device.id === id && Object.hasOwn(state.sites, device.site), 'device identity mismatch');
    integrity(device.keyFingerprint === digest(device.publicKey), 'device key fingerprint mismatch');
  }
}

function verifyInbox(state) {
  const ids = new Set();
  const indexes = new Set();
  let highestRecord = 0;
  for (const [id, stream] of Object.entries(state.streams)) {
    integrity(stream.device === id && Object.hasOwn(state.devices, id), 'invalid stream device');
    integrity(Number.isSafeInteger(stream.through) && stream.through >= 0, 'stream invalid watermark');
    const records = Object.values(stream.records).sort((a, b) => a.sequence - b.sequence);
    let through = 0;
    let pending = 0;
    let previousCapture = null;
    for (const record of records) {
      integrity(record.id > 0 && !ids.has(record.id), 'duplicate record identity');
      ids.add(record.id);
      highestRecord = Math.max(highestRecord, record.id);
      integrity(record.device === id && record.site === state.devices[id].site, 'record ownership mismatch');
      integrity(stream.records[record.sequence] === record, 'record sequence mismatch');
      if (record.envelope !== undefined) {
        integrity(record.digest === digest(record.envelope), 'record digest mismatch');
      }
      integrity(previousCapture === null || previousCapture <= record.capturedAt, 'capture order mismatch');
      previousCapture = record.capturedAt;
      if (record.status === 'released') {
        through++;
        integrity(record.sequence === through, 'released stream is not contiguous');
        const reference = state.released[record.releaseIndex - 1];
        integrity(reference && reference.device === id && reference.sequence === record.sequence, 'release reference mismatch');
        integrity(!indexes.has(record.releaseIndex), 'duplicate release index');
        indexes.add(record.releaseIndex);
      } else {
        pending++;
        integrity(record.status === 'pending' && record.releaseIndex === null && record.releasedAt === null,
          'invalid pending record');
        integrity(record.sequence > stream.through + 1, 'contiguous record unexpectedly pending');
      }
      if (record.archived) {
        integrity(record.status === 'released', 'archived record must stay released');
        // Copied records keep their online original until the eviction step runs;
        // once evicted the envelope must be gone and the offline flag explicit.
        if (record.online === false) {
          integrity(record.envelope === undefined, 'evicted record must be online-free');
        }
        const segment = state.archiveSegments[record.archiveSegmentId];
        integrity(segment && segment.status === 'committed' && segment.rootId === record.archiveRootId
          && segment.entries.some((entry) => entry.entryId === record.archiveEntryId
            && entry.digest === record.digest), 'record archive reference mismatch');
      }
    }
    integrity(through === stream.through && pending === stream.pending, 'stream count mismatch');
    const tail = stream.records[stream.through];
    integrity(stream.lastCapturedAt === (tail?.capturedAt ?? null), 'stream last capture mismatch');
  }
  integrity(highestRecord + 1 === state.nextRecord && ids.size === highestRecord, 'record counter mismatch');
  integrity(indexes.size === state.released.length && state.nextRelease === state.released.length + 1,
    'release counter mismatch');

  let attemptId = 1;
  for (const attempt of state.attempts) {
    integrity(attempt.id === attemptId++, 'attempt sequence mismatch');
    if (attempt.recordId !== undefined) {
      const record = state.streams[attempt.summary.device]?.records[attempt.summary.sequence];
      integrity(record?.id === attempt.recordId && record.digest === attempt.summary.digest, 'attempt record mismatch');
    }
    if (attempt.quarantined) {
      const item = state.quarantine[attempt.id];
      integrity(item && item.attemptId === attempt.id, 'quarantine reference mismatch');
      if (item.archived) {
        integrity(item.status === 'resolved', 'archived quarantine must be resolved');
        if (item.online === false) {
          integrity(item.envelope === undefined, 'evicted quarantine must be online-free');
        }
        const segment = state.archiveSegments[item.archiveSegmentId];
        integrity(segment && segment.status === 'committed' && segment.rootId === item.archiveRootId
          && segment.entries.some((entry) => entry.entryId === item.archiveEntryId
            && entry.digest === item.digest), 'quarantine archive reference mismatch');
      } else {
        integrity(digest(item.envelope) === attempt.summary.digest, 'quarantine envelope mismatch');
      }
    }
  }
  integrity(attemptId === state.nextAttempt, 'attempt counter mismatch');
  for (const key of Object.keys(state.quarantine)) {
    const attempt = state.attempts[Number(key) - 1];
    integrity(attempt?.quarantined, 'orphaned quarantine record');
  }
}

function verifyArchive(state) {
  const recordEntries = new Set();
  const quarantineEntries = new Set();
  for (const [id, root] of Object.entries(state.archiveRoots)) {
    integrity(root.id === id && typeof root.path === 'string' && root.path.length > 0, 'archive root identity mismatch');
  }
  for (const [id, segment] of Object.entries(state.archiveSegments)) {
    integrity(segment.id === id && Object.hasOwn(state.archiveRoots, segment.rootId), 'archive segment identity mismatch');
    integrity(segment.status === 'committed', 'archive segment must be committed');
    integrity(segment.manifest === digest(segment.entries), 'archive segment manifest mismatch');
    // The segment id and payload digest both bind the canonical full entry list
    // (including envelopes), so tampering with either stored value fails closed.
    integrity(/^[0-9a-f]{64}$/u.test(segment.id)
      && segment.payloadDigest === segment.id, 'archive segment payload digest mismatch');
    for (const entry of segment.entries) {
      const key = entry.kind + ':' + entry.entryId;
      const bucket = entry.kind === 'record' ? recordEntries : quarantineEntries;
      integrity(!bucket.has(key), 'duplicate archive entry');
      bucket.add(key);
      integrity(/^[0-9a-f]{64}$/u.test(entry.digest), 'archive entry digest invalid');
      if (entry.kind === 'record') {
        const record = state.streams[entry.device]?.records[entry.sequence];
        integrity(record && record.archived && record.archiveSegmentId === id
          && record.archiveEntryId === entry.entryId && record.digest === entry.digest,
        'archive entry is not bound to its record');
      } else {
        const item = state.quarantine[entry.attemptId];
        integrity(item && item.archived && item.archiveSegmentId === id
          && item.archiveEntryId === entry.entryId && item.digest === entry.digest,
        'archive entry is not bound to its quarantine item');
      }
    }
  }
  for (const stream of Object.values(state.streams)) {
    for (const record of Object.values(stream.records)) {
      if (record.archived) {
        integrity(recordEntries.has('record:' + record.archiveEntryId), 'record archive entry missing');
      }
    }
  }
  for (const item of Object.values(state.quarantine)) {
    if (item.archived) {
      integrity(quarantineEntries.has('quarantine:' + item.archiveEntryId), 'quarantine archive entry missing');
    }
  }
  // A site's archived releases form an unbroken prefix over its own release
  // sequence: once an in-scope record stays online, no later record of that site
  // may be archived, so a subscriber never sees a silent hole in its history.
  // Release indexes are global and interleaved across sites, hence the per-site
  // seen-online flag rather than a global index comparison.
  const siteSawOnline = new Set();
  for (const location of state.released) {
    const record = state.streams[location.device].records[location.sequence];
    if (record.archived) {
      integrity(!siteSawOnline.has(record.site), 'archived releases are not a contiguous prefix per site');
    } else {
      siteSawOnline.add(record.site);
    }
  }
  for (const [key, job] of Object.entries(state.archiveJobs)) {
    integrity(job.id === Number(key) && Object.hasOwn(state.archiveRoots, job.rootId), 'archive job identity mismatch');
    integrity(['copying', 'evicting', 'completed'].includes(job.status), 'archive job status invalid');
    integrity(job.status !== 'completed' || job.pending.length === 0, 'completed archive job still has work');
    for (const entry of job.pending) {
      integrity(['record', 'quarantine'].includes(entry.kind), 'archive job entry kind invalid');
      const target = entry.kind === 'record'
        ? state.streams[entry.device]?.records[entry.sequence]
        : state.quarantine[entry.attemptId];
      integrity(target && !target.archived, 'archive job references work already archived');
    }
    for (const done of job.archived) {
      const target = done.kind === 'record'
        ? state.streams[done.device]?.records[done.sequence]
        : state.quarantine[done.attemptId];
      integrity(target?.archived && target.archiveSegmentId === done.segmentId
        && target.archiveEntryId === done.entryId, 'archive job progress mismatch');
    }
  }
  integrity(Number.isSafeInteger(state.nextArchiveJob)
    && state.nextArchiveJob === Object.keys(state.archiveJobs).length + 1, 'archive job counter mismatch');
}

function verifyDelivery(state) {
  for (const [key, subscription] of Object.entries(state.subscriptions)) {
    integrity(subscription.id === key && subscription.sites.every((id) => Object.hasOwn(state.sites, id)),
      'subscription identity mismatch');
    let cursor = 0;
    for (const receipt of subscription.receipts) {
      if (receipt.kind === 'archive') {
        integrity(receipt.previousCursor === cursor && receipt.cursor > cursor, 'archive receipt cursor mismatch');
        integrity(digest(receipt.segments) === receipt.segmentManifest
          && receipt.segments.every((segmentId) => state.archiveSegments[segmentId]?.status === 'committed'),
          'archive receipt segment mismatch');
        cursor = receipt.cursor;
        continue;
      }
      const lease = state.leases[receipt.leaseId];
      integrity(lease?.status === 'acknowledged' && lease.subscription === subscription.id
        && digest(lease.receipt) === digest(receipt), 'receipt lease mismatch');
      integrity(receipt.previousCursor === cursor && receipt.cursor > cursor, 'receipt cursor mismatch');
      cursor = receipt.cursor;
    }
    integrity(subscription.cursor === cursor && cursor <= state.released.length, 'subscription cursor mismatch');
    if (subscription.activeLease !== null) {
      const lease = state.leases[subscription.activeLease];
      integrity(subscription.active && lease?.subscription === key && lease.status === 'active'
        && lease.from === cursor && lease.revision === subscription.revision, 'active lease mismatch');
    }
  }
  for (const [key, lease] of Object.entries(state.leases)) {
    const subscription = state.subscriptions[lease.subscription];
    integrity(lease.id === key && subscription, 'lease identity mismatch');
    integrity(lease.through > lease.from && lease.items.length > 0 && lease.manifest === digest(lease.items),
      'lease manifest mismatch');
    let previous = lease.from;
    for (const item of lease.items) {
      const record = state.streams[item.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && record.site === item.site
        && record.digest === item.digest && record.releaseIndex === item.releaseIndex
        && record.status === 'released', 'lease record mismatch');
      // Active leases must always be materializable from online originals. A
      // copied-but-not-evicted record keeps its envelope and may still be leased;
      // a fully evicted record can never appear in an active lease.
      if (lease.status === 'active') {
        integrity(record.envelope !== undefined, 'active lease lost its online original');
      }
      integrity(item.releaseIndex > previous, 'lease order mismatch');
      previous = item.releaseIndex;
    }
    integrity(previous === lease.through, 'lease boundary mismatch');
    if (lease.status === 'active') {
      integrity(subscription.activeLease === key, 'active lease is unreferenced');
    } else if (lease.status === 'acknowledged') {
      integrity(subscription.receipts.some((receipt) => receipt.leaseId === key), 'acknowledged lease missing receipt');
    } else {
      integrity(lease.status === 'cancelled', 'unknown lease status');
    }
  }
}

export function verifyState(state) {
  integrity(state && state.version === 1, 'unsupported state format');
  verifyTrust(state);
  verifyInbox(state);
  verifyDelivery(state);
  verifyArchive(state);
  verifyAudit(state);
  return state;
}
