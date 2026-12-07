import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { canonical, digest } from '../protocol/canonical.js';
import { LedgerError, requireCondition } from '../protocol/validation.js';

function syncDirectory(path) {
  const fd = openSync(path, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

// A controlled offline evidence archive. Segment files are content-addressed:
// their name is the SHA-256 digest of the canonical entry list, so a retried
// copy after a crash lands on the same file and never duplicates evidence.
export class ArchiveStore {
  constructor(rootPath, { fault = null } = {}) {
    this.root = resolve(rootPath);
    // Test hook: 'before-index' simulates a process crash after the segment file
    // is durable but before the ledger snapshot commits its index entry.
    this.fault = fault;
  }

  ensure() {
    mkdirSync(this.root, { recursive: true, mode: 0o700 });
  }

  segmentPath(segmentId) {
    return join(this.root, 'segments', segmentId + '.json');
  }

  // Persist a segment durably and return the committed descriptor. A segment
  // already present with identical content is a safe no-op (crash retry).
  commitSegment(entries, now) {
    requireCondition(Array.isArray(entries) && entries.length > 0 && entries.length <= 1000,
      'INVALID_INPUT', 'archive segment must contain between 1 and 1000 entries');
    const payloadDigest = digest(entries);
    const segmentId = payloadDigest;
    const payload = {
      format: 'telemetry-evidence-archive/1',
      segmentId,
      createdAt: now,
      entries: structuredClone(entries),
    };
    const body = canonical(payload);
    const finalPath = this.segmentPath(segmentId);
    this.ensure();
    mkdirSync(join(this.root, 'segments'), { recursive: true, mode: 0o700 });
    if (existsSync(finalPath)) {
      const existing = this.readSegment(segmentId);
      requireCondition(existing.payloadDigest === payloadDigest
        && digest(existing.entries) === payloadDigest,
        'INTEGRITY_FAILURE', 'archive segment id collides with different content');
      return { segmentId, payloadDigest, entries: existing.entries, reused: true };
    }
    const temporary = join(this.root, 'segments', segmentId + '.tmp');
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      writeFileSync(fd, body, 'utf8');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temporary, finalPath);
    syncDirectory(join(this.root, 'segments'));
    syncDirectory(this.root);
    if (this.fault === 'before-index') {
      this.fault = null;
      const error = new LedgerError('SIMULATED_CRASH', 'simulated crash after durable segment copy');
      error.code = 'SIMULATED_CRASH';
      throw error;
    }
    return { segmentId, payloadDigest, entries: structuredClone(entries), reused: false };
  }

  readSegment(segmentId) {
    let wrapper;
    try {
      wrapper = JSON.parse(readFileSync(this.segmentPath(segmentId), 'utf8'));
    } catch (error) {
      throw new LedgerError('ARCHIVE_UNAVAILABLE', 'archive segment cannot be read', {
        segmentId,
        root: this.root,
        kind: error.code ?? 'JSON',
      });
    }
    requireCondition(wrapper && wrapper.format === 'telemetry-evidence-archive/1'
      && wrapper.segmentId === segmentId, 'INTEGRITY_FAILURE', 'archive segment format is invalid');
    const entries = wrapper.entries;
    requireCondition(Array.isArray(entries) && digest(entries) === segmentId,
      'INTEGRITY_FAILURE', 'archive segment content digest mismatch');
    return {
      segmentId,
      createdAt: wrapper.createdAt,
      payloadDigest: digest(entries),
      entries,
    };
  }

  // Full verification of a segment: file parses, content matches its name, and
  // every entry's stored digest matches the canonical bytes it claims to cover.
  verifySegment(segmentId) {
    const segment = this.readSegment(segmentId);
    const entries = [];
    for (const entry of segment.entries) {
      requireCondition(entry.digest === digest(entry.envelope),
        'INTEGRITY_FAILURE', 'archived entry digest does not verify', { entryId: entry.entryId });
      entries.push({ ...entry, verified: true });
    }
    return {
      root: this.root,
      segmentId,
      payloadDigest: segment.payloadDigest,
      entries,
      count: entries.length,
    };
  }
}
