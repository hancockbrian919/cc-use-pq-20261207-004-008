import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import {
  environment, addSite, addDevice, envelope, subscribe, lease, ack, NOW,
} from './support.js';
import { ArchiveStore } from '../src/storage/archive-store.js';
import { TelemetryLedger } from '../src/service.js';
import { digest } from '../src/protocol/canonical.js';

function archiveRoot(t) {
  const directory = mkdtempSync(join(tmpdir(), 'telemetry-archive-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function ingest(ledger, device, sequences) {
  for (const sequence of sequences) {
    ledger.ingest(envelope(device, sequence));
  }
}

function setup(t, { sites = ['east', 'west'] } = {}) {
  const env = environment(t);
  const root = archiveRoot(t);
  for (const site of sites) {
    addSite(env.ledger, site);
  }
  const devices = {};
  for (const site of sites) {
    devices[site] = addDevice(env.ledger, site, site + '-sensor');
  }
  env.ledger.registerArchiveRoot({ id: 'vault', label: 'Offline vault', path: root });
  env.root = root;
  env.devices = devices;
  return env;
}

test('archive plan reports eligibility, delivery obligations and open quarantine blocks', (t) => {
  const { ledger, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3, 4]);
  subscribe(ledger, 'slow', ['east']);
  subscribe(ledger, 'fast', ['east']);

  const fast = lease(ledger, 'fast');
  ack(ledger, 'fast', fast);
  const slowFirst = lease(ledger, 'slow', 2);
  ack(ledger, 'slow', slowFirst);
  // slow still has an unacknowledged in-flight lease over records 3 and 4.
  const slowSecond = lease(ledger, 'slow', 2);

  // An authenticated but policy-rejected envelope stays in open quarantine.
  const quarantined = envelope(devices.east, 5, {
    readings: [{ time: NOW - 2000, metric: 'temperature', unit: 'celsius', value: 110 }],
  });
  const rejected = ledger.ingest(quarantined);
  assert.equal(rejected.reason, 'METRIC_OUTSIDE_POLICY');

  const plan = ledger.archivePlan();
  assert.deepEqual(plan.eligibleRecords.map((record) => record.releaseIndex), [1, 2]);
  const blockedReasons = plan.blockedRecords.map((record) => ({
    releaseIndex: record.releaseIndex,
    reasons: record.blockers.map((blocker) => blocker.reason ?? blocker),
  }));
  assert.deepEqual(blockedReasons, [
    { releaseIndex: 3, reasons: ['SUBSCRIPTION_UNDELIVERED', 'LEASE_IN_FLIGHT'] },
    { releaseIndex: 4, reasons: ['SUBSCRIPTION_UNDELIVERED', 'LEASE_IN_FLIGHT'] },
  ]);
  assert.equal(plan.totals.eligibleRecords, 2);
  assert.equal(plan.totals.blockedRecords, 2);
  assert.equal(plan.eligibleQuarantine.length, 0);
  assert.deepEqual(plan.blockedQuarantine[0].blockers, ['QUARANTINE_OPEN']);

  // Resolving the investigation makes the quarantine material eligible.
  ledger.resolveQuarantine({ attemptId: rejected.id, resolution: 'Investigation closed: faulty probe' });
  const replanned = ledger.archivePlan();
  assert.equal(replanned.eligibleQuarantine.length, 1);
  assert.equal(replanned.eligibleQuarantine[0].attemptId, rejected.id);
  assert.equal(replanned.eligibleQuarantine[0].storage.location, 'online');
});

test('a completed job copies evidence offline, then reclaims online originals only after commit', (t) => {
  const { ledger, reopen, root, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));

  const job = ledger.startArchiveJob({ rootId: 'vault', segmentSize: 2 });
  assert.equal(job.status, 'copying');
  assert.equal(job.pending, 3);
  // The segment file for a copy is durable before the ledger index commits.
  // Simulate a crash at exactly that boundary; the original must remain online.
  const crashing = reopen();
  crashing.archiveStores.set('vault', new ArchiveStore(root, { fault: 'before-index' }));
  assert.throws(() => crashing.pumpArchiveJob({ jobId: job.id, maximum: 1 }), {
    code: 'SIMULATED_CRASH',
  });
  const intact = reopen();
  assert.equal(intact.archiveJob(job.id).copied, 0);
  assert.equal(intact.record(devices.east.id, 1).envelope !== undefined, true);

  const second = intact.pumpArchiveJob({ jobId: job.id, maximum: 10 });
  assert.equal(second.status, 'completed');
  assert.equal(second.copied, 3);
  assert.equal(second.evicted, 3);
  assert.equal(second.segments.length, 2);

  // Segment files exist in the controlled offline archive and are readable.
  const store = new ArchiveStore(root);
  for (const segmentId of second.segments) {
    const verified = store.verifySegment(segmentId);
    assert.equal(verified.payloadDigest, segmentId);
    assert.ok(verified.entries.every((entry) => entry.verified));
    assert.ok(existsSync(join(root, 'segments', segmentId + '.json')));
  }

  // Online originals are gone but the record index, digest and location remain.
  const reloaded = reopen();
  const stored = reloaded.record(devices.east.id, 1);
  assert.equal(stored.envelope, undefined);
  assert.equal(stored.archived, true);
  assert.equal(stored.online, false);
  assert.equal(stored.archiveRootId, 'vault');
  assert.equal(reloaded.status().archive.archivedRecords, 3);
});

test('interruption after a durable copy is recovered without duplicate reclaim or lost originals', (t) => {
  const { ledger, reopen, root, devices, path } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));
  const job = ledger.startArchiveJob({ rootId: 'vault', segmentSize: 3 });

  // Inject a crash after the segment file is durable but before the snapshot
  // commits the segment index and storage markers.
  const crashing = reopen();
  crashing.archiveStores.set('vault', new ArchiveStore(root, { fault: 'before-index' }));
  assert.throws(() => crashing.pumpArchiveJob({ jobId: job.id, maximum: 3 }), {
    code: 'SIMULATED_CRASH',
  });

  // The ledger snapshot never advanced: no index entry, originals still online.
  const afterCrash = reopen();
  assert.equal(afterCrash.archiveJob(job.id).copied, 0);
  assert.equal(afterCrash.record(devices.east.id, 1).envelope !== undefined, true);
  // But an orphaned segment file is already on disk.
  const orphanedFiles = readdirSync(join(root, 'segments'));
  assert.equal(orphanedFiles.length, 1);

  // Retry reuses the content-addressed file instead of writing a duplicate.
  const recovered = afterCrash.pumpArchiveJob({ jobId: job.id, maximum: 3 });
  assert.equal(recovered.copied, 3);
  const filesNow = readdirSync(join(root, 'segments'));
  assert.deepEqual(filesNow, orphanedFiles);

  // A second pump completes eviction exactly once per record.
  const finished = afterCrash.pumpArchiveJob({ jobId: job.id, maximum: 3 });
  assert.equal(finished.status, 'completed');
  assert.equal(finished.evicted, 3);
  const again = afterCrash.pumpArchiveJob({ jobId: job.id, maximum: 3 });
  assert.equal(again.evicted, 3);
  assert.equal(afterCrash.record(devices.east.id, 2).envelope, undefined);

  // Snapshot still verifies after every restart.
  assert.doesNotThrow(() => reopen().status());
  assert.equal(existsSync(path + '.lock'), false);
});

test('eviction waits for a subscription that appears after the offline copy', (t) => {
  const { ledger, path, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));
  const job = ledger.startArchiveJob({ rootId: 'vault' });

  // A subscriber is registered in the exact window after the durable copy
  // commits but before online originals are reclaimed (using the test seam).
  const hooked = new TelemetryLedger(path, {
    clock: () => NOW,
    archiveHooks: {
      afterCopy: (activeJob, now, archive) => {
        if (!Object.hasOwn(archive.state.subscriptions, 'late')) {
          archive.subscriptions.register({ id: 'late', label: 'Late', sites: ['east'] }, now);
        }
      },
    },
  });
  const blocked = hooked.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(blocked.status, 'evicting');
  assert.ok(blocked.archivedWork[0].evictionBlocked.some((entry) => entry.reason === 'SUBSCRIPTION_UNDELIVERED'));

  // The online copy is retained so the late subscription can still lease it.
  const delivery = lease(hooked, 'late');
  assert.equal(delivery.payload.length, 2);
  ack(hooked, 'late', delivery);

  const finished = hooked.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(finished.status, 'completed');
  assert.equal(hooked.record(devices.east.id, 1).envelope, undefined);
});

test('evidence query verifies archived signatures and explains online vs offline storage', (t) => {
  const { ledger, devices } = setup(t);
  ingest(ledger, devices.east, [1]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));
  const online = ledger.recordEvidence(devices.east.id, 1);
  assert.equal(online.storage.location, 'online');
  assert.equal(online.verification.signatureValid, true);
  assert.equal(online.verification.digest, online.digest);

  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });

  const offline = ledger.recordEvidence(devices.east.id, 1);
  assert.equal(offline.storage.location, 'archive');
  assert.equal(offline.storage.online, false);
  assert.equal(offline.archivedEnvelope.body.sequence, 1);
  assert.equal(offline.verification.signatureValid, true);
  assert.equal(offline.verification.segmentPayloadDigest, offline.storage.segmentId);
  assert.ok(offline.verification.segmentFile.includes(offline.storage.segmentId));

  // Tampering with the offline file is detected. Flip a signature byte
  // unconditionally so the check does not depend on the random key's base64.
  const segmentPath = join(offline.storage.rootPath, 'segments', offline.storage.segmentId + '.json');
  const wrapper = JSON.parse(readFileSync(segmentPath, 'utf8'));
  const originalSignature = wrapper.entries[0].envelope.signature;
  wrapper.entries[0].envelope.signature = originalSignature.startsWith('A')
    ? 'B' + originalSignature.slice(1)
    : 'A' + originalSignature.slice(1);
  writeFileSync(segmentPath, JSON.stringify(wrapper));
  assert.notEqual(wrapper.entries[0].envelope.signature, originalSignature);
  assert.throws(() => ledger.recordEvidence(devices.east.id, 1), { code: 'INTEGRITY_FAILURE' });
});

test('new subscriptions get an archive briefing and cannot mistake archived history for zero rows', (t) => {
  const { ledger, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3]);
  subscribe(ledger, 'old', ['east']);
  ack(ledger, 'old', lease(ledger, 'old'));
  const job = ledger.startArchiveJob({ rootId: 'vault', segmentSize: 2 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(ledger.record(devices.east.id, 1).online, false);

  const created = subscribe(ledger, 'new', ['east']);
  assert.equal(created.cursor, 0);
  const briefing = ledger.archiveBriefing('new');
  assert.equal(briefing.archivedThrough, 3);
  assert.equal(briefing.sites[0].onlineFrom, 4);
  assert.equal(briefing.sites[0].segments.length, 2);

  // A lease over archived history is explicitly flagged, never silently empty.
  const response = lease(ledger, 'new');
  assert.equal(response.status, 'archived-backlog');
  assert.equal(response.archived[0].archivedThrough, 3);
  assert.equal(response.briefing.subscription, 'new');
  assert.notEqual(ledger.lease({ id: 'new', maximum: 10, ttlMs: 1000 }).status, 'empty');

  // Backlog separates offline evidence from online backlog.
  const backlog = ledger.backlog('new');
  assert.equal(backlog.archivedTotal, 3);
  assert.equal(backlog.total, 0);
});

test('archived history is acknowledged under the original contract with a persistent receipt', (t) => {
  const { ledger, reopen, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3, 4]);
  subscribe(ledger, 'old', ['east']);
  ack(ledger, 'old', lease(ledger, 'old'));
  const job = ledger.startArchiveJob({ rootId: 'vault', segmentSize: 2 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });

  subscribe(ledger, 'new', ['east']);
  const briefing = ledger.archiveBriefing('new');
  const segments = briefing.sites[0].segments.map((segment) => segment.segmentId);

  // The subscriber must verify every segment covering the claimed range.
  assert.throws(() => ledger.acknowledgeArchived({
    id: 'new', through: 3, segments: [segments[0]],
  }), { code: 'CONFLICT' });
  assert.throws(() => ledger.acknowledgeArchived({
    id: 'new', through: 99, segments,
  }), { code: 'CONFLICT' });

  for (const segmentId of segments) {
    assert.equal(ledger.verifyArchiveSegment({ rootId: 'vault', segmentId }).count > 0, true);
  }
  // A partial acknowledgement advances the cursor only across the verified prefix.
  const partial = ledger.acknowledgeArchived({ id: 'new', through: 3, segments });
  assert.equal(partial.kind, 'archive');
  assert.equal(partial.previousCursor, 0);
  assert.equal(partial.cursor, 3);
  assert.equal(partial.segmentManifest, digest([...segments].sort()));

  // Re-acknowledging an already-covered boundary is rejected rather than duplicated.
  assert.throws(() => ledger.acknowledgeArchived({ id: 'new', through: 3, segments }), { code: 'CONFLICT' });
  const reloaded = reopen();
  assert.equal(reloaded.subscription('new').cursor, 3);
  assert.equal(reloaded.subscription('new').receipts[0].kind, 'archive');
  assert.equal(reloaded.subscription('new').receipts[0].segmentManifest, partial.segmentManifest);

  // Record 4 is also offline, so leasing at cursor 3 reports the archived backlog
  // instead of an empty or zero-row result.
  const blockedLease = lease(reloaded, 'new');
  assert.equal(blockedLease.status, 'archived-backlog');

  // Acknowledge the remaining offline prefix, then new online data flows normally.
  reloaded.acknowledgeArchived({ id: 'new', through: 4, segments });
  ingest(ledger, devices.east, [5]);
  const delivery = lease(reloaded, 'new');
  assert.equal(delivery.payload.length, 1);
  assert.equal(delivery.payload[0].sequence, 5);
  assert.equal(delivery.from, 4);
});

test('normal new batches and existing acknowledgements continue while archiving is segmented', (t) => {
  const { ledger, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2, 3, 4]);
  subscribe(ledger, 'steady', ['east']);
  ack(ledger, 'steady', lease(ledger, 'steady', 2));
  // cursor at 2; records 3 and 4 stay unacknowledged and therefore unarchivable.
  const before = ledger.archivePlan();
  assert.deepEqual(before.eligibleRecords.map((record) => record.releaseIndex), [1, 2]);
  assert.deepEqual(
    before.blockedRecords.map((record) => record.releaseIndex),
    [3, 4],
  );

  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(ledger.archiveJob(job.id).status, 'completed');
  // Records 3 and 4 were never part of the archived scope.
  const after = ledger.archivePlan();
  assert.equal(after.totals.archivedRecords, 2);
  assert.deepEqual(
    after.blockedRecords.map((record) => record.releaseIndex),
    [3, 4],
  );

  // New telemetry keeps flowing and is delivered alongside the in-flight history.
  ingest(ledger, devices.east, [5, 6]);
  const delivery = lease(ledger, 'steady', 10);
  assert.deepEqual(delivery.items.map((item) => item.sequence), [3, 4, 5, 6]);
  assert.ok(delivery.payload.every((item) => item.storage.online));
  const receipt = ack(ledger, 'steady', delivery);
  assert.equal(receipt.cursor, 6);

  // A new job now archives everything; prior receipts stay verifiable.
  const followUp = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: followUp.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: followUp.id, maximum: 100 });
  assert.equal(ledger.archiveJob(followUp.id).status, 'completed');
  const history = ledger.history('steady');
  assert.ok(history.every((entry) => entry.items.every((item) => item.storage.location === 'archive')));
  assert.deepEqual(ledger.subscription('steady').receipts.map((entry) => entry.cursor), [2, 6]);
});

test('archived quarantine evidence remains retrievable with its rejection decision', (t) => {
  const { ledger, devices } = setup(t);
  const bad = envelope(devices.east, 1, {
    readings: [{ time: NOW - 2000, metric: 'temperature', unit: 'celsius', value: 110 }],
  });
  const rejected = ledger.ingest(bad);
  ledger.resolveQuarantine({ attemptId: rejected.id, resolution: 'Closed' });
  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(ledger.archiveJob(job.id).status, 'completed');

  // The plain online quarantine read no longer returns an evidence-less record;
  // it redirects to the offline evidence query instead of silently losing data.
  assert.throws(() => ledger.quarantine(rejected.id), { code: 'NOT_FOUND' });
  const evidence = ledger.quarantineEvidence(rejected.id);
  assert.equal(evidence.status, 'resolved');
  assert.equal(evidence.envelope.body.sequence, 1);
  assert.equal(evidence.storage.location, 'archive');
  assert.equal(evidence.verification.entryDigest, digest(bad));
  assert.equal(evidence.reason, 'METRIC_OUTSIDE_POLICY');
  assert.equal(ledger.status().archive.archivedQuarantine, 1);
});

test('detached offline volume fails evidence reads without touching online operations', (t) => {
  const { ledger, root, devices } = setup(t);
  ingest(ledger, devices.east, [1]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));
  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  rmSync(root, { recursive: true, force: true });

  assert.throws(() => ledger.recordEvidence(devices.east.id, 1), { code: 'ARCHIVE_UNAVAILABLE' });
  // Online operations and snapshot verification remain available.
  ingest(ledger, devices.east, [2]);
  assert.equal(ledger.progress(devices.east.id).through, 2);
  assert.doesNotThrow(() => ledger.archivePlan());
});

test('audit chain records every archive transition and corruption still fails closed', (t) => {
  const { ledger, path, devices } = setup(t);
  ingest(ledger, devices.east, [1]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client'));
  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });

  const actions = ledger.audit().map((event) => event.action);
  assert.ok(actions.includes('start-archive-job'));
  assert.ok(actions.includes('pump-archive-job'));

  const wrapper = JSON.parse(readFileSync(path, 'utf8'));
  wrapper.state.archiveSegments[Object.keys(wrapper.state.archiveSegments)[0]].payloadDigest = '0'.repeat(64);
  wrapper.checksum = digest(wrapper.state);
  writeFileSync(path, JSON.stringify(wrapper));
  assert.throws(() => ledger.status(), { code: 'INTEGRITY_FAILURE' });
});

test('a second archive job cannot start while one is unfinished', (t) => {
  const { ledger, devices } = setup(t);
  ingest(ledger, devices.east, [1, 2]);
  subscribe(ledger, 'client', ['east']);
  ack(ledger, 'client', lease(ledger, 'client', 1));
  const first = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: first.id, maximum: 1 });
  assert.throws(() => ledger.startArchiveJob({ rootId: 'vault' }), { code: 'CONFLICT' });
  ledger.pumpArchiveJob({ jobId: first.id, maximum: 100 });
  assert.equal(ledger.archiveJob(first.id).status, 'completed');
  // Once the first job is finished a new one is allowed; give it fresh eligible
  // evidence by acknowledging and releasing another batch.
  ingest(ledger, devices.east, [3]);
  ack(ledger, 'client', lease(ledger, 'client', 10));
  assert.doesNotThrow(() => ledger.startArchiveJob({ rootId: 'vault' }));
});

test('interleaved sites keep a per-site archived prefix despite global release indexes', (t) => {
  const { ledger, devices } = setup(t);
  // Global release order interleaves the two sites: w1, e1, w2, e2 ...
  ledger.ingest(envelope(devices.west, 1));
  ledger.ingest(envelope(devices.east, 1));
  ledger.ingest(envelope(devices.west, 2));
  ledger.ingest(envelope(devices.east, 2));
  subscribe(ledger, 'wsub', ['west']);
  subscribe(ledger, 'esub', ['east']);
  const westLease = lease(ledger, 'wsub', 10);
  ack(ledger, 'wsub', westLease);
  // East acknowledges only its first record; its second stays an open obligation.
  const eastLease = lease(ledger, 'esub', 1);
  ack(ledger, 'esub', eastLease);

  const plan = ledger.archivePlan();
  const eligible = plan.eligibleRecords.map((record) => `${record.site}:${record.releaseIndex}`).sort();
  assert.deepEqual(eligible, ['east:2', 'west:1', 'west:3']);
  assert.deepEqual(plan.blockedRecords.map((record) => record.releaseIndex), [4]);

  const job = ledger.startArchiveJob({ rootId: 'vault' });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  ledger.pumpArchiveJob({ jobId: job.id, maximum: 100 });
  assert.equal(ledger.archiveJob(job.id).status, 'completed');

  // Each site's archived range is a prefix of its own release sequence.
  const briefing = ledger.archiveBriefing('esub');
  const east = briefing.sites.find((site) => site.site === 'east');
  assert.equal(east.archivedThrough, 2);
  assert.equal(east.onlineFrom, 3);
  // The unacknowledged east record remains online and is still deliverable.
  assert.equal(ledger.record(devices.east.id, 2).envelope !== undefined, true);
  // Reopening reloads and re-verifies the snapshot, exercising the prefix invariant.
  assert.doesNotThrow(() => ledger.status());
});
