import { Store } from './storage/store.js';
import { ArchiveStore } from './storage/archive-store.js';
import { TrustRegistry } from './trust/registry.js';
import { Inbox } from './receiving/inbox.js';
import { Subscriptions } from './distribution/subscriptions.js';
import { EvidenceArchive } from './archive/evidence.js';
import { fields, instant, integer, identifier, requireCondition, clone } from './protocol/validation.js';

function responsibilities(state, stores, hooks = null) {
  const registry = new TrustRegistry(state);
  const inbox = new Inbox(state, registry);
  const subscriptions = new Subscriptions(state, registry, inbox);
  const archive = new EvidenceArchive(state, registry, inbox, subscriptions, stores, hooks);
  return { registry, inbox, subscriptions, archive, state };
}

export class TelemetryLedger {
  constructor(path, { clock = Date.now, archiveRoots = {}, archiveHooks = null } = {}) {
    this.store = new Store(path);
    this.clock = clock;
    // Test seam: hooks fire inside the archive transaction, between the durable
    // copy/index phase and online eviction, to simulate obligations changing in
    // that window. Production callers leave it unset.
    this.archiveHooks = archiveHooks;
    // Offline roots are process attachments. Roots recorded in the snapshot are
    // reattached from their stored paths; tests or operators may pre-attach extra
    // roots before the first registration.
    this.archiveStores = new Map();
    for (const [id, rootPath] of Object.entries(archiveRoots)) {
      this.attachArchiveRoot(id, rootPath);
    }
  }

  attachArchiveRoot(id, rootPath) {
    identifier(id, 'archive root');
    requireCondition(typeof rootPath === 'string' && rootPath.length > 0, 'INVALID_INPUT', 'archive root path required');
    this.archiveStores.set(id, new ArchiveStore(rootPath));
    return this;
  }

  // Roots persisted in the snapshot are attached lazily on first use so a
  // missing offline volume does not block unrelated online operations.
  storesFor(state) {
    for (const [id, root] of Object.entries(state.archiveRoots)) {
      if (!this.archiveStores.has(id)) {
        this.archiveStores.set(id, new ArchiveStore(root.path));
      }
    }
    return this.archiveStores;
  }

  change(action, input, operation) {
    const now = instant(this.clock);
    return this.store.transaction(action, input, now, (state) =>
      operation(responsibilities(state, this.storesFor(state), this.archiveHooks), now));
  }

  query(operation) {
    const state = this.store.read();
    return operation(responsibilities(state, this.storesFor(state), this.archiveHooks));
  }

  registerSite(input) {
    return this.change('register-site', input, ({ registry }, now) => registry.registerSite(input, now));
  }

  updateSite(input) {
    return this.change('update-site', input, ({ registry }, now) => registry.updateSite(input, now));
  }

  registerDevice(input) {
    return this.change('register-device', input, ({ registry }, now) => registry.registerDevice(input, now));
  }

  revokeDevice(input) {
    return this.change('revoke-device', input, ({ registry }, now) => ({
      device: registry.revokeDevice(input, now),
    }));
  }

  disableSite(input) {
    return this.change('disable-site', input, ({ registry, subscriptions }, now) => {
      const site = registry.disableSite(input, now);
      const affectedSubscriptions = subscriptions.onSiteDisabled(site.id, now);
      return { site, affectedSubscriptions };
    });
  }

  ingest(envelope) {
    return this.change('ingest', envelope, ({ inbox }, now) => inbox.ingest(envelope, now));
  }

  ingestBatch(envelopes) {
    requireCondition(Array.isArray(envelopes) && envelopes.length > 0 && envelopes.length <= 100,
      'INVALID_INPUT', 'batch must have between 1 and 100 envelopes');
    return this.change('ingest-batch', envelopes, ({ inbox }, now) => ({
      decisions: envelopes.map((envelope) => inbox.ingest(envelope, now)),
    }));
  }

  registerSubscription(input) {
    return this.change('register-subscription', input, ({ subscriptions }, now) => subscriptions.register(input, now));
  }

  changeScope(input) {
    return this.change('change-scope', input, ({ subscriptions }, now) => subscriptions.changeScope(input, now));
  }

  deactivateSubscription(input) {
    return this.change('deactivate-subscription', input, ({ subscriptions }, now) => subscriptions.deactivate(input, now));
  }

  lease(input) {
    return this.change('lease', input, ({ subscriptions }, now) => subscriptions.lease(input, now));
  }

  ack(input) {
    return this.change('ack', input, ({ subscriptions }, now) => subscriptions.ack(input, now));
  }

  abandon(input) {
    return this.change('abandon', input, ({ subscriptions }, now) => subscriptions.abandon(input, now));
  }

  sites() {
    return this.query(({ registry }) => registry.listSites());
  }

  devices(site) {
    return this.query(({ registry }) => registry.listDevices(site));
  }

  device(id) {
    return this.query(({ registry }) => registry.device(id));
  }

  progress(device) {
    return this.query(({ inbox }) => inbox.progress(device));
  }

  record(device, sequence) {
    return this.query(({ inbox }) => inbox.record(device, sequence));
  }

  attempts(query = {}) {
    fields(query, [], ['device', 'outcome', 'after', 'limit']);
    return this.query(({ inbox }) => inbox.attempts(query));
  }

  quarantine(id) {
    return this.query(({ inbox }) => inbox.quarantine(id));
  }

  subscriptions() {
    return this.query(({ subscriptions }) => subscriptions.list());
  }

  subscription(id) {
    return this.query(({ subscriptions }) => subscriptions.get(id));
  }

  history(id) {
    return this.query(({ subscriptions }) => subscriptions.history(id));
  }

  backlog(id) {
    return this.query(({ subscriptions }) => subscriptions.backlog(id));
  }

  archiveBriefing(id) {
    return this.query(({ subscriptions }) => subscriptions.archiveBriefing(id));
  }

  registerArchiveRoot(input) {
    return this.change('register-archive-root', input, ({ archive }, now) => archive.registerRoot(input, now));
  }

  archiveRoots() {
    return this.query(({ archive }) => archive.listRoots());
  }

  archivePlan(input = {}) {
    fields(input, [], ['rootId', 'site', 'limit']);
    return this.query(({ archive }) => archive.plan(input));
  }

  startArchiveJob(input) {
    return this.change('start-archive-job', input, ({ archive }, now) => archive.startJob(input, now));
  }

  pumpArchiveJob(input) {
    return this.change('pump-archive-job', input, ({ archive }, now) => archive.pump(input, now));
  }

  archiveJob(id) {
    integer(id, 'job id', 1);
    return this.query(({ archive }) => archive.jobStatus(id));
  }

  archiveJobs() {
    return this.query(({ archive }) => archive.listJobs());
  }

  resolveQuarantine(input) {
    return this.change('resolve-quarantine', input, ({ archive }, now) => archive.resolveQuarantine(input, now));
  }

  recordEvidence(device, sequence) {
    return this.query(({ archive }) => archive.recordEvidence(device, sequence));
  }

  quarantineEvidence(id) {
    integer(id, 'attemptId', 1);
    return this.query(({ archive }) => archive.quarantineEvidence(id));
  }

  acknowledgeArchived(input) {
    return this.change('acknowledge-archived', input, ({ archive }, now) => archive.acknowledgeArchived(input, now));
  }

  verifyArchiveSegment(input) {
    fields(input, ['rootId', 'segmentId']);
    return this.query(({ archive, state }) => {
      const rootId = identifier(input.rootId, 'rootId');
      const segmentId = identifier(input.segmentId, 'segmentId');
      const root = state.archiveRoots[rootId];
      requireCondition(root, 'NOT_FOUND', 'archive root not found');
      requireCondition(state.archiveSegments[segmentId]?.rootId === rootId,
        'NOT_FOUND', 'segment is not registered under this root');
      const store = archive.storeFor(rootId);
      const result = store.verifySegment(segmentId);
      return {
        ...result,
        rootId,
        rootPath: root.path,
        registeredAt: state.archiveSegments[segmentId].createdAt,
      };
    });
  }

  status() {
    return this.query(({ inbox, registry, subscriptions, archive, state }) => ({
      receiving: inbox.status(),
      sites: registry.listSites().map((site) => ({
        id: site.id,
        active: site.active,
        revision: site.revision,
      })),
      subscriptions: subscriptions.list().map((subscription) => ({
        id: subscription.id,
        active: subscription.active,
        revision: subscription.revision,
        cursor: subscription.cursor,
        activeLease: subscription.activeLease,
      })),
      archive: {
        roots: Object.keys(state.archiveRoots),
        segments: Object.keys(state.archiveSegments).length,
        jobs: archive.listJobs().map((job) => ({
          id: job.id,
          status: job.status,
          rootId: job.rootId,
          copied: job.copied,
          evicted: job.evicted,
          pending: job.pending,
        })),
        archivedRecords: archive.countArchivedRecords(),
        archivedQuarantine: archive.countArchivedQuarantine(),
      },
      audit: {
        count: state.audit.length,
        head: state.audit.at(-1)?.hash ?? null,
      },
    }));
  }

  audit(query = {}) {
    fields(query, [], ['after', 'limit', 'action']);
    const after = query.after ?? 0;
    const limit = query.limit ?? 100;
    integer(after, 'after');
    integer(limit, 'limit', 1, 1000);
    if (query.action !== undefined) {
      identifier(query.action, 'action');
    }
    return this.query(({ state }) => state.audit
      .filter((event) => event.sequence > after && (query.action === undefined || event.action === query.action))
      .slice(0, limit)
      .map(clone));
  }

  recoverLock() {
    return this.store.recoverLock();
  }
}
