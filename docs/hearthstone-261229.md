# Cho on Hearthstone

Use this procedure on control-plane nodes with [the rendered daemon configuration][config]. Keep the host supervisor as the sole lifecycle owner. Pin the binary digest, configuration, volume, TLS identity and KEK for both boot choices. Keep evidence under the host operation ID outside the Cho volume.

## Release gate

Capture the output of `cho storage manifest` at packaging time for each verified executable. Run the candidate with `cho storage manifest --check fallback.json`. Require success before trial. The [format epoch][format] covers the complete storage stack. A writer change requires checking both directions against the [manifest contract][contract]. The package version alone cannot identify compatible builds.

Keep the [host reader gate][host] in force. A missing contract, an unknown format or a failed read requires manual qualification. For a migration, rehearse both readers and preservation of writes through fallback before scheduling activation.

## Volume and retention

Keep the WAL, MVCC manifest, writer lock, [immutable segments][images] and local key together. Each volume belongs to its original cluster and member. Join a new member with a fresh data directory. Both encrypted modes seal Raft log payloads. During [state transfer][snapshots] the receiving member seals values with its own key. Verify [the format contract][contract] before opening an existing volume.

Budget memory for live values, retained versions, pending writes and pinned snapshots. Use `spill_history` to read checkpointed historical values from the segments. The [optional point cache][config] stores decrypted copies when `l1_cache_max_bytes` is positive. Compact regularly to bound the retained revision window. The [maintenance stream][snapshots] exports a portable Cho image with decrypted records. Protect the client-side copy alongside the recovery material.

## OpenRaft deployment

Run a homogeneous OpenRaft group on fresh or verified compatible volumes. Use the same [peer protocol][peer] and [reader epoch][format] on every member. Initialize a fresh group with the lowest initial voter. Add members as learners and promote them after catch-up. [Membership API][membership]

The [ordered log][failure] persists votes, log entries and purge boundaries. It carries the committed watermark into the next WAL sync. A member whose durable log extends past its durable watermark stays unready and returns `Unavailable` for state, watch and lease operations while peer replication and status remain available, until [recovery][recovery] confirms and applies the cluster commit. A clean shutdown persists the final watermark before exit. Size the [replication window][pipeline] with `max_pipeline_inflight`. Heartbeat requests use independent streams on the same QUIC connection. For long-haul links set `peer_profile = "wan"` consistently across members. Check the [timing profile][timing] against round trips and packet loss before activation.

Stop on a failed manifest or checkpoint check. Preserve incompatible volumes offline. Any offline conversion must preserve the applied log identity, membership, encrypted values, lease grants and [retained Watch history][snapshots] in both directions before cutover.

Leader [KeepAlive][leases] confirms through the local leader lease and falls back to `ReadIndex` when the lease cache is absent or stale. The leader lease assumes bounded clock drift below the configured [election timeout][timing]. Retry an unavailable renewal through the current leader and check the lease and attached keys after a takeover.

## Per-node handoff

1. Verify quorum with `cho ctl member-list`. Choose an existing stable, unleased witness key with a known committed value. Use a high-entropy, non-sensitive witness in an encrypted namespace to exercise the KEK. Keep membership and advertised addresses stable through the trial.
2. Drain writers. Have the supervisor send SIGTERM and wait for exit zero. A timeout or forced stop requires recovery and a fresh check. Keep automatic restarts suspended during inspection.
3. Run `cho storage checkpoint --config /etc/bob/cho.toml --key KEY`. Persist successful JSON output atomically as `point.json`. Protect it as cluster metadata. It includes the key name and a fingerprint of the committed record. Retain the actual volume separately.
4. Run `cho storage verify --config /etc/bob/cho.toml --checkpoint point.json` with both pinned builds on the stopped volume. Budget time for the full local scan. Any error stops activation. Keep the confirmed release available throughout the trial.
5. After starting the selected build, run `cho ctl ready --checkpoint point.json`. [Local verification][probe] allows progress past the checkpoint and requires the original record and membership. Check quorum and the application read separately before moving to the next node.
6. For rollback, use the same live volume with all trial writes. Repeat the handoff with a fresh checkpoint when the trial can drain. After an interrupted trial, let the qualified reader replay the WAL, check the pinned witness and verify the latest acknowledged writes before resuming. Restoring a pre-trial copy can discard acknowledged writes.

## Service health

Use `cho ctl ready` for a bounded local status and MVCC read over the configured Unix socket. It works during leader election. A server with [supervisor notifications][notify] enabled probes that socket before reporting readiness and on each watchdog interval. Use the supervisor's shutdown deadline for process exit. STOPPING signals intent. Successful exit confirms the durable shutdown barrier.

Treat a [persistence or apply failure][failure] as a failed handoff. Preserve the volume and daemon error, verify the storage device and let [WAL recovery][wal] inspect the tail. If recovery rejects an earlier segment, keep that replica offline and restore it from a verified peer. Never trim a segment by hand. Resolve requests interrupted before a reply against the committed state or a request identifier stored in the same transaction before retrying.

[config]: ../src/server/config.rs
[snapshots]: ../src/storage/mvcc/snapshot.rs
[images]: ../src/storage/mvcc/image.rs
[leases]: ../src/raft/node/lease.rs
[format]: ../src/storage/mvcc.rs
[contract]: ../src/bin/cho/storage.rs
[host]: https://github.com/NozdormuCDN/hearthstone/blob/0ac12aa2be3bd11c724d42e67edd619fe21291c3/src/daemon/release.rs
[probe]: ../src/server/checkpoint.rs
[notify]: ../src/bin/cho/notify.rs
[failure]: ../src/raft/log.rs
[recovery]: https://docs.rs/openraft/0.10.2/openraft/raft/struct.Raft.html#method.wait_for_recovery
[peer]: ../src/raft/tls.rs
[membership]: ../src/raft/node/membership.rs
[timing]: ../src/raft/types.rs
[pipeline]: ../src/raft/network/pipeline.rs
[wal]: ../src/storage/wal.rs
