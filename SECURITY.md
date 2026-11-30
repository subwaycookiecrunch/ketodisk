# Safety and recovery

ketodisk runs without administrator privileges and is intended for regular files that are no longer being written. Before installing a replacement, ketodisk reopens both files and compares their SHA-256 digests. Scan and dry-run only inspect files. Apply requires confirmation or `--yes`.

## Replacement transaction

1. **Stage.** Recheck the candidate and create the replacement beside it. Record the original and stage identities in a locked transaction journal.
2. **Verify.** Preserve metadata and compare SHA-256 digests of fresh POSIX reads of the original and replacement. Synchronize the stage and write the digest to the journal. Wait for the pre-swap drive-cache flush.
3. **Check open references.** Check device and inode against a snapshot of visible vnode descriptors, fileports, and mappings. A match returns `OpenByAnotherProcess`. Refresh the snapshot after 250 ms and fall back to pathname-based `proc_listpidspath` if collection is incomplete or stale. Individual replacements and orphan recovery also use the pathname check. macOS process visibility varies by UID and sandbox. A process can acquire a reference after the check.
4. **Recheck identity and swap.** Check device, inode, size, mtime and ctime against the verified versions. Recheck cooldown, SQLite sidecars and target eligibility. Use native `RENAME_SWAP` to exchange the directory entries and keep the displaced inode at the staging path.
5. **Check for rollback.** Verify the identities, versions, displaced file digest, and preserved metadata immediately after the swap. Accept APFS's swap-induced ctime update only within the syscall window. If checks detect drift, attempt to swap back. Keep recovery artifacts when rollback or cleanup cannot safely identify both files.
6. **Unlink and flush.** Recheck the displaced inode's verified post-swap version immediately before unlinking it. Synchronize the directory and wait for the post-swap drive-cache flush.

## Exclusions

- Dataless files and directories flagged `SF_DATALESS`, including iCloud placeholders. The process disables dataless materialization before file access.
- Protected system roots such as `/System`, `/Library`, and `/Applications`. An explicitly selected scratch directory under `/private/tmp` is eligible when its top-level temp directory belongs to the current user and has mode `0700`. Scan also excludes `.app`, `.framework`, `.bundle`, `.kext`, and `.pkg` trees and recognized Time Machine backup paths.
- Hard links, symlinks, sparse files, empty files, immutable or append-only files, and unsupported file types. Scan skips known shared clones and files whose APFS allocation cannot be verified. Apply checks write permission.
- SQLite `-wal` and `-shm` files and their corresponding databases while either sidecar is present. This check runs during scan and again before swap.
- Recently modified files. The `--min-age` cooldown defaults to five minutes, measured from mtime at scan and before swap.
- Hidden paths by default, paths reserved for ketodisk stages, and nested mount boundaries. Clones require the same APFS device.

## Concurrent writers

**Avoid live VM images, actively written databases, and other files with live writers.** `RENAME_SWAP` changes directory entries. An already-open descriptor or writable shared mapping remains attached to its old inode. User-space checks and unlink are separate operations. A write racing the final check or made after unlink can reach the displaced inode and be lost when its last reference closes. On the tested APFS volume, `exchangedata(2)` returned `ENOTSUP`, and exclusive kernel write leases returned `EPERM` for the unprivileged process.

## Crash recovery

After an interrupted apply, close writers and run recovery on the affected directory.

```sh
ketodisk doctor --clean-temp ~/Projects/archive
```

Stages and journals live beside the target. Recovery checks journal ownership, the transaction lock, inode identities, process visibility, and available verification records. Post-swap cleanup requires both files to match the durable SHA-256 record and agree on preserved metadata. Review any `Retained` entries. Keep their stages and journals for investigation, since a live, changed, or ambiguous artifact may hold data. A `.ketodisk.tmp.*` name alone is insufficient evidence for deletion.

Each transaction synchronizes its own stage, journal, and directory changes. Parallel transactions on the same APFS device share drive-cache flushes. All participants wait for the pre-swap barrier, and transactions that join after a barrier starts wait for the next one.

## Files and metadata

Apply preserves readable bytes, ownership, POSIX mode, birthtime, mtime, atime, supported BSD flags, extended attributes, Finder information, and ACLs. The compression engine manages the compression flag and compression attributes. Uncompressed files with an existing resource fork are excluded from conversion to transparent compression. A preservation error aborts the file.

Atomic replacement changes `st_ino` and ctime. Incremental backup software such as Time Machine or rsync can re-index replaced files. The process disables VFS atime updates before accessing candidates.

## Storage accounting

The JSON audit includes private APFS allocation. The text audit shows measured file block recovery and the OS-asynchronous `statfs` free-space change. APFS can omit shared blocks and compressed resource-fork allocation from the private counter. The volume delta can vary with delayed allocation accounting, snapshots, and other activity on the volume. Local Time Machine snapshots can pin blocks until macOS thins them.
