#ifndef KETODISK_APFS_SHIM_H
#define KETODISK_APFS_SHIM_H

#include <stddef.h>
#include <stdint.h>

struct apfs_stat {
    uint64_t dev, ino, nlink, size, blocks, private_size, clone_id, data_allocated;
    int64_t mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
    int64_t birthtime_sec, birthtime_nsec;
    uint32_t mode, uid, gid, flags;
    uint32_t is_dataless, is_compressed, is_immutable, has_allocation;
    uint32_t has_share_flag, may_share_blocks, has_data_allocated;
};

/* All functions return -1 with errno on failure. */
int apfs_disable_atime(void);
int apfs_prevent_materialization(void);
int apfs_is_apfs_volume(const char *path);
int apfs_volume_free_bytes(const char *path, uint64_t *result);
int apfs_volume_mount_point(const char *path, char *result, size_t capacity);
int apfs_directory_access(const char *path, int write_access);
int apfs_file_writable(const char *path);
int apfs_stat_ext(const char *path, struct apfs_stat *out);
int apfs_stat_fd(int fd, struct apfs_stat *out);
int apfs_open_read(const char *path);
int apfs_open_write_stage(const char *path);
int apfs_open_directory(const char *path);
int apfs_has_sparse_holes(int fd);
int apfs_clonefile(const char *source, const char *stage);
int apfs_rename_swap(const char *stage, const char *target);
int apfs_rename_swap_checked(const char *stage, const char *target,
                             const struct apfs_stat *replacement, const struct apfs_stat *original);
int apfs_unlink_checked(const char *path, const struct apfs_stat *expected);
/* 0 no visible owner, 1 another PID, 2 process inspection restricted. */
int apfs_open_elsewhere(const char *path);
typedef void (*apfs_vnode_callback)(void *context, uint64_t dev, uint64_t ino);
/* 0 collected best-effort snapshot, 2 process inspection restricted. */
int apfs_open_vnodes(unsigned shard, unsigned shards, apfs_vnode_callback record, void *context);
typedef void (*apfs_range_callback)(void *context, uint64_t start, uint64_t end);
int apfs_file_extents(int fd, apfs_range_callback record, void *context);
int apfs_decmpfs_xattr_size(int fd, uint64_t *size);
int apfs_copy_metadata(int source, int stage, int skip_compression_xattrs);
int apfs_metadata_equal(int source, int stage, int skip_compression_xattrs);
int apfs_reject_compression_xattrs(int fd);

/* stage must be a fresh, empty temporary file owned by the caller.
 * The caller must discard it on failure and verify its full contents before swap. */
int apfs_compress_lzfse_decmpfs(const char *source, const char *stage);
int apfs_prepare_lzfse_decmpfs(const char *source, const char *stage);
int apfs_lzfse_block_size(const void *input, size_t size, size_t *encoded_size);

#endif
