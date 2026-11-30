#define _DARWIN_C_SOURCE

#include "apfs_shim.h"

#include <compression.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <libkern/OSByteOrder.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#define PROTECTED_FLAGS (UF_IMMUTABLE | SF_IMMUTABLE | UF_APPEND | SF_APPEND)
#define DECMPFS "com.apple.decmpfs"
#define RESOURCE_FORK "com.apple.ResourceFork"

static int fail(int error) {
    errno = error;
    return -1;
}

int apfs_disable_atime(void) {
    return setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_PROCESS,
                          IOPOL_ATIME_UPDATES_OFF);
}

int apfs_prevent_materialization(void) {
    return setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                          IOPOL_SCOPE_PROCESS, IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
}

int apfs_is_apfs_volume(const char *path) {
    struct statfs volume;
    if (statfs(path, &volume) < 0) return -1;
    return strcmp(volume.f_fstypename, "apfs") == 0;
}

int apfs_volume_free_bytes(const char *path, uint64_t *result) {
    struct statfs volume;
    if (statfs(path, &volume) < 0) return -1;
    if (strcmp(volume.f_fstypename, "apfs") != 0) return fail(ENOTSUP);
    if (volume.f_bsize == 0 || volume.f_bavail > UINT64_MAX / volume.f_bsize)
        return fail(EOVERFLOW);
    *result = volume.f_bavail * volume.f_bsize;
    return 0;
}

int apfs_volume_mount_point(const char *path, char *result, size_t capacity) {
    struct statfs volume;
    if (statfs(path, &volume) < 0) return -1;
    if (strcmp(volume.f_fstypename, "apfs") != 0) return fail(ENOTSUP);
    if (strlcpy(result, volume.f_mntonname, capacity) >= capacity)
        return fail(ENAMETOOLONG);
    return 0;
}

static bool same_time(struct timespec a, struct timespec b) {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static bool same_version(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && same_time(a->st_mtimespec, b->st_mtimespec) &&
           same_time(a->st_ctimespec, b->st_ctimespec);
}

static int stat_nofollow(const char *path, struct stat *st) {
    return fstatat(AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY);
}

static int effective_access(const char *path, int mode) {
    if (faccessat(AT_FDCWD, path, mode, AT_EACCESS | AT_SYMLINK_NOFOLLOW_ANY) == 0) return 1;
    return errno == EACCES || errno == EPERM || errno == EROFS ? 0 : -1;
}

int apfs_directory_access(const char *path, int write_access) {
    struct stat st;
    if (stat_nofollow(path, &st) < 0) return -1;
    if (!S_ISDIR(st.st_mode) || (st.st_flags & SF_DATALESS)) return fail(ENOTSUP);
    if (write_access) {
        struct statfs volume;
        if (statfs(path, &volume) < 0) return -1;
        if (volume.f_flags & MNT_RDONLY) return 0;
    }
    return effective_access(path, (write_access ? W_OK : R_OK) | X_OK);
}

int apfs_file_writable(const char *path) {
    struct stat st;
    if (stat_nofollow(path, &st) < 0) return -1;
    if (!S_ISREG(st.st_mode) || (st.st_flags & (SF_DATALESS | PROTECTED_FLAGS)))
        return fail(ENOTSUP);
    return effective_access(path, W_OK);
}

static void basic_stat(struct stat st, struct apfs_stat *out) {
    *out = (struct apfs_stat){
        .dev = (uint32_t)st.st_dev, .ino = st.st_ino, .nlink = st.st_nlink,
        .size = st.st_size, .blocks = st.st_blocks,
        .mtime_sec = st.st_mtimespec.tv_sec, .mtime_nsec = st.st_mtimespec.tv_nsec,
        .ctime_sec = st.st_ctimespec.tv_sec, .ctime_nsec = st.st_ctimespec.tv_nsec,
        .birthtime_sec = st.st_birthtimespec.tv_sec,
        .birthtime_nsec = st.st_birthtimespec.tv_nsec, .mode = st.st_mode,
        .uid = st.st_uid, .gid = st.st_gid, .flags = st.st_flags,
        .is_dataless = (st.st_flags & SF_DATALESS) != 0,
        .is_compressed = (st.st_flags & UF_COMPRESSED) != 0,
        .is_immutable = (st.st_flags & PROTECTED_FLAGS) != 0,
    };
}

int apfs_stat_fd(int fd, struct apfs_stat *out) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    basic_stat(st, out);
    return 0;
}

int apfs_stat_ext(const char *path, struct apfs_stat *out) {
    struct stat st;
    if (stat_nofollow(path, &st) < 0) return -1;
    basic_stat(st, out);
    if ((!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) || out->is_dataless) return 0;

    struct attrlist request = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_RETURNED_ATTRS,
        .fileattr = S_ISREG(st.st_mode) ? ATTR_FILE_DATAALLOCSIZE : 0,
        .forkattr = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
    };
    // The kernel packs each field on a four-byte boundary. Copy the two 64-bit
    // values out of the byte buffer to avoid alignment assumptions.
    unsigned char data[sizeof(uint32_t) + sizeof(attribute_set_t) + 4 * sizeof(uint64_t)];
    if (getattrlist(path, &request, data, sizeof(data),
                    FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW_ANY) < 0) return -1;
    uint32_t length;
    attribute_set_t returned;
    memcpy(&length, data, sizeof(length));
    memcpy(&returned, data + sizeof(length), sizeof(returned));
    if (length < sizeof(length) + sizeof(returned)) return fail(EIO);
    const attrgroup_t required = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID;
    if ((returned.forkattr & required) != required) return 0;
    bool has_flags = (returned.forkattr & ATTR_CMNEXT_EXT_FLAGS) != 0;
    bool has_data_allocated = (returned.fileattr & ATTR_FILE_DATAALLOCSIZE) != 0;
    if (length != sizeof(data) - (has_flags ? 0 : sizeof(uint64_t)) -
                    (has_data_allocated ? 0 : sizeof(uint64_t))) return fail(EIO);
    struct stat current;
    if (stat_nofollow(path, &current) < 0) return -1;
    if (!same_version(&st, &current)) return fail(ESTALE);
    size_t offset = sizeof(length) + sizeof(returned);
    if (has_data_allocated) {
        int64_t allocated;
        memcpy(&allocated, data + offset, sizeof(allocated));
        if (allocated < 0) return fail(EIO);
        out->has_data_allocated = 1;
        out->data_allocated = (uint64_t)allocated;
        offset += sizeof(allocated);
    }
    int64_t private_size;
    memcpy(&private_size, data + offset, sizeof(private_size));
    if (private_size < 0) return fail(EIO);
    out->private_size = (uint64_t)private_size;
    memcpy(&out->clone_id, data + offset + sizeof(private_size), sizeof(out->clone_id));
    out->has_allocation = 1;
    if (has_flags) {
        uint64_t flags;
        memcpy(&flags, data + offset + 2 * sizeof(uint64_t), sizeof(flags));
        out->has_share_flag = 1;
        out->may_share_blocks = (flags & EF_MAY_SHARE_BLOCKS) != 0;
    }
    return 0;
}

static int checked_open(const char *path, int flags, bool directory) {
    struct stat before, after;
    if (apfs_prevent_materialization() < 0 || stat_nofollow(path, &before) < 0) return -1;
    if (!(directory ? S_ISDIR(before.st_mode) : S_ISREG(before.st_mode)) ||
        (before.st_flags & SF_DATALESS)) return fail(ENOTSUP);
    int fd = open(path, flags | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK);
    if (fd < 0) return -1;
    int error = 0;
    if (fstat(fd, &after) < 0)
        error = errno;
    else if ((directory ? (before.st_dev != after.st_dev || before.st_ino != after.st_ino)
                       : !same_version(&before, &after)) || (after.st_flags & SF_DATALESS))
        error = ESTALE;
    if (error == 0) return fd;
    close(fd);
    return fail(error);
}

int apfs_open_read(const char *path) { return checked_open(path, O_RDONLY, false); }

int apfs_open_write_stage(const char *path) {
    int fd = checked_open(path, O_RDWR, false);
    if (fd < 0) return -1;
    struct stat st;
    int error = 0;
    if (fstat(fd, &st) < 0) error = errno;
    else if (st.st_nlink != 1 || (st.st_flags & (PROTECTED_FLAGS | UF_COMPRESSED | SF_DATALESS)))
        error = ENOTSUP;
    if (error == 0) return fd;
    close(fd);
    return fail(error);
}

int apfs_open_directory(const char *path) {
    return checked_open(path, O_RDONLY | O_DIRECTORY, true);
}

int apfs_has_sparse_holes(int fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (!S_ISREG(st.st_mode) || (st.st_flags & (SF_DATALESS | UF_COMPRESSED)))
        return fail(ENOTSUP);
    if (st.st_size == 0) return 0;
    off_t hole = lseek(fd, 0, SEEK_HOLE);
    if (hole < 0) return -1;
    return hole < st.st_size;
}

int apfs_clonefile(const char *source, const char *stage) {
    int fd = apfs_open_read(source);
    if (fd < 0) return -1;
    struct statfs volume;
    int result = fstatfs(fd, &volume);
    if (result == 0) {
        if (strcmp(volume.f_fstypename, "apfs") != 0)
            result = fail(ENOTSUP);
        else
            result = fclonefileat(fd, AT_FDCWD, stage, CLONE_NOFOLLOW_ANY);
    }
    int error = errno;
    close(fd);
    return result == 0 ? 0 : fail(error);
}

static bool expected_version(const struct stat *actual, const struct apfs_stat *expected) {
    return (uint32_t)actual->st_dev == expected->dev && actual->st_ino == expected->ino &&
           actual->st_size >= 0 && (uint64_t)actual->st_size == expected->size &&
           actual->st_mtimespec.tv_sec == expected->mtime_sec &&
           actual->st_mtimespec.tv_nsec == expected->mtime_nsec &&
           actual->st_ctimespec.tv_sec == expected->ctime_sec &&
           actual->st_ctimespec.tv_nsec == expected->ctime_nsec;
}

int apfs_rename_swap_checked(const char *stage, const char *target,
                             const struct apfs_stat *expected_stage,
                             const struct apfs_stat *expected_target) {
    struct stat replacement, original;
    if (stat_nofollow(stage, &replacement) < 0 || stat_nofollow(target, &original) < 0)
        return -1;
    if (S_ISLNK(replacement.st_mode) || S_ISLNK(original.st_mode)) return fail(ELOOP);
    if (!S_ISREG(replacement.st_mode) || !S_ISREG(original.st_mode) ||
        replacement.st_nlink != 1 || original.st_nlink != 1 ||
        ((replacement.st_flags | original.st_flags) & (PROTECTED_FLAGS | SF_DATALESS)))
        return fail(ENOTSUP);
    if (replacement.st_dev != original.st_dev) return fail(EXDEV);
    if ((expected_stage != NULL && !expected_version(&replacement, expected_stage)) ||
        (expected_target != NULL && !expected_version(&original, expected_target)))
        return fail(ESTALE);
    // The preflight rejects leaf symlinks found before the syscall. Darwin
    // may swap a leaf symlink as an entry if it appears after this check.
    // This switches directory entries, changing the installed inode and ctime.
    return renamex_np(stage, target, RENAME_SWAP | RENAME_NOFOLLOW_ANY);
}

int apfs_rename_swap(const char *stage, const char *target) {
    return apfs_rename_swap_checked(stage, target, NULL, NULL);
}

int apfs_unlink_checked(const char *path, const struct apfs_stat *expected) {
    const char *leaf = strrchr(path, '/');
    if (!leaf || !leaf[1]) return fail(EINVAL);
    char *parent = strndup(path, leaf == path ? 1 : (size_t)(leaf - path));
    if (parent == NULL) return -1;
    int fd = apfs_open_directory(parent);
    int error = errno;
    free(parent);
    if (fd < 0) return fail(error);
    struct stat current;
    int result = fstatat(fd, leaf + 1, &current, AT_SYMLINK_NOFOLLOW);
    if (result == 0) {
        if (!S_ISREG(current.st_mode) || current.st_nlink != 1 ||
            (current.st_flags & (PROTECTED_FLAGS | SF_DATALESS)) ||
            !expected_version(&current, expected)) result = fail(ESTALE);
        else result = unlinkat(fd, leaf + 1, 0);
    }
    error = errno;
    close(fd);
    return result == 0 ? 0 : fail(error);
}

int apfs_open_elsewhere(const char *path) {
    const uint32_t flags = PROC_LISTPIDSPATH_EXCLUDE_EVTONLY;
    errno = 0;
    int needed = proc_listpidspath(PROC_ALL_PIDS, 0, path, flags, NULL, 0);
    if (needed < 0 || (needed == 0 && errno != 0))
        return errno == EPERM || errno == EACCES ? 2 : -1;
    if (needed > INT_MAX - 256) return fail(EOVERFLOW);
    int capacity = needed + 256;
    unsigned transient_retries = 0;
    for (;;) {
        int *pids = malloc((size_t)capacity);
        if (pids == NULL) return -1;
        errno = 0;
        int bytes = proc_listpidspath(PROC_ALL_PIDS, 0, path, flags, pids, capacity);
        int error = errno;
        // Darwin reports an empty matching set as zero with EINVAL.
        if (bytes < 0 || (bytes == 0 && error != 0 && error != EINVAL)) {
            free(pids);
            if (error == ESRCH && transient_retries++ < 8) continue;
            if (error == ESRCH) return 2;
            return error == EPERM || error == EACCES ? 2 : fail(error);
        }
        for (int i = 0; i < bytes / (int)sizeof(*pids); i++) {
            if (pids[i] > 0 && pids[i] != getpid()) {
                free(pids);
                return 1;
            }
        }
        free(pids);
        if (bytes < capacity - (int)sizeof(*pids)) return 0;
        if (capacity > INT_MAX / 2) return fail(EOVERFLOW);
        capacity *= 2;
    }
}

static void record_vnode(const struct vnode_info *vnode, apfs_vnode_callback record, void *context) {
    const struct vinfo_stat *st = &vnode->vi_stat;
    if (st->vst_ino != 0 && S_ISREG(st->vst_mode)) record(context, st->vst_dev, st->vst_ino);
}

static int next_list_capacity(int needed, size_t item_size) {
    if (needed <= 0 || needed > INT_MAX / 2 - (int)item_size * 16) return 0;
    return needed * 2 + (int)item_size * 16;
}

static void open_descriptors(int pid, apfs_vnode_callback record, void *context) {
    int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    int capacity = next_list_capacity(needed, sizeof(struct proc_fdinfo));
    if (capacity == 0) return;
    struct proc_fdinfo *fds = malloc((size_t)capacity);
    if (fds == NULL) return;
    int returned = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
    for (int i = 0; i < returned / (int)sizeof(*fds); ++i) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfo information;
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEINFO, &information,
                          sizeof(information)) == sizeof(information) &&
            !(information.pfi.fi_openflags & O_EVTONLY))
            record_vnode(&information.pvi, record, context);
    }
    free(fds);
}

static void open_fileports(int pid, apfs_vnode_callback record, void *context) {
    int needed = proc_pidinfo(pid, PROC_PIDLISTFILEPORTS, 0, NULL, 0);
    int capacity = next_list_capacity(needed, sizeof(struct proc_fileportinfo));
    if (capacity == 0) return;
    struct proc_fileportinfo *ports = malloc((size_t)capacity);
    if (ports == NULL) return;
    int returned = proc_pidinfo(pid, PROC_PIDLISTFILEPORTS, 0, ports, capacity);
    for (int i = 0; i < returned / (int)sizeof(*ports); ++i) {
        if (ports[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfowithpath information;
        if (proc_pidfileportinfo(pid, ports[i].proc_fileport, PROC_PIDFILEPORTVNODEPATHINFO,
                               &information, sizeof(information)) == sizeof(information) &&
            !(information.pfi.fi_openflags & O_EVTONLY))
            record_vnode(&information.pvip.vip_vi, record, context);
    }
    free(ports);
}

// XNU's proc_info_private.h defines this flavor using the public SDK's
// proc_regionwithpathinfo. It skips anonymous regions. Probe support and
// use the public per-region flavor when the running kernel rejects it.
#ifndef PROC_PIDREGIONPATHINFO2
#define PROC_PIDREGIONPATHINFO2 22
#endif

static void open_mappings(int pid, int flavor, apfs_vnode_callback record, void *context) {
    uint64_t address = 0;
    struct proc_regionwithpathinfo region;
    while (proc_pidinfo(pid, flavor, address, &region, sizeof(region)) ==
           sizeof(region)) {
        record_vnode(&region.prp_vip.vip_vi, record, context);
        uint64_t next = region.prp_prinfo.pri_address + region.prp_prinfo.pri_size;
        if (next <= address) break;
        address = next;
    }
}

int apfs_open_vnodes(unsigned shard, unsigned shards, apfs_vnode_callback record, void *context) {
    if (shards == 0 || shard >= shards) return fail(EINVAL);
    errno = 0;
    int needed = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (needed <= 0) return 2;
    int capacity = next_list_capacity(needed, sizeof(pid_t));
    if (capacity == 0) return fail(EOVERFLOW);
    pid_t *pids = malloc((size_t)capacity);
    if (pids == NULL) return -1;
    int returned = proc_listpids(PROC_ALL_PIDS, 0, pids, capacity);
    if (returned <= 0 || returned >= capacity - (int)sizeof(*pids)) {
        free(pids);
        return 2;
    }
    struct proc_regionwithpathinfo probe;
    int flavor = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO2, 0, &probe, sizeof(probe)) ==
                 sizeof(probe) ? PROC_PIDREGIONPATHINFO2 : PROC_PIDREGIONPATHINFO;
    for (int i = 0; i < returned / (int)sizeof(*pids); ++i) {
        if (pids[i] <= 0 || pids[i] == getpid()) continue;
        // Shard by PID, so process-list ordering and churn do not duplicate work.
        if ((unsigned)pids[i] % shards != shard) continue;
        open_descriptors(pids[i], record, context);
        open_fileports(pids[i], record, context);
        open_mappings(pids[i], flavor, record, context);
    }
    free(pids);
    return 0;
}

int apfs_file_extents(int fd, apfs_range_callback record, void *context) {
    struct stat st;
    struct statfs volume;
    if (fstat(fd, &st) < 0 || fstatfs(fd, &volume) < 0) return -1;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
        (st.st_flags & (SF_DATALESS | UF_COMPRESSED)) ||
        strcmp(volume.f_fstypename, "apfs") != 0 || volume.f_bsize == 0)
        return fail(ENOTSUP);
    uint64_t block_size = volume.f_bsize;
    off_t offset = 0;
    while (offset < st.st_size) {
        off_t remaining = st.st_size - offset;
        struct log2phys query = {.l2p_devoffset = offset, .l2p_contigbytes = remaining};
        if (fcntl(fd, F_LOG2PHYS_EXT, &query) < 0) return -1;
        if (query.l2p_contigbytes <= 0) return fail(EIO);
        off_t length = query.l2p_contigbytes < remaining ? query.l2p_contigbytes : remaining;
        if (query.l2p_devoffset >= 0) {
            uint64_t start = (uint64_t)query.l2p_devoffset;
            uint64_t end = start + (uint64_t)length;
            uint64_t aligned_end = ((end - 1) / block_size + 1) * block_size;
            record(context, start / block_size * block_size, aligned_end);
        }
        offset += length;
    }
    return 0;
}

int apfs_decmpfs_xattr_size(int fd, uint64_t *size) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (!S_ISREG(st.st_mode) || (st.st_flags & SF_DATALESS) || !(st.st_flags & UF_COMPRESSED))
        return fail(ENOTSUP);
    ssize_t length = fgetxattr(fd, DECMPFS, NULL, 0, 0, XATTR_SHOWCOMPRESSION);
    if (length < 0) return -1;
    *size = (uint64_t)length;
    return 0;
}

static bool compression_xattr(const char *name) {
    return strcmp(name, DECMPFS) == 0 || strcmp(name, RESOURCE_FORK) == 0;
}

static int list_attrs(int fd, char **names, size_t *size, int options) {
    ssize_t length = flistxattr(fd, NULL, 0, options);
    if (length < 0) return -1;
    char *list = malloc(length > 0 ? (size_t)length : 1);
    if (list == NULL) return -1;
    ssize_t actual = flistxattr(fd, list, (size_t)length, options);
    if (actual != length || (length > 0 && list[length - 1] != '\0')) {
        int error = actual < 0 ? errno : ESTALE;
        free(list);
        return fail(error);
    }
    *names = list;
    *size = (size_t)length;
    return 0;
}

static bool has_attr(const char *list, size_t length, const char *name) {
    for (size_t pos = 0; pos < length; pos += strlen(list + pos) + 1)
        if (strcmp(list + pos, name) == 0) return true;
    return false;
}

static int read_attr(int fd, const char *name, int options, void **value, size_t *length) {
    ssize_t size = fgetxattr(fd, name, NULL, 0, 0, options);
    if (size < 0) return -1;
    void *buffer = malloc(size > 0 ? (size_t)size : 1);
    if (buffer == NULL) return -1;
    ssize_t actual = fgetxattr(fd, name, buffer, (size_t)size, 0, options);
    if (actual != size) {
        int error = actual < 0 ? errno : ESTALE;
        free(buffer);
        return fail(error);
    }
    *value = buffer;
    *length = (size_t)size;
    return 0;
}

static int copy_attrs(int source, int stage, bool skip_compression) {
    const int options = XATTR_SHOWCOMPRESSION;
    char *from = NULL, *to = NULL;
    size_t from_length, to_length;
    int status = -1;
    if (list_attrs(source, &from, &from_length, options) < 0 ||
        list_attrs(stage, &to, &to_length, options) < 0)
        goto done;
    for (size_t pos = 0; pos < to_length; pos += strlen(to + pos) + 1) {
        const char *name = to + pos;
        if (skip_compression && compression_xattr(name)) continue;
        if (!has_attr(from, from_length, name) && fremovexattr(stage, name, options) < 0)
            goto done;
    }
    for (size_t pos = 0; pos < from_length; pos += strlen(from + pos) + 1) {
        const char *name = from + pos;
        if (skip_compression && compression_xattr(name)) continue;
        void *wanted = NULL, *actual = NULL;
        size_t wanted_size, actual_size;
        if (read_attr(source, name, options, &wanted, &wanted_size) < 0) goto done;
        int result = read_attr(stage, name, options, &actual, &actual_size);
        bool matches = result == 0 && actual_size == wanted_size &&
                       memcmp(actual, wanted, wanted_size) == 0;
        free(actual);
        int error = 0;
        if (!matches) {
            if (fsetxattr(stage, name, wanted, wanted_size, 0, options) < 0 ||
                read_attr(stage, name, options, &actual, &actual_size) < 0) {
                error = errno;
            } else {
                matches = actual_size == wanted_size &&
                          memcmp(actual, wanted, wanted_size) == 0;
                free(actual);
                if (!matches) error = EIO;
            }
        }
        free(wanted);
        if (error != 0) {
            fail(error);
            goto done;
        }
    }
    status = 0;
done:;
    int error = errno;
    free(from);
    free(to);
    return status == 0 ? 0 : fail(error);
}

static int equal_acl(acl_t a, acl_t b) {
    if (a == NULL || b == NULL) return a == b;
    ssize_t length = acl_size(a);
    ssize_t other_length = acl_size(b);
    if (length < 0 || other_length < 0) return -1;
    if (length != other_length) return 0;
    void *left = malloc((size_t)length);
    void *right = malloc((size_t)length);
    int result = -1;
    if (left != NULL && right != NULL &&
        acl_copy_ext(left, a, length) >= 0 && acl_copy_ext(right, b, length) >= 0)
        result = memcmp(left, right, (size_t)length) == 0;
    int error = errno;
    free(left);
    free(right);
    return result >= 0 ? result : fail(error);
}

int apfs_metadata_equal(int source, int stage, int skip_compression_xattrs) {
    struct stat a, b;
    if (fstat(source, &a) < 0 || fstat(stage, &b) < 0) return -1;
    if (a.st_mode != b.st_mode || a.st_uid != b.st_uid || a.st_gid != b.st_gid ||
        (a.st_flags & ~UF_COMPRESSED) != (b.st_flags & ~UF_COMPRESSED) ||
        !same_time(a.st_birthtimespec, b.st_birthtimespec) ||
        !same_time(a.st_mtimespec, b.st_mtimespec) ||
        !same_time(a.st_atimespec, b.st_atimespec)) return 0;
    const int options = XATTR_SHOWCOMPRESSION;
    char *left = NULL, *right = NULL;
    size_t left_size, right_size;
    int result = -1;
    if (list_attrs(source, &left, &left_size, options) < 0 ||
        list_attrs(stage, &right, &right_size, options) < 0) goto done;
    for (size_t i = 0; i < right_size; i += strlen(right + i) + 1) {
        const char *name = right + i;
        if (skip_compression_xattrs && compression_xattr(name)) continue;
        if (!has_attr(left, left_size, name)) { result = 0; goto done; }
    }
    for (size_t i = 0; i < left_size; i += strlen(left + i) + 1) {
        const char *name = left + i;
        if (skip_compression_xattrs && compression_xattr(name)) continue;
        if (!has_attr(right, right_size, name)) { result = 0; goto done; }
        void *av = NULL, *bv = NULL;
        size_t an, bn;
        if (read_attr(source, name, options, &av, &an) < 0 ||
            read_attr(stage, name, options, &bv, &bn) < 0) {
            int error = errno;
            free(av);
            free(bv);
            fail(error);
            goto done;
        }
        bool equal = an == bn && memcmp(av, bv, an) == 0;
        free(av);
        free(bv);
        if (!equal) { result = 0; goto done; }
    }
    acl_t first = acl_get_fd_np(source, ACL_TYPE_EXTENDED);
    if (first == NULL && errno != ENOENT) goto done;
    acl_t second = acl_get_fd_np(stage, ACL_TYPE_EXTENDED);
    if (second != NULL || errno == ENOENT) result = equal_acl(first, second);
    int acl_error = errno;
    if (first != NULL) acl_free(first);
    if (second != NULL) acl_free(second);
    errno = acl_error;
done:;
    int error = errno;
    free(left);
    free(right);
    return result >= 0 ? result : fail(error);
}

static int copy_acl(int source, int stage) {
    acl_t wanted = acl_get_fd_np(source, ACL_TYPE_EXTENDED);
    if (wanted == NULL && errno != ENOENT) return -1;
    acl_t actual = acl_get_fd_np(stage, ACL_TYPE_EXTENDED);
    int status = -1;
    if (actual == NULL && errno != ENOENT) goto done;
    int equal = equal_acl(wanted, actual);
    if (equal < 0) goto done;
    if (equal == 0) {
        acl_t empty = wanted == NULL ? acl_init(0) : NULL;
        if (wanted == NULL && empty == NULL) goto done;
        int result = acl_set_fd_np(stage, wanted != NULL ? wanted : empty, ACL_TYPE_EXTENDED);
        int error = errno;
        if (empty != NULL) acl_free(empty);
        if (result < 0) {
            fail(error);
            goto done;
        }
        if (actual != NULL) acl_free(actual);
        actual = acl_get_fd_np(stage, ACL_TYPE_EXTENDED);
        if (actual == NULL && errno != ENOENT) goto done;
        equal = equal_acl(wanted, actual);
        if (equal < 0) goto done;
        if (equal == 0) {
            fail(EIO);
            goto done;
        }
    }
    status = 0;
done:;
    int error = errno;
    if (wanted != NULL) acl_free(wanted);
    if (actual != NULL) acl_free(actual);
    return status == 0 ? 0 : fail(error);
}

int apfs_copy_metadata(int source, int stage, int skip_compression_xattrs) {
    struct stat from, to;
    if (fstat(source, &from) < 0 || fstat(stage, &to) < 0) return -1;
    if (!S_ISREG(from.st_mode) || !S_ISREG(to.st_mode) ||
        (from.st_flags & (PROTECTED_FLAGS | SF_DATALESS)) ||
        (to.st_flags & (PROTECTED_FLAGS | SF_DATALESS)) ||
        (from.st_dev == to.st_dev && from.st_ino == to.st_ino))
        return fail(ENOTSUP);
    if ((to.st_uid != from.st_uid || to.st_gid != from.st_gid) &&
        fchown(stage, from.st_uid, from.st_gid) < 0) return -1;
    if (copy_attrs(source, stage, skip_compression_xattrs != 0) < 0 ||
        fchmod(stage, from.st_mode & ALLPERMS) < 0 ||
        copy_acl(source, stage) < 0) return -1;
    uint32_t flags = (from.st_flags & ~UF_COMPRESSED) | (to.st_flags & UF_COMPRESSED);
    if (flags != to.st_flags && fchflags(stage, flags) < 0) return -1;
    struct attrlist request = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME,
    };
    struct timespec times[] = {from.st_birthtimespec, from.st_mtimespec, from.st_atimespec};
    if (fsetattrlist(stage, &request, times, sizeof(times), 0) < 0 ||
        fstat(stage, &to) < 0) return -1;
    if (to.st_mode != from.st_mode || to.st_uid != from.st_uid || to.st_gid != from.st_gid ||
        to.st_flags != flags || !same_time(to.st_mtimespec, from.st_mtimespec) ||
        !same_time(to.st_birthtimespec, from.st_birthtimespec) ||
        !same_time(to.st_atimespec, from.st_atimespec)) return fail(EIO);
    struct stat current;
    if (fstat(source, &current) < 0) return -1;
    return same_version(&from, &current) ? 0 : fail(ESTALE);
}

enum {
    BLOCK_SIZE = 64 * 1024,
    DECMPFS_HEADER_SIZE = 16,
    DECMPFS_INLINE_LIMIT = 3800,
    DECMPFS_LZFSE_INLINE = 11,
    DECMPFS_LZFSE_FORK = 12,
    DECMPFS_RAW_MARKER = 0xff,
};

static void store_little32(void *destination, uint32_t value) {
    value = OSSwapHostToLittleInt32(value);
    memcpy(destination, &value, sizeof(value));
}

static int read_block(int fd, void *buffer, size_t count, off_t offset) {
    struct stat current;
    if (fstat(fd, &current) < 0) return -1;
    if (current.st_flags & SF_DATALESS) return fail(ENOTSUP);
    size_t received = 0;
    while (received < count) {
        ssize_t bytes = pread(fd, (unsigned char *)buffer + received, count - received,
                              offset + (off_t)received);
        if (bytes < 0 && errno == EINTR) continue;
        if (bytes < 0) return -1;
        if (bytes == 0) return fail(ESTALE);
        received += (size_t)bytes;
    }
    return 0;
}

static size_t encode_block(void *scratch, unsigned char *out, const unsigned char *in,
                           size_t input_size) {
    size_t size = compression_encode_buffer(out, input_size, in, input_size,
                                            scratch, COMPRESSION_LZFSE);
    if (size != 0 && size < input_size) return size;
    out[0] = DECMPFS_RAW_MARKER;
    memcpy(out + 1, in, input_size);
    return input_size + 1;
}

int apfs_lzfse_block_size(const void *input, size_t size, size_t *encoded_size) {
    if (size == 0 || size > BLOCK_SIZE) return fail(EINVAL);
    unsigned char *buffer = malloc(size + 1);
    void *scratch = malloc(compression_encode_scratch_buffer_size(COMPRESSION_LZFSE));
    if (buffer == NULL || scratch == NULL) {
        int error = errno;
        free(buffer);
        free(scratch);
        return fail(error);
    }
    *encoded_size = encode_block(scratch, buffer, input, size);
    free(buffer);
    free(scratch);
    return 0;
}

static int write_fork(int source, int stage, struct stat from, void *scratch,
                      unsigned char *input, unsigned char *output) {
    uint64_t size = (uint64_t)from.st_size;
    uint64_t blocks = (size + BLOCK_SIZE - 1) / BLOCK_SIZE;
    // Reserve enough address space for the largest possible encoding.
    // fsetxattr exposes a 32-bit ResourceFork position.
    uint64_t table_size = (blocks + 1) * sizeof(uint32_t);
    if (table_size + size + blocks > UINT32_MAX) return fail(EFBIG);
    unsigned char *table = malloc((size_t)table_size);
    if (table == NULL) return -1;
    uint32_t position = (uint32_t)table_size;
    int result = -1;
    for (uint64_t index = 0; index < blocks; index++) {
        uint64_t start = index * BLOCK_SIZE;
        size_t length = (size - start < BLOCK_SIZE) ? (size_t)(size - start) : BLOCK_SIZE;
        if (read_block(source, input, length, (off_t)start) < 0) goto done;
        size_t encoded = encode_block(scratch, output, input, length);
        store_little32(table + index * sizeof(uint32_t), position);
        if (fsetxattr(stage, RESOURCE_FORK, output, encoded, position, 0) < 0) goto done;
        position += (uint32_t)encoded;
    }
    store_little32(table + blocks * sizeof(uint32_t), position);
    result = fsetxattr(stage, RESOURCE_FORK, table, (size_t)table_size, 0, 0);
done:;
    int error = errno;
    free(table);
    return result == 0 ? 0 : fail(error);
}

int apfs_reject_compression_xattrs(int fd) {
    if (fgetxattr(fd, DECMPFS, NULL, 0, 0, XATTR_SHOWCOMPRESSION) >= 0)
        return fail(ENOTSUP);
    if (errno != ENOATTR) return -1;
    if (fgetxattr(fd, RESOURCE_FORK, NULL, 0, 0, XATTR_SHOWCOMPRESSION) >= 0)
        return fail(ENOTSUP);
    return errno == ENOATTR ? 0 : -1;
}

static int compress_file(int source, int stage, bool sync) {
    struct stat from, to;
    struct statfs volume;
    if (fstat(source, &from) < 0 || fstat(stage, &to) < 0 || fstatfs(stage, &volume) < 0)
        return -1;
    if (strcmp(volume.f_fstypename, "apfs") != 0 || from.st_dev != to.st_dev ||
        from.st_ino == to.st_ino || from.st_size <= 0 || to.st_size != 0 ||
        from.st_nlink != 1 || to.st_nlink != 1 ||
        ((from.st_flags | to.st_flags) & (UF_COMPRESSED | SF_DATALESS | PROTECTED_FLAGS)))
        return fail(ENOTSUP);
    if (apfs_reject_compression_xattrs(source) < 0 || apfs_reject_compression_xattrs(stage) < 0)
        return -1;

    void *scratch = malloc(compression_encode_scratch_buffer_size(COMPRESSION_LZFSE));
    unsigned char *input = malloc(BLOCK_SIZE);
    unsigned char *output = malloc(DECMPFS_HEADER_SIZE + BLOCK_SIZE + 1);
    int result = -1;
    if (scratch == NULL || input == NULL || output == NULL) goto done;

    size_t inline_size = 0;
    if (from.st_size <= BLOCK_SIZE) {
        size_t length = (size_t)from.st_size;
        if (read_block(source, input, length, 0) < 0) goto done;
        size_t encoded = encode_block(scratch, output + DECMPFS_HEADER_SIZE, input, length);
        if (encoded < length && encoded <= DECMPFS_INLINE_LIMIT) inline_size = encoded;
    }
    if (inline_size == 0 &&
        write_fork(source, stage, from, scratch, input, output) < 0) goto done;

    store_little32(output, UINT32_C(0x636d7066)); // decmpfs magic on disk
    store_little32(output + 4, inline_size ? DECMPFS_LZFSE_INLINE : DECMPFS_LZFSE_FORK);
    uint64_t logical_size = OSSwapHostToLittleInt64((uint64_t)from.st_size);
    memcpy(output + 8, &logical_size, sizeof(logical_size));
    if (fsetxattr(stage, DECMPFS, output, DECMPFS_HEADER_SIZE + inline_size,
                  0, XATTR_CREATE) < 0 ||
        fchflags(stage, to.st_flags | UF_COMPRESSED) < 0 || (sync && fsync(stage) < 0))
        goto done;
    struct stat current;
    if (fstat(source, &current) < 0) goto done;
    if (!same_version(&from, &current)) {
        fail(ESTALE);
        goto done;
    }
    result = 0;
done:;
    int error = errno;
    free(scratch);
    free(input);
    free(output);
    return result == 0 ? 0 : fail(error);
}

static int compress_path(const char *source, const char *stage, bool sync) {
    int in = apfs_open_read(source);
    if (in < 0) return -1;
    int out = checked_open(stage, O_RDWR, false);
    int result = out < 0 ? -1 : compress_file(in, out, sync);
    int error = errno;
    if (out >= 0 && close(out) < 0 && result == 0) {
        error = errno;
        result = -1;
    }
    close(in);
    return result == 0 ? 0 : fail(error);
}

int apfs_compress_lzfse_decmpfs(const char *source, const char *stage) {
    return compress_path(source, stage, true);
}

int apfs_prepare_lzfse_decmpfs(const char *source, const char *stage) {
    return compress_path(source, stage, false);
}
