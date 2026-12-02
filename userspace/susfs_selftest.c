// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int read_file_str(const char *path, char *buf, size_t sz)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;
    size_t pos = 0;
    while (pos + 1 < sz) {
        ssize_t n = read(fd, buf + pos, sz - 1 - pos);
        if (n <= 0)
            break;
        pos += (size_t)n;
    }
    buf[pos] = '\0';
    close(fd);
    return (int)pos;
}

static int cmd_child_probe(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    uid_t uid = (uid_t)strtoul(argv[1], NULL, 10);
    if (setgid(uid) != 0 || setuid(uid) != 0) {
        perror("setuid/setgid");
        return 2;
    }

    const char *mode = argv[0];
    if (!strcmp(mode, "cmdline")) {
        char buf[4096];
        if (read_file_str("/proc/cmdline", buf, sizeof(buf)) < 0)
            return 2;
        if (strstr(buf, "verifiedbootstate=green")) {
            puts("PASS cmdline=green");
            return 0;
        }
        printf("FAIL cmdline=%s\n", buf);
        return 1;
    }

    if (!strcmp(mode, "uname")) {
        struct utsname u;
        if (uname(&u) != 0)
            return 2;
        printf("release=%s version=%s\n", u.release, u.version);
        return 0;
    }

    if (!strcmp(mode, "mounts")) {
        const char *needle = argc >= 3 ? argv[2] : "";
        char *buf = malloc(131072);
        if (!buf) return 2;
        int n = read_file_str("/proc/self/mounts", buf, 131072);
        if (n < 0) { free(buf); return 2; }
        int vendor_hits = 0;
        char *p = buf;
        while ((p = strstr(p, "/mnt/vendor/my_")) != NULL) {
            vendor_hits++;
            p += 15;
        }
        int needle_hits = (needle[0] && strstr(buf, needle)) ? 1 : 0;
        printf("vendor_overlays=%d needle_present=%d\n", vendor_hits, needle_hits);
        free(buf);
        return (vendor_hits > 0) ? 0 : 1;
    }

    if (!strcmp(mode, "kstat")) {
        if (argc < 3) return 2;
        struct stat st;
        struct statfs sfs;
        if (stat(argv[2], &st) != 0) {
            perror("stat");
            return 2;
        }
        memset(&sfs, 0, sizeof(sfs));
        (void)statfs(argv[2], &sfs);
        printf("ino=%llu dev=%lu size=%lld f_type=0x%lx\n",
               (unsigned long long)st.st_ino,
               (unsigned long)st.st_dev,
               (long long)st.st_size,
               (unsigned long)sfs.f_type);
        return 0;
    }

    if (!strcmp(mode, "maps")) {
        if (argc < 3) return 2;
        const char *mpath = argv[2];
        const char *sub = strrchr(mpath, '/');
        sub = sub ? sub + 1 : mpath;

        int fd = open(mpath, O_RDONLY);
        if (fd < 0) {
            perror("open map file");
            return 2;
        }
        void *addr = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        if (addr == MAP_FAILED) {
            perror("mmap");
            close(fd);
            return 2;
        }

        char *buf = malloc(262144);
        int in_maps = 0, in_smaps = 0, in_map_files = 0;
        if (read_file_str("/proc/self/maps", buf, 262144) > 0 && strstr(buf, sub))
            in_maps = 1;
        if (read_file_str("/proc/self/smaps", buf, 262144) > 0 && strstr(buf, sub))
            in_smaps = 1;

        DIR *d = opendir("/proc/self/map_files");
        if (d) {
            struct dirent *de;
            char linkpath[256], target[256];
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.') continue;
                snprintf(linkpath, sizeof(linkpath), "/proc/self/map_files/%s", de->d_name);
                ssize_t rl = readlink(linkpath, target, sizeof(target) - 1);
                if (rl > 0) {
                    target[rl] = '\0';
                    if (strstr(target, sub))
                        in_map_files = 1;
                }
            }
            closedir(d);
        }

        uint64_t pm_entry = 0xdeadbeefULL;
        ssize_t pm_ret = -1;
        int pfd = open("/proc/self/pagemap", O_RDONLY);
        if (pfd >= 0) {
            volatile unsigned char touch = *(volatile unsigned char *)addr;
            (void)touch;
            off_t off = (off_t)(((uintptr_t)addr >> 12) * sizeof(uint64_t));
            pm_ret = pread(pfd, &pm_entry, sizeof(pm_entry), off);
            close(pfd);
        }

        printf("in_maps=%d in_smaps=%d in_map_files=%d pagemap_ret=%zd pagemap_val=0x%llx\n",
               in_maps, in_smaps, in_map_files, pm_ret, (unsigned long long)pm_entry);
        free(buf);
        munmap(addr, 4096);
        close(fd);
        return (in_maps || in_smaps || in_map_files) ? 1 : 0;
    }

    if (!strcmp(mode, "priority")) {
        if (argc < 3) return 2;
        uid_t target_uid = (uid_t)strtoul(argv[2], NULL, 10);
        errno = 0;
        int r = getpriority(PRIO_USER, target_uid);
        int e = errno;
        printf("getpriority(uid=%u) ret=%d errno=%d (%s)\n", target_uid, r, e, strerror(e));
        return (r == -1 && e == ESRCH) ? 0 : 1;
    }

    if (!strcmp(mode, "kstat_maps")) {
        if (argc < 3) return 2;
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return 2;
        void *addr = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
        if (addr == MAP_FAILED) { close(fd); return 2; }
        char *buf = malloc(262144);
        const char *sub = strrchr(argv[2], '/');
        sub = sub ? sub + 1 : argv[2];
        int found = 0;
        if (read_file_str("/proc/self/maps", buf, 262144) > 0) {
            char *p = buf;
            while ((p = strchr(p, '\n')) != NULL) {
                char *ls = p + 1;
                char *le = strchr(ls, '\n');
                if (!le) break;
                *le = '\0';
                if (strstr(ls, sub)) {
                    puts(ls);
                    found = 1;
                    break;
                }
                *le = '\n';
                p = le;
            }
        }
        free(buf);
        munmap(addr, 4096);
        close(fd);
        return found ? 0 : 1;
    }

    if (!strcmp(mode, "kstat_fdinfo")) {
        if (argc < 3) return 2;
        int ifd = inotify_init();
        if (ifd < 0) return 2;
        int wd = inotify_add_watch(ifd, argv[2], IN_ATTRIB);
        if (wd < 0) { close(ifd); return 2; }
        char p[64], buf[1024];
        snprintf(p, sizeof(p), "/proc/self/fdinfo/%d", ifd);
        if (read_file_str(p, buf, sizeof(buf)) > 0) {
            char *line = strstr(buf, "inotify wd:");
            if (line) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                puts(line);
            }
        }
        close(ifd);
        return 0;
    }

    return 2;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "prio_loop") && argc >= 3) {
        uid_t u = (uid_t)strtoul(argv[2], NULL, 10);
        if (setgid(u) != 0 || setuid(u) != 0) return 2;
        sleep(3);
        return 0;
    }
    if (argc >= 3)
        return cmd_child_probe(argc - 1, argv + 1);
    fprintf(stderr, "Usage: %s <cmdline|uname|mounts|kstat|maps|kstat_maps|kstat_fdinfo|priority> <uid> [arg]\n", argv[0]);
    return 1;
}
