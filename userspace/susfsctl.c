// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "susfs_kpm_uapi.h"

#ifndef SYS_add_key
#define SYS_add_key 217
#endif

#define SUSFS_DEFAULT_CONF "/data/adb/realme_core/susfs.conf"
#define SUSFS_CONF_DIR     "/data/adb/realme_core"

static const char *get_conf_path(void)
{
    const char *env = getenv("SUSFS_CONF");
    return (env && *env) ? env : SUSFS_DEFAULT_CONF;
}

static inline uint64_t encode_kdev(dev_t d)
{
    return ((uint64_t)major(d) << 20) | (uint64_t)minor(d);
}

static int susfs_call(uint32_t cmd, void *data, uint32_t len, uint32_t flags)
{
    struct susfs_kpm_ioctl req;
    memset(&req, 0, sizeof(req));
    req.magic = SUSFS_KPM_MAGIC;
    req.abi_ver = SUSFS_KPM_ABI_VER;
    req.cmd = cmd;
    req.data_len = len;
    req.flags = flags;
    req.data_ptr = (uint64_t)(uintptr_t)data;

    uint64_t ptr = (uint64_t)(uintptr_t)&req;
    errno = 0;
    long ret = syscall(SYS_add_key, SUSFS_KPM_KEY_TYPE_NAME, "trigger", &ptr, sizeof(ptr), -1);
    if (ret == -1 && errno == ECANCELED)
        return req.err;
    if (errno == ENODEV || errno == ENOENT)
        return -ENODEV;
    return errno ? -errno : -EIO;
}

static void print_json_str(const char *s)
{
    putchar('"');
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c < 0x20) {
            printf("\\u%04x", c);
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static void append_quoted_tok(char *dst, size_t cap, const char *tok)
{
    size_t pos = strlen(dst);
    int need_quote = (*tok == '\0');
    for (const char *p = tok; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '"' || *p == '\'' || *p == '#') {
            need_quote = 1;
            break;
        }
    }
    if (pos && pos + 1 < cap)
        dst[pos++] = ' ';
    if (!need_quote) {
        snprintf(dst + pos, cap - pos, "%s", tok);
        return;
    }
    if (pos + 1 < cap)
        dst[pos++] = '"';
    for (const char *p = tok; *p && pos + 2 < cap; p++) {
        if (*p == '"' || *p == '\\')
            dst[pos++] = ' ';
        else
            dst[pos++] = *p;
    }
    if (pos + 1 < cap)
        dst[pos++] = '"';
    dst[pos] = '\0';
}

static int tokenize_line(char *buf, char **toks, int max_toks)
{
    char *p = buf;
    int ntok = 0;
    while (*p && ntok < max_toks) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '#')
            break;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            toks[ntok++] = p;
            while (*p && *p != q)
                p++;
            if (*p == q)
                *p++ = '\0';
        } else {
            toks[ntok++] = p;
            while (*p && *p != ' ' && *p != '\t')
                p++;
            if (*p)
                *p++ = '\0';
        }
    }
    return ntok;
}

struct line_list {
    char **items;
    size_t count;
    size_t cap;
};

static void lines_free(struct line_list *ll)
{
    for (size_t i = 0; i < ll->count; i++)
        free(ll->items[i]);
    free(ll->items);
    ll->items = NULL;
    ll->count = ll->cap = 0;
}

static void lines_push(struct line_list *ll, const char *s)
{
    if (ll->count >= ll->cap) {
        ll->cap = ll->cap ? ll->cap * 2 : 32;
        ll->items = realloc(ll->items, ll->cap * sizeof(char *));
    }
    ll->items[ll->count++] = strdup(s);
}

static void lines_load(const char *path, struct line_list *ll)
{
    memset(ll, 0, sizeof(*ll));
    FILE *fp = fopen(path, "r");
    if (!fp) {
        lines_push(ll, "# SuSFS KPM persistent configuration");
        lines_push(ll, "uidmode non_su");
        lines_push(ll, "cmdline green");
        return;
    }
    char buf[4608];
    while (fgets(buf, sizeof(buf), fp)) {
        size_t len = strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
        lines_push(ll, buf);
    }
    fclose(fp);
}

static int lines_write_atomic(const char *path, const struct line_list *ll)
{
    mkdir("/data/adb", 0755);
    mkdir(SUSFS_CONF_DIR, 0755);

    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -errno;
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        int e = errno;
        close(fd);
        unlink(tmp);
        return -e;
    }
    for (size_t i = 0; i < ll->count; i++)
        fprintf(fp, "%s\n", ll->items[i]);
    fflush(fp);
    fsync(fileno(fp));
    fclose(fp);
    chmod(tmp, 0600);
    if (rename(tmp, path) != 0) {
        int e = errno;
        unlink(tmp);
        return -e;
    }
    return 0;
}

static void lines_remove_prefix(struct line_list *ll, const char *prefix)
{
    size_t plen = strlen(prefix);
    size_t w = 0;
    for (size_t i = 0; i < ll->count; i++) {
        const char *s = ll->items[i];
        while (*s == ' ' || *s == '\t') s++;
        if (strncmp(s, prefix, plen) == 0 && (s[plen] == ' ' || s[plen] == '\t' || s[plen] == '\0')) {
            free(ll->items[i]);
            continue;
        }
        ll->items[w++] = ll->items[i];
    }
    ll->count = w;
}

static void lines_replace_singleton(struct line_list *ll, const char *cmd_prefix, const char *new_line)
{
    lines_remove_prefix(ll, cmd_prefix);
    lines_push(ll, new_line);
}

struct feat_map_item {
    const char *name;
    uint32_t bit;
};

static const struct feat_map_item g_feats[] = {
    { "mount",    SUSFS_FEAT_MOUNT },
    { "kstat",    SUSFS_FEAT_KSTAT },
    { "map",      SUSFS_FEAT_MAP },
    { "cmdline",  SUSFS_FEAT_CMDLINE },
    { "uname",    SUSFS_FEAT_UNAME },
    { "symbols",  SUSFS_FEAT_HIDE_SYMBOLS },
    { "avc",      SUSFS_FEAT_AVC_SPOOF },
    { "priority", SUSFS_FEAT_PRIORITY_UID },
    { "path",     SUSFS_FEAT_PATH },
};

static int parse_feat_arg(const char *s, uint32_t *out)
{
    if (!strcmp(s, "all")) {
        *out = SUSFS_FEAT_ALL_MASK;
        return 0;
    }
    for (size_t i = 0; i < sizeof(g_feats) / sizeof(g_feats[0]); i++) {
        if (!strcmp(s, g_feats[i].name)) {
            *out = g_feats[i].bit;
            return 0;
        }
    }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        char *end = NULL;
        unsigned long v = strtoul(s, &end, 16);
        if (end && *end == '\0') {
            *out = (uint32_t)(v & SUSFS_FEAT_ALL_MASK);
            return 0;
        }
    }
    return -1;
}

static int parse_u64(const char *s, uint64_t *out)
{
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || !end || *end != '\0')
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static int parse_i64(const char *s, int64_t *out)
{
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 0);
    if (errno || !end || *end != '\0')
        return -1;
    *out = (int64_t)v;
    return 0;
}

static int parse_dev_arg(const char *s, uint64_t *out_kdev)
{
    const char *colon = strchr(s, ':');
    if (colon) {
        char a[32];
        size_t alen = (size_t)(colon - s);
        uint64_t maj = 0, min = 0;
        if (alen == 0 || alen >= sizeof(a))
            return -1;
        memcpy(a, s, alen);
        a[alen] = '\0';
        if (parse_u64(a, &maj) || parse_u64(colon + 1, &min))
            return -1;
        *out_kdev = (maj << 20) | (min & 0xfffffULL);
        return 0;
    }
    return parse_u64(s, out_kdev);
}

static int parse_timespec_arg(const char *s, int64_t *sec, int64_t *nsec)
{
    const char *colon = strchr(s, ':');
    if (!colon)
        colon = strchr(s, '.');
    if (colon) {
        char a[32];
        size_t alen = (size_t)(colon - s);
        if (alen == 0 || alen >= sizeof(a))
            return -1;
        memcpy(a, s, alen);
        a[alen] = '\0';
        if (parse_i64(a, sec) || parse_i64(colon + 1, nsec))
            return -1;
        return 0;
    }
    *nsec = 0;
    return parse_i64(s, sec);
}

static int resolve_pkg_uid(const char *pkg_or_uid, uint32_t *out_uid)
{
    char *end = NULL;
    unsigned long v = strtoul(pkg_or_uid, &end, 10);
    if (*pkg_or_uid != '\0' && end && *end == '\0') {
        *out_uid = (uint32_t)v;
        return 0;
    }

    FILE *fp = fopen("/data/system/packages.list", "r");
    if (!fp)
        return -errno;

    char line[1024];
    int found = -ENOENT;
    while (fgets(line, sizeof(line), fp)) {
        char pkg[256];
        unsigned int uid = 0;
        if (sscanf(line, "%255s %u", pkg, &uid) == 2 && strcmp(pkg, pkg_or_uid) == 0) {
            *out_uid = (uint32_t)uid;
            found = 0;
            break;
        }
    }
    fclose(fp);
    return found;
}

static int cmd_status(int json_mode)
{
    struct susfs_status_resp st;
    memset(&st, 0, sizeof(st));
    int rc = susfs_call(SUSFS_CMD_GET_STATUS, &st, sizeof(st), 0);
    if (rc < 0) {
        if (json_mode) {
            printf("{\"loaded\":false,\"err\":%d}\n", rc);
            return 0;
        }
        fprintf(stderr, "susfsctl status failed: %d (%s)\n", rc,
                rc == -ENODEV ? "susfs.kpm not loaded" : strerror(-rc));
        return 1;
    }

    if (json_mode) {
        printf("{\"loaded\":true,\"abi_ver\":%u,\"kver\":%u,\"kpver\":%u,"
               "\"feature_mask\":%u,\"hooked_mask\":%u,\"uid_mode\":%u,"
               "\"mount_rule_count\":%u,\"kstat_rule_count\":%u,"
               "\"map_rule_count\":%u,\"path_rule_count\":%u,\"priority_uid_count\":%u,"
               "\"hide_sym_count\":%u,\"avc_domain_count\":%u,"
               "\"cmdline_spoofed\":%u,\"uname_spoofed\":%u,"
               "\"s_show_addr\":\"0x%llx\",\"fd_seq_show_addr\":\"0x%llx\","
               "\"uname_release\":",
               st.abi_ver, st.kver, st.kpver,
               st.feature_mask, st.hooked_mask, st.uid_mode,
               st.mount_rule_count, st.kstat_rule_count,
               st.map_rule_count, st.path_rule_count, st.priority_uid_count,
               st.hide_sym_count, st.avc_domain_count,
               st.cmdline_spoofed, st.uname_spoofed,
               (unsigned long long)st.s_show_addr,
               (unsigned long long)st.fd_seq_show_addr);
        print_json_str(st.uname_release);
        fputs(",\"uname_version\":", stdout);
        print_json_str(st.uname_version);
        fputs(",\"avc_target_ctx\":", stdout);
        print_json_str(st.avc_target_ctx);
        fputs(",\"cmdline_preview\":", stdout);
        print_json_str(st.cmdline_preview);
        fputs(",\"features\":{", stdout);
        for (size_t i = 0; i < sizeof(g_feats) / sizeof(g_feats[0]); i++) {
            printf("%s\"%s\":{\"enabled\":%s,\"hooked\":%s}",
                   i ? "," : "", g_feats[i].name,
                   (st.feature_mask & g_feats[i].bit) ? "true" : "false",
                   (st.hooked_mask & g_feats[i].bit) ? "true" : "false");
        }
        puts("}}");
        return 0;
    }

    printf("susfs_kpm ABI=%u kver=0x%x kpver=0x%x\n", st.abi_ver, st.kver, st.kpver);
    printf("uid_mode=%s (%u) feature_mask=0x%03x hooked_mask=0x%03x\n",
           st.uid_mode == SUSFS_UID_MODE_EXCLUDE_ONLY ? "exclude" : "non_su",
           st.uid_mode, st.feature_mask, st.hooked_mask);
    printf("anchors: s_show=0x%llx fd_seq_show=0x%llx\n",
           (unsigned long long)st.s_show_addr,
           (unsigned long long)st.fd_seq_show_addr);
    printf("features:\n");
    for (size_t i = 0; i < sizeof(g_feats) / sizeof(g_feats[0]); i++) {
        printf("  %-9s enabled=%s hooked=%s\n", g_feats[i].name,
               (st.feature_mask & g_feats[i].bit) ? "on " : "off",
               (st.hooked_mask & g_feats[i].bit) ? "yes" : "no");
    }
    printf("rules: mount=%u kstat=%u map=%u path=%u priority_uids=%u hide_syms=%u avc_domains=%u\n",
           st.mount_rule_count, st.kstat_rule_count, st.map_rule_count,
           st.path_rule_count, st.priority_uid_count, st.hide_sym_count,
           st.avc_domain_count);
    printf("cmdline(%s): %s\n", st.cmdline_spoofed ? "spoofed" : "off", st.cmdline_preview);
    printf("uname(%s): release=\"%s\" version=\"%s\"\n",
           st.uname_spoofed ? "spoofed" : "off", st.uname_release, st.uname_version);
    printf("avc_target_ctx: %s\n", st.avc_target_ctx);
    return 0;
}

static int save_mutation(int argc, char **argv)
{
    if (argc < 1)
        return 0;

    const char *conf = get_conf_path();
    struct line_list ll;
    lines_load(conf, &ll);

    if (!strcmp(argv[0], "uidmode") && argc >= 2) {
        char buf[64];
        snprintf(buf, sizeof(buf), "uidmode %s",
                 (!strcmp(argv[1], "exclude") || !strcmp(argv[1], "1")) ? "exclude" : "non_su");
        lines_replace_singleton(&ll, "uidmode", buf);
    } else if (!strcmp(argv[0], "feat")) {
        struct susfs_status_resp st;
        memset(&st, 0, sizeof(st));
        if (susfs_call(SUSFS_CMD_GET_STATUS, &st, sizeof(st), 0) == 0) {
            char buf[64];
            snprintf(buf, sizeof(buf), "feat set 0x%03x", st.feature_mask);
            lines_replace_singleton(&ll, "feat", buf);
        }
    } else if (!strcmp(argv[0], "cmdline") && argc >= 2) {
        if (!strcmp(argv[1], "green")) {
            lines_replace_singleton(&ll, "cmdline", "cmdline green");
        } else if (!strcmp(argv[1], "set") && argc >= 3) {
            char buf[4608];
            snprintf(buf, sizeof(buf), "cmdline set");
            for (int i = 2; i < argc; i++)
                append_quoted_tok(buf, sizeof(buf), argv[i]);
            lines_replace_singleton(&ll, "cmdline", buf);
        }
    } else if (!strcmp(argv[0], "uname") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_replace_singleton(&ll, "uname", "uname clear");
        } else if (!strcmp(argv[1], "set") && argc >= 3) {
            char buf[512];
            snprintf(buf, sizeof(buf), "uname set");
            for (int i = 2; i < argc; i++)
                append_quoted_tok(buf, sizeof(buf), argv[i]);
            lines_replace_singleton(&ll, "uname", buf);
        }
    } else if (!strcmp(argv[0], "priority") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_remove_prefix(&ll, "priority");
        } else if (!strcmp(argv[1], "set") || !strcmp(argv[1], "add")) {
            struct susfs_priority_uids_list_resp lst;
            memset(&lst, 0, sizeof(lst));
            if (susfs_call(SUSFS_CMD_GET_PRIORITY_UIDS, &lst, sizeof(lst), 0) == 0) {
                if (lst.count == 0) {
                    lines_remove_prefix(&ll, "priority");
                } else {
                    char buf[4096];
                    snprintf(buf, sizeof(buf), "priority set");
                    for (uint32_t i = 0; i < lst.count; i++) {
                        char num[24];
                        snprintf(num, sizeof(num), "%u", lst.uids[i]);
                        append_quoted_tok(buf, sizeof(buf), num);
                    }
                    lines_replace_singleton(&ll, "priority", buf);
                }
            } else if (!strcmp(argv[1], "set")) {
                /* Fallback if older embedded KPM doesn't implement SUSFS_CMD_GET_PRIORITY_UIDS */
                char buf[4096];
                snprintf(buf, sizeof(buf), "priority set");
                for (int i = 2; i < argc; i++) {
                    uint32_t u = 0;
                    if (resolve_pkg_uid(argv[i], &u) == 0) {
                        char num[24];
                        snprintf(num, sizeof(num), "%u", u);
                        append_quoted_tok(buf, sizeof(buf), num);
                    }
                }
                lines_replace_singleton(&ll, "priority", buf);
            } else {
                /* Append to existing priority line in conf */
                char buf[4096];
                snprintf(buf, sizeof(buf), "priority set");
                for (size_t i = 0; i < ll.count; i++) {
                    char copy[4096];
                    snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                    char *toks[260];
                    int nt = tokenize_line(copy, toks, 260);
                    if (nt >= 2 && !strcmp(toks[0], "priority") && !strcmp(toks[1], "set")) {
                        for (int k = 2; k < nt; k++)
                            append_quoted_tok(buf, sizeof(buf), toks[k]);
                    }
                }
                for (int i = 2; i < argc; i++) {
                    uint32_t u = 0;
                    if (resolve_pkg_uid(argv[i], &u) == 0) {
                        char num[24];
                        snprintf(num, sizeof(num), "%u", u);
                        append_quoted_tok(buf, sizeof(buf), num);
                    }
                }
                lines_replace_singleton(&ll, "priority", buf);
            }
        }
    } else if (!strcmp(argv[0], "mount") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_remove_prefix(&ll, "mount");
        } else if (argc >= 3) {
            const char *mtype = (argc >= 4) ? argv[2] : "substr";
            const char *mval = (argc >= 4) ? argv[3] : argv[2];
            char target[512];
            snprintf(target, sizeof(target), "mount add %s", mtype);
            append_quoted_tok(target, sizeof(target), mval);

            /* Deduplicate by parsed mtype + mval */
            size_t w = 0;
            for (size_t i = 0; i < ll.count; i++) {
                char copy[1024];
                snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                char *toks[8];
                int nt = tokenize_line(copy, toks, 8);
                int match = 0;
                if (nt >= 3 && !strcmp(toks[0], "mount") && !strcmp(toks[1], "add")) {
                    const char *et = (nt >= 4) ? toks[2] : "substr";
                    const char *ev = (nt >= 4) ? toks[3] : toks[2];
                    if (!strcmp(et, mtype) && !strcmp(ev, mval))
                        match = 1;
                }
                if (match) {
                    free(ll.items[i]);
                    continue;
                }
                ll.items[w++] = ll.items[i];
            }
            ll.count = w;
            if (!strcmp(argv[1], "add"))
                lines_push(&ll, target);
        }
    } else if (!strcmp(argv[0], "kstat") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_remove_prefix(&ll, "kstat");
        } else if (argc >= 3) {
            const char *kpath = argv[2];
            if (!strcmp(argv[1], "del") || !strcmp(argv[1], "add")) {
                size_t w = 0;
                for (size_t i = 0; i < ll.count; i++) {
                    char copy[1024];
                    snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                    char *toks[32];
                    int nt = tokenize_line(copy, toks, 32);
                    if (nt >= 3 && !strcmp(toks[0], "kstat") && !strcmp(toks[1], "add") && !strcmp(toks[2], kpath)) {
                        free(ll.items[i]);
                        continue;
                    }
                    ll.items[w++] = ll.items[i];
                }
                ll.count = w;
            }
            if (!strcmp(argv[1], "add")) {
                char line[1024];
                snprintf(line, sizeof(line), "kstat add");
                for (int i = 2; i < argc; i++)
                    append_quoted_tok(line, sizeof(line), argv[i]);
                lines_push(&ll, line);
            }
        }
    } else if (!strcmp(argv[0], "map") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_remove_prefix(&ll, "map");
        } else if (argc >= 3) {
            int idx = 2;
            const char *mode_flag = "";
            if (!strcmp(argv[2], "--inode") || !strcmp(argv[2], "inode")) {
                mode_flag = "--inode";
                idx = 3;
            } else if (!strcmp(argv[2], "--substr") || !strcmp(argv[2], "substr")) {
                mode_flag = "--substr";
                idx = 3;
            }
            if (idx < argc) {
                const char *pat = argv[idx];
                size_t w = 0;
                for (size_t i = 0; i < ll.count; i++) {
                    char copy[1024];
                    snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                    char *toks[8];
                    int nt = tokenize_line(copy, toks, 8);
                    const char *ep = (nt >= 4) ? toks[3] : ((nt >= 3) ? toks[2] : "");
                    if (nt >= 3 && !strcmp(toks[0], "map") && !strcmp(toks[1], "add") && !strcmp(ep, pat)) {
                        free(ll.items[i]);
                        continue;
                    }
                    ll.items[w++] = ll.items[i];
                }
                ll.count = w;
                if (!strcmp(argv[1], "add")) {
                    char line[1024];
                    snprintf(line, sizeof(line), "map add");
                    if (*mode_flag)
                        append_quoted_tok(line, sizeof(line), mode_flag);
                    append_quoted_tok(line, sizeof(line), pat);
                    lines_push(&ll, line);
                }
            }
        }
    } else if (!strcmp(argv[0], "sym") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_replace_singleton(&ll, "sym", "sym clear");
        } else if (!strcmp(argv[1], "reset")) {
            lines_replace_singleton(&ll, "sym", "sym reset");
        } else if (!strcmp(argv[1], "add") && argc >= 3) {
            size_t w = 0;
            for (size_t i = 0; i < ll.count; i++) {
                char copy[512];
                snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                char *toks[8];
                int nt = tokenize_line(copy, toks, 8);
                int drop = (nt >= 2 && !strcmp(toks[0], "sym") &&
                            (!strcmp(toks[1], "clear") ||
                             (!strcmp(toks[1], "add") && nt >= 3 && !strcmp(toks[2], argv[2]))));
                if (drop) {
                    free(ll.items[i]);
                    continue;
                }
                ll.items[w++] = ll.items[i];
            }
            ll.count = w;
            char line[256];
            snprintf(line, sizeof(line), "sym add");
            append_quoted_tok(line, sizeof(line), argv[2]);
            lines_push(&ll, line);
        }
    } else if (!strcmp(argv[0], "avc") && argc >= 2) {
        if (!strcmp(argv[1], "reset")) {
            lines_replace_singleton(&ll, "avc", "avc reset");
        } else if (!strcmp(argv[1], "target") && argc >= 3) {
            size_t w = 0;
            for (size_t i = 0; i < ll.count; i++) {
                char copy[512];
                snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                char *toks[8];
                int nt = tokenize_line(copy, toks, 8);
                int drop = (nt >= 2 && !strcmp(toks[0], "avc") &&
                            (!strcmp(toks[1], "reset") || !strcmp(toks[1], "target")));
                if (drop) {
                    free(ll.items[i]);
                    continue;
                }
                ll.items[w++] = ll.items[i];
            }
            ll.count = w;
            char line[256];
            snprintf(line, sizeof(line), "avc target");
            append_quoted_tok(line, sizeof(line), argv[2]);
            lines_push(&ll, line);
        } else if (!strcmp(argv[1], "add") && argc >= 3) {
            size_t w = 0;
            for (size_t i = 0; i < ll.count; i++) {
                char copy[512];
                snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                char *toks[8];
                int nt = tokenize_line(copy, toks, 8);
                int drop = (nt >= 2 && !strcmp(toks[0], "avc") &&
                            (!strcmp(toks[1], "reset") ||
                             (!strcmp(toks[1], "add") && nt >= 3 && !strcmp(toks[2], argv[2]))));
                if (drop) {
                    free(ll.items[i]);
                    continue;
                }
                ll.items[w++] = ll.items[i];
            }
            ll.count = w;
            char line[256];
            snprintf(line, sizeof(line), "avc add");
            append_quoted_tok(line, sizeof(line), argv[2]);
            lines_push(&ll, line);
        }
    } else if (!strcmp(argv[0], "path") && argc >= 2) {
        if (!strcmp(argv[1], "clear")) {
            lines_remove_prefix(&ll, "path");
        } else if ((!strcmp(argv[1], "add") || !strcmp(argv[1], "del")) && argc >= 3) {
            size_t w = 0;
            for (size_t i = 0; i < ll.count; i++) {
                char copy[1024];
                snprintf(copy, sizeof(copy), "%s", ll.items[i]);
                char *toks[8];
                int nt = tokenize_line(copy, toks, 8);
                if (nt >= 3 && !strcmp(toks[0], "path") && !strcmp(toks[1], "add") &&
                    !strcmp(toks[2], argv[2])) {
                    free(ll.items[i]);
                    continue;
                }
                ll.items[w++] = ll.items[i];
            }
            ll.count = w;
            if (!strcmp(argv[1], "add")) {
                char line[1024];
                snprintf(line, sizeof(line), "path add");
                append_quoted_tok(line, sizeof(line), argv[2]);
                lines_push(&ll, line);
            }
        }
    }

    int rc = lines_write_atomic(conf, &ll);
    lines_free(&ll);
    return rc;
}

static int cmd_feat(int argc, char **argv)
{
    if (argc < 2)
        return -EINVAL;
    struct susfs_feature_mask_req req;
    memset(&req, 0, sizeof(req));
    if (!strcmp(argv[0], "set"))
        req.op = 0;
    else if (!strcmp(argv[0], "enable"))
        req.op = 1;
    else if (!strcmp(argv[0], "disable"))
        req.op = 2;
    else
        return -EINVAL;

    if (parse_feat_arg(argv[1], &req.mask))
        return -EINVAL;
    return susfs_call(SUSFS_CMD_SET_FEATURE_MASK, &req, sizeof(req), 0);
}

static int cmd_uidmode(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    uint32_t mode;
    if (!strcmp(argv[0], "non_su") || !strcmp(argv[0], "0"))
        mode = SUSFS_UID_MODE_NON_SU_APP;
    else if (!strcmp(argv[0], "exclude") || !strcmp(argv[0], "1"))
        mode = SUSFS_UID_MODE_EXCLUDE_ONLY;
    else
        return -EINVAL;
    return susfs_call(SUSFS_CMD_SET_UID_MODE, &mode, sizeof(mode), 0);
}

static int cmd_cmdline(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    struct susfs_cmdline_req req;
    memset(&req, 0, sizeof(req));
    if (!strcmp(argv[0], "green")) {
        req.reset_green = 1;
    } else if (!strcmp(argv[0], "set")) {
        if (argc < 2)
            return -EINVAL;
        size_t pos = 0;
        for (int i = 1; i < argc && pos + 1 < sizeof(req.cmdline); i++) {
            if (i > 1 && pos + 1 < sizeof(req.cmdline))
                req.cmdline[pos++] = ' ';
            size_t len = strlen(argv[i]);
            if (pos + len >= sizeof(req.cmdline))
                len = sizeof(req.cmdline) - 1 - pos;
            memcpy(req.cmdline + pos, argv[i], len);
            pos += len;
        }
        req.cmdline[pos] = '\0';
        req.len = (uint32_t)pos;
    } else {
        return -EINVAL;
    }
    return susfs_call(SUSFS_CMD_SET_CMDLINE, &req, sizeof(req), 0);
}

static int cmd_uname(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    struct susfs_uname_req req;
    memset(&req, 0, sizeof(req));
    if (!strcmp(argv[0], "clear")) {
        req.clear = 1;
    } else if (!strcmp(argv[0], "set")) {
        if (argc < 2)
            return -EINVAL;
        snprintf(req.release, sizeof(req.release), "%s", argv[1]);
        if (argc >= 3)
            snprintf(req.version, sizeof(req.version), "%s", argv[2]);
    } else {
        return -EINVAL;
    }
    return susfs_call(SUSFS_CMD_SET_UNAME, &req, sizeof(req), 0);
}

static int cmd_mount(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    if (!strcmp(argv[0], "clear"))
        return susfs_call(SUSFS_CMD_CLEAR_MOUNT_RULES, NULL, 0, 0);

    uint32_t cmd = 0;
    if (!strcmp(argv[0], "add"))
        cmd = SUSFS_CMD_ADD_MOUNT_RULE;
    else if (!strcmp(argv[0], "del"))
        cmd = SUSFS_CMD_DEL_MOUNT_RULE;
    else
        return -EINVAL;

    if (argc < 2)
        return -EINVAL;

    struct susfs_mount_rule_req req;
    memset(&req, 0, sizeof(req));
    const char *val = NULL;
    if (argc >= 3) {
        if (!strcmp(argv[1], "substr"))
            req.match_type = SUSFS_MOUNT_MATCH_SUBSTR;
        else if (!strcmp(argv[1], "dev"))
            req.match_type = SUSFS_MOUNT_MATCH_DEV;
        else if (!strcmp(argv[1], "mnt_id"))
            req.match_type = SUSFS_MOUNT_MATCH_MNT_ID;
        else
            return -EINVAL;
        val = argv[2];
    } else {
        req.match_type = SUSFS_MOUNT_MATCH_SUBSTR;
        val = argv[1];
    }

    if (req.match_type == SUSFS_MOUNT_MATCH_MNT_ID) {
        int64_t id = 0;
        if (parse_i64(val, &id))
            return -EINVAL;
        req.mnt_id = (int32_t)id;
    } else {
        if (strstr(val, "/mnt/vendor/my_")) {
            fprintf(stderr, "Refusing to hide protected stock ColorOS overlay: %s\n", val);
            return -EINVAL;
        }
        snprintf(req.pattern, sizeof(req.pattern), "%s", val);
    }
    return susfs_call(cmd, &req, sizeof(req), 0);
}

static int cmd_kstat(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    if (!strcmp(argv[0], "clear"))
        return susfs_call(SUSFS_CMD_CLEAR_KSTATS, NULL, 0, 0);
    if (argc < 2)
        return -EINVAL;

    uint32_t cmd = 0;
    if (!strcmp(argv[0], "add"))
        cmd = SUSFS_CMD_ADD_KSTAT;
    else if (!strcmp(argv[0], "update"))
        cmd = SUSFS_CMD_UPDATE_KSTAT;
    else if (!strcmp(argv[0], "del"))
        cmd = SUSFS_CMD_DEL_KSTAT;
    else
        return -EINVAL;

    struct susfs_kstat_req req;
    memset(&req, 0, sizeof(req));
    snprintf(req.target_pathname, sizeof(req.target_pathname), "%s", argv[1]);

    for (int i = 2; i < argc; i++) {
        const char *flag = argv[i];
        if (i + 1 >= argc)
            return -EINVAL;
        const char *arg = argv[++i];
        if (!strcmp(flag, "--from")) {
            struct stat st;
            struct statfs sfs;
            if (stat(arg, &st) != 0)
                return -errno;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_INO | SUSFS_KSTAT_SPOOF_DEV |
                              SUSFS_KSTAT_SPOOF_NLINK | SUSFS_KSTAT_SPOOF_SIZE |
                              SUSFS_KSTAT_SPOOF_ATIME | SUSFS_KSTAT_SPOOF_MTIME |
                              SUSFS_KSTAT_SPOOF_CTIME | SUSFS_KSTAT_SPOOF_BLOCKS |
                              SUSFS_KSTAT_SPOOF_BLKSIZE;
            req.spoofed_ino = (uint64_t)st.st_ino;
            req.spoofed_dev = encode_kdev(st.st_dev);
            req.spoofed_nlink = (uint32_t)st.st_nlink;
            req.spoofed_size = (int64_t)st.st_size;
            req.spoofed_atime_sec = (int64_t)st.st_atim.tv_sec;
            req.spoofed_atime_nsec = (int64_t)st.st_atim.tv_nsec;
            req.spoofed_mtime_sec = (int64_t)st.st_mtim.tv_sec;
            req.spoofed_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
            req.spoofed_ctime_sec = (int64_t)st.st_ctim.tv_sec;
            req.spoofed_ctime_nsec = (int64_t)st.st_ctim.tv_nsec;
            req.spoofed_blocks = (uint64_t)st.st_blocks;
            req.spoofed_blksize = (uint32_t)st.st_blksize;
            if (statfs(arg, &sfs) == 0) {
                req.spoof_mask |= SUSFS_KSTAT_SPOOF_STATFS;
                req.spoofed_f_type = (int64_t)sfs.f_type;
                req.spoofed_f_flags = (int64_t)sfs.f_flags;
            }
        } else if (!strcmp(flag, "--ino")) {
            if (parse_u64(arg, &req.spoofed_ino)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_INO;
        } else if (!strcmp(flag, "--dev")) {
            if (parse_dev_arg(arg, &req.spoofed_dev)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_DEV;
        } else if (!strcmp(flag, "--nlink")) {
            uint64_t v = 0;
            if (parse_u64(arg, &v)) return -EINVAL;
            req.spoofed_nlink = (uint32_t)v;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_NLINK;
        } else if (!strcmp(flag, "--size")) {
            if (parse_i64(arg, &req.spoofed_size)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_SIZE;
        } else if (!strcmp(flag, "--atime")) {
            if (parse_timespec_arg(arg, &req.spoofed_atime_sec, &req.spoofed_atime_nsec)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_ATIME;
        } else if (!strcmp(flag, "--mtime")) {
            if (parse_timespec_arg(arg, &req.spoofed_mtime_sec, &req.spoofed_mtime_nsec)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_MTIME;
        } else if (!strcmp(flag, "--ctime")) {
            if (parse_timespec_arg(arg, &req.spoofed_ctime_sec, &req.spoofed_ctime_nsec)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_CTIME;
        } else if (!strcmp(flag, "--blocks")) {
            if (parse_u64(arg, &req.spoofed_blocks)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_BLOCKS;
        } else if (!strcmp(flag, "--blksize")) {
            uint64_t v = 0;
            if (parse_u64(arg, &v)) return -EINVAL;
            req.spoofed_blksize = (uint32_t)v;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_BLKSIZE;
        } else if (!strcmp(flag, "--mnt-id")) {
            int64_t v = 0;
            if (parse_i64(arg, &v)) return -EINVAL;
            req.spoofed_mnt_id = (int32_t)v;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_MNT_ID;
        } else if (!strcmp(flag, "--f-type")) {
            if (parse_i64(arg, &req.spoofed_f_type)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_STATFS;
        } else if (!strcmp(flag, "--f-flags")) {
            if (parse_i64(arg, &req.spoofed_f_flags)) return -EINVAL;
            req.spoof_mask |= SUSFS_KSTAT_SPOOF_STATFS;
        } else {
            return -EINVAL;
        }
    }

    return susfs_call(cmd, &req, sizeof(req), 0);
}

static int cmd_map(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    if (!strcmp(argv[0], "clear"))
        return susfs_call(SUSFS_CMD_CLEAR_SUS_MAPS, NULL, 0, 0);

    uint32_t cmd = 0;
    if (!strcmp(argv[0], "add"))
        cmd = SUSFS_CMD_ADD_SUS_MAP;
    else if (!strcmp(argv[0], "del"))
        cmd = SUSFS_CMD_DEL_SUS_MAP;
    else
        return -EINVAL;

    if (argc < 2)
        return -EINVAL;

    struct susfs_map_rule_req req;
    memset(&req, 0, sizeof(req));
    int idx = 1;
    int force_mode = -1;
    if (!strcmp(argv[idx], "--inode") || !strcmp(argv[idx], "inode")) {
        force_mode = 1;
        idx++;
    } else if (!strcmp(argv[idx], "--substr") || !strcmp(argv[idx], "substr")) {
        force_mode = 0;
        idx++;
    }
    if (idx >= argc)
        return -EINVAL;

    const char *pat = argv[idx];
    snprintf(req.pattern, sizeof(req.pattern), "%s", pat);
    if (force_mode >= 0) {
        req.match_by_path_inode = (uint32_t)force_mode;
    } else {
        struct stat st;
        req.match_by_path_inode = (pat[0] == '/' && stat(pat, &st) == 0) ? 1U : 0U;
    }
    return susfs_call(cmd, &req, sizeof(req), 0);
}

static int cmd_priority(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;

    if (!strcmp(argv[0], "list")) {
        int json_mode = (argc >= 2 && !strcmp(argv[1], "--json"));
        struct susfs_priority_uids_list_resp lst;
        memset(&lst, 0, sizeof(lst));
        int rc = susfs_call(SUSFS_CMD_GET_PRIORITY_UIDS, &lst, sizeof(lst), 0);
        if (rc < 0) {
            if (json_mode) {
                printf("{\"supported\":false,\"err\":%d,\"uids\":[]}\n", rc);
                return 0;
            }
            return rc;
        }
        if (json_mode) {
            printf("{\"supported\":true,\"count\":%u,\"uids\":[", lst.count);
            for (uint32_t i = 0; i < lst.count && i < 256U; i++)
                printf("%s%u", i ? "," : "", lst.uids[i]);
            puts("]}");
            return 0;
        }
        printf("priority_uids (%u):", lst.count);
        for (uint32_t i = 0; i < lst.count && i < 256U; i++)
            printf(" %u", lst.uids[i]);
        putchar('\n');
        return 0;
    }

    struct susfs_priority_uids_req req;
    memset(&req, 0, sizeof(req));

    if (!strcmp(argv[0], "clear")) {
        req.clear_first = 1;
        req.count = 0;
        return susfs_call(SUSFS_CMD_SET_PRIORITY_UIDS, &req, sizeof(req), 0);
    }

    if (!strcmp(argv[0], "set"))
        req.clear_first = 1;
    else if (!strcmp(argv[0], "add"))
        req.clear_first = 0;
    else
        return -EINVAL;

    if (argc < 2)
        return -EINVAL;

    for (int i = 1; i < argc && req.count < 256; i++) {
        uint32_t uid = 0;
        if (resolve_pkg_uid(argv[i], &uid) == 0)
            req.uids[req.count++] = uid;
        else
            fprintf(stderr, "Warning: could not resolve UID/package '%s'\n", argv[i]);
    }
    if (req.count == 0 && !req.clear_first)
        return -ENOENT;
    return susfs_call(SUSFS_CMD_SET_PRIORITY_UIDS, &req, sizeof(req), 0);
}

static int cmd_sym(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    if (!strcmp(argv[0], "clear"))
        return susfs_call(SUSFS_CMD_CLEAR_HIDE_SYMS, NULL, 0, 0);

    struct susfs_hide_sym_req req;
    memset(&req, 0, sizeof(req));
    if (!strcmp(argv[0], "reset")) {
        req.reset_defaults = 1;
    } else if (!strcmp(argv[0], "add")) {
        if (argc < 2)
            return -EINVAL;
        snprintf(req.prefix, sizeof(req.prefix), "%s", argv[1]);
    } else {
        return -EINVAL;
    }
    return susfs_call(SUSFS_CMD_ADD_HIDE_SYM, &req, sizeof(req), 0);
}

static int cmd_avc(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    struct susfs_avc_spoof_req req;
    memset(&req, 0, sizeof(req));
    if (!strcmp(argv[0], "reset")) {
        req.reset_defaults = 1;
    } else if (!strcmp(argv[0], "target")) {
        if (argc < 2)
            return -EINVAL;
        snprintf(req.target_ctx, sizeof(req.target_ctx), "%s", argv[1]);
    } else if (!strcmp(argv[0], "add")) {
        if (argc < 2)
            return -EINVAL;
        req.add_domain = 1;
        snprintf(req.sensitive_ctx, sizeof(req.sensitive_ctx), "%s", argv[1]);
    } else {
        return -EINVAL;
    }
    return susfs_call(SUSFS_CMD_SET_AVC_SPOOF, &req, sizeof(req), 0);
}

static int cmd_path(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;

    if (!strcmp(argv[0], "clear"))
        return susfs_call(SUSFS_CMD_CLEAR_SUS_PATHS, NULL, 0, 0);

    if (!strcmp(argv[0], "list")) {
        int json_mode = (argc >= 2 && !strcmp(argv[1], "--json"));
        struct susfs_path_list_resp *resp = calloc(1, sizeof(*resp));
        if (!resp)
            return -ENOMEM;
        int rc = susfs_call(SUSFS_CMD_GET_SUS_PATHS, resp, sizeof(*resp), 0);
        if (rc < 0) {
            free(resp);
            if (json_mode) {
                printf("{\"supported\":false,\"err\":%d,\"paths\":[]}\n", rc);
                return 0;
            }
            return rc;
        }
        uint32_t cnt = resp->count;
        if (cnt > SUSFS_MAX_PATH_RULES)
            cnt = SUSFS_MAX_PATH_RULES;
        if (json_mode) {
            printf("{\"supported\":true,\"count\":%u,\"paths\":[", cnt);
            for (uint32_t i = 0; i < cnt; i++) {
                if (i)
                    putchar(',');
                print_json_str(resp->paths[i]);
            }
            puts("]}");
        } else {
            printf("sus_paths (%u):\n", cnt);
            for (uint32_t i = 0; i < cnt; i++)
                printf("  %s\n", resp->paths[i]);
        }
        free(resp);
        return 0;
    }

    if (argc < 2)
        return -EINVAL;

    uint32_t cmd = 0;
    if (!strcmp(argv[0], "add"))
        cmd = SUSFS_CMD_ADD_SUS_PATH;
    else if (!strcmp(argv[0], "del"))
        cmd = SUSFS_CMD_DEL_SUS_PATH;
    else
        return -EINVAL;

    struct susfs_path_rule_req req;
    memset(&req, 0, sizeof(req));
    snprintf(req.pathname, sizeof(req.pathname), "%s", argv[1]);
    return susfs_call(cmd, &req, sizeof(req), 0);
}

static int cmd_conf(int argc, char **argv)
{
    if (argc < 1)
        return -EINVAL;
    const char *conf = get_conf_path();

    if (!strcmp(argv[0], "write")) {
        struct line_list ll;
        memset(&ll, 0, sizeof(ll));
        char buf[4608];
        while (fgets(buf, sizeof(buf), stdin)) {
            size_t len = strlen(buf);
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
                buf[--len] = '\0';
            lines_push(&ll, buf);
        }
        int rc = lines_write_atomic(conf, &ll);
        lines_free(&ll);
        return rc;
    }

    if (strcmp(argv[0], "show") != 0)
        return -EINVAL;

    int json_mode = (argc >= 2 && !strcmp(argv[1], "--json"));
    FILE *fp = fopen(conf, "r");
    if (!json_mode) {
        if (!fp)
            return -errno;
        char buf[4608];
        while (fgets(buf, sizeof(buf), fp))
            fputs(buf, stdout);
        fclose(fp);
        return 0;
    }

    int exists = (fp != NULL);
    struct line_list ll;
    memset(&ll, 0, sizeof(ll));
    if (fp) {
        char buf[4608];
        while (fgets(buf, sizeof(buf), fp)) {
            size_t len = strlen(buf);
            while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
                buf[--len] = '\0';
            lines_push(&ll, buf);
        }
        fclose(fp);
    }

    /* Emit JSON summary of persistent susfs.conf */
    printf("{\"exists\":%s,\"path\":", exists ? "true" : "false");
    print_json_str(conf);
    fputs(",\"priority_uids\":[", stdout);
    int first_prio = 1;
    for (size_t i = 0; i < ll.count; i++) {
        char copy[4608];
        snprintf(copy, sizeof(copy), "%s", ll.items[i]);
        char *toks[260];
        int nt = tokenize_line(copy, toks, 260);
        if (nt >= 2 && !strcmp(toks[0], "priority") && (!strcmp(toks[1], "set") || !strcmp(toks[1], "add"))) {
            for (int k = 2; k < nt; k++) {
                uint32_t uid = 0;
                if (resolve_pkg_uid(toks[k], &uid) == 0) {
                    printf("%s%u", first_prio ? "" : ",", uid);
                    first_prio = 0;
                }
            }
        }
    }
    fputs("],\"mounts\":[", stdout);
    int first_m = 1;
    for (size_t i = 0; i < ll.count; i++) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", ll.items[i]);
        char *toks[8];
        int nt = tokenize_line(copy, toks, 8);
        if (nt >= 3 && !strcmp(toks[0], "mount") && !strcmp(toks[1], "add")) {
            const char *t = (nt >= 4) ? toks[2] : "substr";
            const char *v = (nt >= 4) ? toks[3] : toks[2];
            printf("%s{\"type\":", first_m ? "" : ",");
            print_json_str(t);
            fputs(",\"val\":", stdout);
            print_json_str(v);
            putchar('}');
            first_m = 0;
        }
    }
    fputs("],\"kstats\":[", stdout);
    int first_k = 1;
    for (size_t i = 0; i < ll.count; i++) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", ll.items[i]);
        char *toks[32];
        int nt = tokenize_line(copy, toks, 32);
        if (nt >= 3 && !strcmp(toks[0], "kstat") && !strcmp(toks[1], "add")) {
            char args_buf[512] = "";
            for (int k = 3; k < nt; k++)
                append_quoted_tok(args_buf, sizeof(args_buf), toks[k]);
            printf("%s{\"path\":", first_k ? "" : ",");
            print_json_str(toks[2]);
            fputs(",\"args\":", stdout);
            print_json_str(args_buf);
            putchar('}');
            first_k = 0;
        }
    }
    fputs("],\"maps\":[", stdout);
    int first_map = 1;
    for (size_t i = 0; i < ll.count; i++) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", ll.items[i]);
        char *toks[8];
        int nt = tokenize_line(copy, toks, 8);
        if (nt >= 3 && !strcmp(toks[0], "map") && !strcmp(toks[1], "add")) {
            const char *mode = "auto";
            const char *pat = toks[2];
            if (nt >= 4) {
                mode = (!strcmp(toks[2], "--inode") || !strcmp(toks[2], "inode")) ? "inode" : "substr";
                pat = toks[3];
            }
            printf("%s{\"mode\":", first_map ? "" : ",");
            print_json_str(mode);
            fputs(",\"pattern\":", stdout);
            print_json_str(pat);
            putchar('}');
            first_map = 0;
        }
    }
    fputs("],\"paths\":[", stdout);
    int first_path = 1;
    for (size_t i = 0; i < ll.count; i++) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", ll.items[i]);
        char *toks[8];
        int nt = tokenize_line(copy, toks, 8);
        if (nt >= 3 && !strcmp(toks[0], "path") && !strcmp(toks[1], "add")) {
            fputs(first_path ? "" : ",", stdout);
            print_json_str(toks[2]);
            first_path = 0;
        }
    }
    fputs("],\"raw\":", stdout);
    size_t raw_cap = 16;
    for (size_t i = 0; i < ll.count; i++)
        raw_cap += strlen(ll.items[i]) + 1;
    char *raw = calloc(1, raw_cap);
    if (raw) {
        size_t pos = 0;
        for (size_t i = 0; i < ll.count; i++) {
            size_t len = strlen(ll.items[i]);
            memcpy(raw + pos, ll.items[i], len);
            pos += len;
            raw[pos++] = '\n';
        }
        raw[pos] = '\0';
        print_json_str(raw);
        free(raw);
    } else {
        print_json_str("");
    }
    puts("}");
    lines_free(&ll);
    return 0;
}

static int dispatch_cli(int argc, char **argv, int depth);

static int cmd_apply(int argc, char **argv, int depth)
{
    if (argc < 1 || depth > 2)
        return -EINVAL;
    FILE *fp = fopen(argv[0], "r");
    if (!fp)
        return -errno;

    char line[4608];
    int lineno = 0;
    int last_err = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        char *toks[260];
        int ntok = tokenize_line(line, toks, 260);
        if (ntok == 0)
            continue;
        int rc = dispatch_cli(ntok, toks, depth + 1);
        if (rc < 0) {
            fprintf(stderr, "apply:%d (%s): err=%d (%s)\n", lineno, toks[0], rc, strerror(-rc));
            last_err = rc;
        }
    }
    fclose(fp);
    return last_err;
}

static int dispatch_cli(int argc, char **argv, int depth)
{
    if (argc < 1)
        return -EINVAL;
    if (!strcmp(argv[0], "status"))
        return cmd_status(argc >= 2 && !strcmp(argv[1], "--json"));
    if (!strcmp(argv[0], "conf"))
        return cmd_conf(argc - 1, argv + 1);
    if (!strcmp(argv[0], "feat"))
        return cmd_feat(argc - 1, argv + 1);
    if (!strcmp(argv[0], "uidmode"))
        return cmd_uidmode(argc - 1, argv + 1);
    if (!strcmp(argv[0], "cmdline"))
        return cmd_cmdline(argc - 1, argv + 1);
    if (!strcmp(argv[0], "uname"))
        return cmd_uname(argc - 1, argv + 1);
    if (!strcmp(argv[0], "mount"))
        return cmd_mount(argc - 1, argv + 1);
    if (!strcmp(argv[0], "kstat"))
        return cmd_kstat(argc - 1, argv + 1);
    if (!strcmp(argv[0], "map"))
        return cmd_map(argc - 1, argv + 1);
    if (!strcmp(argv[0], "path"))
        return cmd_path(argc - 1, argv + 1);
    if (!strcmp(argv[0], "priority"))
        return cmd_priority(argc - 1, argv + 1);
    if (!strcmp(argv[0], "sym"))
        return cmd_sym(argc - 1, argv + 1);
    if (!strcmp(argv[0], "avc"))
        return cmd_avc(argc - 1, argv + 1);
    if (!strcmp(argv[0], "apply"))
        return cmd_apply(argc - 1, argv + 1, depth);
    return -EINVAL;
}

static void usage(const char *prog)
{
    printf(
        "Usage: %s [--save] <command> [args]\n"
        "Commands:\n"
        "  status [--json]\n"
        "  feat <enable|disable|set> <mount|kstat|map|path|cmdline|uname|symbols|avc|priority|all|0xNNN>\n"
        "  uidmode <non_su|exclude>\n"
        "  cmdline <green | set <string...>>\n"
        "  uname <clear | set <release> [version]>\n"
        "  mount <add [substr|dev|mnt_id] <val> | del [substr|dev|mnt_id] <val> | clear>\n"
        "  kstat <add|update|del> <path> [--from <ref>] [--ino N] [--dev M:m] [--nlink N]\n"
        "        [--size N] [--mtime S[:NS]] [--atime S[:NS]] [--ctime S[:NS]]\n"
        "        [--blocks N] [--blksize N] [--mnt-id N] [--f-type V] [--f-flags V]\n"
        "  kstat clear\n"
        "  map <add [--inode|--substr] <path_or_substr> | del <pat> | clear>\n"
        "  path <add <pathname> | del <pathname> | list [--json] | clear>\n"
        "  priority <set|add> <uid_or_pkg ...> | priority list [--json] | priority clear\n"
        "  sym <add <prefix> | reset | clear>\n"
        "  avc <reset | target <scontext> | add <sensitive_scontext>>\n"
        "  conf <show [--json] | write>\n"
        "  apply <config_file>\n",
        prog);
}

int main(int argc, char **argv)
{
    if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        usage(argv[0]);
        return argc < 2 ? 1 : 0;
    }

    int want_save = 0;
    char *clean[270];
    int nclean = 0;
    for (int i = 1; i < argc && nclean < 270; i++) {
        if (!strcmp(argv[i], "--save"))
            want_save = 1;
        else
            clean[nclean++] = argv[i];
    }
    if (nclean == 0) {
        usage(argv[0]);
        return 1;
    }

    if (!strcmp(clean[0], "status"))
        return cmd_status(nclean >= 2 && !strcmp(clean[1], "--json"));

    int rc = dispatch_cli(nclean, clean, 0);
    if (rc < 0) {
        fprintf(stderr, "Error %d (%s)\n", rc,
                rc == -ENODEV ? "susfs.kpm not loaded" : strerror(-rc));
        return 1;
    }
    if (want_save) {
        int s_rc = save_mutation(nclean, clean);
        if (s_rc < 0) {
            fprintf(stderr, "Warning: applied in RAM but failed saving conf: %s\n", strerror(-s_rc));
            return 1;
        }
    }
    return 0;
}
