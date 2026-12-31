/*
 * sf_core.c - vendor policy sync native-passthrough SELinux filter with dynamic policy-diff engine
 * Author: wqhlgr
 *
 * Targets official KernelSU (LKM / GKI) and derivatives (e.g. FinaSU) on arm64.
 * All filtering applies strictly to Android app UIDs (uid % 100000 >= 10000);
 * root and system daemons (servicemanager, system_server, init, etc.) are 100%
 * untouched and kernel-global SELinux state is never modified.
 *
 * Dynamic Policy-Diff Engine (v2.0.0):
 *   Userspace helper `sepolicy-diff` diffs the read-only stock precompiled_sepolicy
 *   against /sys/fs/selinux/policy at boot (and service stage) and feeds exact
 *   per-device rules into /sys/module/sf_core/parameters/rules (0600, root-only):
 *     CLEAR
 *     T:<added_type_name>
 *     E:<stock_stype>,<stock_ttype>,<tclass_dec>,<added_perm_mask_hex>
 *     COMMIT
 *   Rules are double-buffered and published atomically via WRITE_ONCE/smp_wmb so
 *   all 10 kprobe/kretprobe hot paths remain 100% lock-free and wait-free.
 *
 * Probes registered (10 base + 4 anti-detection probes, IDs 64-68):
 *   1-5. sel_write_{context,create,relabel,user,member} (kprobe)
 *   6.   sel_write_access (kretprobe: custom-type sanitization + exact stock-to-stock
 *        dirty-bit masking + app-visible avd.seqno normalization to 1
 *        + cross-process domain probe interception (ID 64))
 *   7.   selinux_setprocattr (/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate})
 *   8.   selinux_inode_setxattr ("security.selinux" xattr, 5.10 & 5.15+ arg-aware)
 *   9.   selinux_setselfattr (lsm_set_self_attr syscall, Linux 6.8+)
 *  10.   sel_read_handle_status & sel_mmap_handle_status (stateless kprobe pair: preserves stock status_lock, wchan & mmap ABI,
 *        swaps filp->private_data on every read/mmap to a pre-allocated read-only initial status page for app
 *        UIDs: sequence=0/policyload=0 on Linux < 6.10, sequence=4/policyload=1 on >= 6.10)
 *  11.   kgsl_ioctl (kretprobe: KGSL GPU slot/info property ioctl masking for app UIDs, ID 65)
 *  12.   show_map_vma (kprobe+kretprobe pair: anonymous executable VMA exec-bit scrub, ID 66)
 *  13.   proc_tgid_io_accounting (kretprobe: zygote-family io counters zeroing for app readers, ID 67/69)
 *  14.   smaps_show (kretprobe: Scudo DIR residue scrub for app readers, ID 69)
 */

#ifdef __KERNEL_STD_BUILD__
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/mutex.h>
#include <linux/compiler.h>
#include <asm/barrier.h>
#include <linux/uaccess.h>
#include <linux/seq_file.h>
#define SF_STATIC static
#else
/* Standalone ABI-matched definitions for Android 17 GKI 6.18.21 arm64 */
#ifndef SF_VERMAGIC
#define SF_VERMAGIC "vermagic=6.18.21-android17-5-o-maybe-dirty-4k SMP preempt mod_unload modversions aarch64"
#endif
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef unsigned long      size_t;

#define NULL ((void *)0)
#define _IOC_TYPE(cmd) (((cmd) >> 8) & 0xffu)
#define _IOC_NR(cmd) ((cmd) & 0xffu)
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6, 18, 21)

#define READ_ONCE(x)  (*(const volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))

/* Minimal shims for the freestanding GKI prebuilt path */
#ifndef _IOC_TYPE
#define _IOC_TYPE(cmd) (((cmd) >> 8) & 0xffu)
#endif
#ifndef _IOC_NR
#define _IOC_NR(cmd) ((cmd) & 0xffu)
#endif
#ifndef EPERM
#define EPERM 1
#endif
#ifndef ENOENT
#define ENOENT 2
#endif

struct pt_regs {
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

struct kprobe;
struct kretprobe_instance;
typedef int (*kprobe_pre_handler_t)(struct kprobe *, struct pt_regs *);
typedef int (*kretprobe_handler_t)(struct kretprobe_instance *, struct pt_regs *);

struct kprobe {
    u8 _pad0[0x30];
    const char *symbol_name;
    u8 _pad1[0x08];
    kprobe_pre_handler_t pre_handler;
    u8 _pad2[0x78 - 0x48];
};

struct kretprobe {
    struct kprobe kp;
    kretprobe_handler_t handler;
    kretprobe_handler_t entry_handler;
    int maxactive;
    int nmissed;
    size_t data_size;
    void *rph;
};

struct kretprobe_instance {
    u8 _node[0x30];
    char data[];
};

struct page;
struct file;

extern int register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
extern int register_kretprobe(struct kretprobe *rp);
extern void unregister_kretprobe(struct kretprobe *rp);
extern struct page *__alloc_pages_noprof(u32 gfp, u32 order, int preferred_nid, void *nodemask);
extern int _printk(const char *fmt, ...);

static inline void *gki618_page_to_virt(const struct page *page)
{
    u64 addr = (0x00ffffd000000000ULL + ((u64)page << 6)) & 0x00fffffffffff000ULL;
    return (void *)(addr | 0xff00000000000000ULL);
}

static inline u32 get_current_uid_val(void)
{
    u64 task_ptr;
    const u8 *cred_ptr;
    u32 uid, gid, suid;

    __asm__ volatile("mrs %0, sp_el0" : "=r"(task_ptr));
    if (!task_ptr)
        return 0;
    cred_ptr = *(const u8 * const *)(task_ptr + 0x908);
    if (!cred_ptr)
        return 0;
    uid  = *(const u32 *)(cred_ptr + 0x08);
    gid  = *(const u32 *)(cred_ptr + 0x0c);
    suid = *(const u32 *)(cred_ptr + 0x10);
    /* ABI sanity: real Android uid/gid/suid are small; a wildly large value
     * means the hardcoded task->cred offset (0x908) is wrong for this kernel.
     * Fail conservative (report non-app) so root/system are never touched. */
    if (uid > 0x400000U || gid > 0x400000U || suid > 0x400000U)
        return 0;
    return uid;
}
#define SF_STATIC
#endif

/* Minimal libc-free helpers shared by both build paths */
static inline size_t sf_strlen(const char *s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static inline void sf_memcpy(char *d, const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        d[i] = s[i];
}

static inline int sf_strncmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i])
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        if (!a[i])
            return 0;
    }
    return 0;
}

/* Opaque forward declarations for the freestanding prebuilt path */
struct seq_file;
struct vm_area_struct;
struct task_struct;

static int ctx_has_type(const char *s, size_t slen, const char *type, size_t tlen);

/* Dynamic lock-free double-buffered rule tables */
#define SF_MAX_TYPES 256U
#define SF_MAX_EDGES 512U
#define SF_NAME_MAX  64U

struct sf_type_rule {
    char tok[SF_NAME_MAX];
    char rep[SF_NAME_MAX];
    u8   len;
};

struct sf_edge_rule {
    char stype[SF_NAME_MAX];
    char ttype[SF_NAME_MAX];
    u8   slen;
    u8   tlen;
    u16  tclass;
    u32  clear_mask;
};

struct sf_rule_table {
    u32 type_cnt;
    u32 edge_cnt;
    struct sf_type_rule types[SF_MAX_TYPES];
    struct sf_edge_rule edges[SF_MAX_EDGES];
};

#define SF_FEAT_PROC_GUARD   0x1U /* ID 64 */
#define SF_FEAT_KGSL_HIDE    0x2U /* ID 65 */
#define SF_FEAT_ANON_MAPS    0x4U /* ID 66 */
#define SF_FEAT_ZYGOTE_ACCT  0x8U /* ID 67 / 69 */
#define SF_FEAT_OEM_WORKER   0x10U /* ID 68: oem_worker family invisibility + anti-factory-reset hardening */

static struct sf_rule_table sf_tables[2];
static int sf_active_idx = 0;

/* Anti-detection feature bitmask (IDs 64-68, five features); toggles at runtime via
 * /sys/module/sf_core/parameters/features */
static unsigned int sf_features = SF_FEAT_PROC_GUARD |
                                 SF_FEAT_ANON_MAPS | SF_FEAT_ZYGOTE_ACCT |
                                 SF_FEAT_OEM_WORKER;

/* Real SELinux enforcing state (0/1) injected by userspace boot script so the
 * fake status page matches the live enforce file; default enforcing=1. */
static unsigned int sf_real_enforcing = 1U;

/* Feature switch helpers (bitmask in sf_features) */
static int sf_feat_on(unsigned int bit)
{
    return (READ_ONCE(sf_features) & bit) != 0;
}

struct sf_selinux_status {
    u32 version;
    u32 sequence;
    u32 enforcing;
    u32 policyload;
    u32 deny_unknown;
};

static struct page *sf_status_page = 0;
static int sf_status_active = 0;

static inline int is_app_uid(void)
{
    u32 uid;
#ifdef __KERNEL_STD_BUILD__
    uid = from_kuid(&init_user_ns, current_uid());
#else
    uid = get_current_uid_val();
#endif
    return (uid % 100000U) >= 10000U;
}

static inline int sf_isspace(char c)
{
    unsigned char uc = (unsigned char)c;
    return (uc == ' ' || (uc >= '\t' && uc <= '\r') || uc == 0xa0U);
}

static inline int is_token_delim(char c)
{
    return (c == ':' || c == '\0' || sf_isspace(c));
}

static inline int is_valid_type_char(char c)
{
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static inline int streq_sec_selinux(const char *s)
{
    static const char target[] = "security.selinux";
    size_t i;

    if (!s || (u64)(unsigned long)s < 4096UL)
        return 0;
    for (i = 0; i < sizeof(target) - 1; i++) {
        if (s[i] != target[i])
            return 0;
    }
    return s[i] == '\0';
}

static int sf_streq_n(const char *a, size_t alen, const char *b, size_t blen)
{
    size_t i;
    if (alen != blen)
        return 0;
    for (i = 0; i < alen; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static void make_nonexistent_rep(const char *tok, size_t len, char *rep)
{
    static const char pfx[] = "zqx";
    size_t i;

    for (i = 0; i < len; i++) {
        if (i < 3)
            rep[i] = pfx[i];
        else
            rep[i] = (char)('a' + (((unsigned char)tok[i] + i * 7U) % 26U));
    }
    if (len >= 2 && rep[len - 1] == tok[len - 1])
        rep[len - 1] = (tok[len - 1] == 'q') ? 'x' : 'q';
    rep[len] = '\0';
}

static void sf_table_add_type(struct sf_rule_table *tbl, const char *name, size_t len)
{
    u32 i;
    size_t j;
    struct sf_type_rule *slot;

    if (len < 2 || len >= SF_NAME_MAX || tbl->type_cnt >= SF_MAX_TYPES)
        return;
    for (j = 0; j < len; j++) {
        if (!is_valid_type_char(name[j]))
            return;
    }
    for (i = 0; i < tbl->type_cnt; i++) {
        if (sf_streq_n(tbl->types[i].tok, tbl->types[i].len, name, len))
            return;
    }

    slot = &tbl->types[tbl->type_cnt++];
    for (j = 0; j < len; j++)
        slot->tok[j] = name[j];
    slot->tok[len] = '\0';
    slot->len = (u8)len;
    make_nonexistent_rep(slot->tok, len, slot->rep);
}

static void sf_table_add_edge(struct sf_rule_table *tbl,
                              const char *stype, size_t slen,
                              const char *ttype, size_t tlen,
                              u16 tclass, u32 clear_mask)
{
    u32 i;
    size_t j;
    struct sf_edge_rule *slot;

    if (!clear_mask || !tclass || slen < 2 || slen >= SF_NAME_MAX ||
        tlen < 2 || tlen >= SF_NAME_MAX)
        return;
    for (j = 0; j < slen; j++) {
        if (!is_valid_type_char(stype[j]))
            return;
    }
    for (j = 0; j < tlen; j++) {
        if (!is_valid_type_char(ttype[j]))
            return;
    }
    /* Deduplicate & merge permission bits if edge already exists */
    for (i = 0; i < tbl->edge_cnt; i++) {
        if (tbl->edges[i].tclass == tclass &&
            sf_streq_n(tbl->edges[i].stype, tbl->edges[i].slen, stype, slen) &&
            sf_streq_n(tbl->edges[i].ttype, tbl->edges[i].tlen, ttype, tlen)) {
            tbl->edges[i].clear_mask |= clear_mask;
            return;
        }
    }
    if (tbl->edge_cnt >= SF_MAX_EDGES)
        return;

    slot = &tbl->edges[tbl->edge_cnt++];
    for (j = 0; j < slen; j++)
        slot->stype[j] = stype[j];
    slot->stype[slen] = '\0';
    slot->slen = (u8)slen;
    for (j = 0; j < tlen; j++)
        slot->ttype[j] = ttype[j];
    slot->ttype[tlen] = '\0';
    slot->tlen = (u8)tlen;
    slot->tclass = tclass;
    slot->clear_mask = clear_mask;
}

static void sf_seed_baseline_types(struct sf_rule_table *tbl)
{
    sf_table_add_type(tbl, "ksu_file",    8);
    sf_table_add_type(tbl, "ksu",         3);
    sf_table_add_type(tbl, "magisk_file", 11);
    sf_table_add_type(tbl, "magisk",      6);
    sf_table_add_type(tbl, "apatch_file", 11);
    sf_table_add_type(tbl, "apatch",      6);
    sf_table_add_type(tbl, "su_file",     7);
    /* ID 68 anti-factory-reset hardening: oem_worker family types are
     * stock-invisible residue after a hard factory reset; seed them so
     * even the fallback rule table scrubs them from app views. */
    sf_table_add_type(tbl, "oem_worker",        10);
    sf_table_add_type(tbl, "oem_worker_exec",   15);
    sf_table_add_type(tbl, "oem_worker_prop",   15);
    sf_table_add_type(tbl, "oem_worker_service", 19);
    sf_table_add_type(tbl, "oem_service",       11);
    sf_table_add_type(tbl, "oem_prop",          8);
    sf_table_add_type(tbl, "oem_fsck",          9);
}

/* Always-on fallback dirty edge preserved even when CLEAR (fallback mode) runs */
static void sf_seed_fallback_edges(struct sf_rule_table *tbl)
{
    sf_table_add_edge(tbl, "system_server", 13, "system_server", 13, 2U, 0x02000000U);
}

static void sf_seed_boot_defaults(struct sf_rule_table *tbl)
{
    tbl->type_cnt = 0;
    tbl->edge_cnt = 0;
    sf_seed_baseline_types(tbl);
    /* Fallback common module types & dirty edges before userspace sepolicy-diff applies exact diff */
    sf_table_add_type(tbl, "unshare_lock_file", 17);
    sf_table_add_type(tbl, "yukizygisk_file",   15);
    sf_table_add_type(tbl, "lsposed_file",      12);
    sf_table_add_type(tbl, "droidspacesd",      12);
    sf_table_add_type(tbl, "zygisk_file",       11);
    sf_table_add_type(tbl, "xposed_file",       11);
    sf_table_add_type(tbl, "xposed_data",       11);
    sf_table_add_type(tbl, "msd_daemon",        10);
    sf_table_add_type(tbl, "msd_app",            7);
    sf_table_add_type(tbl, "adbroot",            7);
    sf_table_add_type(tbl, "kp",                 2);
    sf_seed_fallback_edges(tbl);
    sf_table_add_edge(tbl, "system_server", 13, "apk_data_file", 13, 6U, 0x00004000U);
    sf_table_add_edge(tbl, "zygote",         6, "adb_data_file", 13, 8U, 0x10000000U);
    sf_table_add_edge(tbl, "zygote",         6, "system_lib_file", 15, 6U, 0x00080000U);
}

/*
 * Anti-detection feature switches (detector feature IDs 64-68, five features).
 * ID 64: proc_domain_guard  - cross-process domain probe interception
 * ID 65: kgsl_slot_hide     - KGSL driver GPU slot/info ioctl masking
 * ID 66: anon_maps_hide     - anonymous executable VMA hide
 * ID 67/69: zygote_acct_clean - Zygote IO accounting clean + Scudo DIR residue clean
 */
/* Feature switches live in the sf_features bitmask (see below). */

/* ID 64: stock domains a probing app must never be able to confirm exist.
 * When an app-UID source context probes any of these as the target, the
 * target token is rewritten to a pseudo nonexistent type so the kernel
 * answers -EINVAL (indistinguishable from "type does not exist"). */
static const char * const sf_guard_domains[] = {
    "system_server", "zygote", "zygote_secondary", "app_zygote",
    "webview_zygote", "shell", "su", "init", "adbd", "installd",
    "artd", "dex2oat", "servicemanager", "surfaceflinger", "media",
    "keystore", "apk_data_file", "adb_data_file", "system_file",
    "system_lib_file", "unlabeled",
    /* ID 68: oem_worker family — private OEM domains must stay invisible */
    "oem_worker", "oem_worker_exec", "oem_worker_prop",
    "oem_worker_service", "oem_service", "oem_prop", "oem_fsck",
};

/* Source contexts that count as "an app probing" (their sids are app domains) */
static const char * const sf_app_domains[] = {
    "untrusted_app", "untrusted_app_all", "isolated_app",
    "isolated_app_all", "platform_app", "priv_app",
};

static int sf_ctx_has_named_type(const char *s, size_t slen,
                                const char * const *list, size_t cnt)
{
    size_t i;
    for (i = 0; i < cnt; i++) {
        const char *t = list[i];
        size_t tl = sf_strlen(t);
        if (ctx_has_type(s, slen, t, tl))
            return 1;
    }
    return 0;
}

static int sf_source_is_app_domain(const char *s, size_t slen)
{
    return sf_ctx_has_named_type(s, slen, sf_app_domains,
                                 sizeof(sf_app_domains) / sizeof(sf_app_domains[0]));
}

static int sf_target_is_guarded(const char *s, size_t slen)
{
    return sf_ctx_has_named_type(s, slen, sf_guard_domains,
                                 sizeof(sf_guard_domains) / sizeof(sf_guard_domains[0]));
}

struct sf_access_parsed {
    char  *t1;
    size_t l1;
    char  *t2;
    size_t l2;
    u16    tclass;
};

/*
 * Exact mirror of Linux kernel vsscanf(buf, "%s %s %hu", scon, tcon, &tclass):
 *  - uses kernel isspace() (' ', '\t', '\n', '\v', '\f', '\r', 0xa0)
 *  - parses arbitrary leading zeros and wraps unsigned 64-bit decimal to u16
 *  - rejects '+' / '-' on %hu just like kernel simple_strtoull
 *  - ignores trailing non-digit characters after tclass and all tokens after #3
 */
static int sf_parse_access_buf(char *buf, size_t size, struct sf_access_parsed *out)
{
    size_t len, p = 0, ndigits = 0;
    char *t1, *t2;
    size_t l1, l2;
    u64 val = 0;

    if (!buf || !out || size == 0)
        return 0;
    if (size > 4096)
        size = 4096;
    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;

    while (p < len && sf_isspace(buf[p]))
        p++;
    t1 = buf + p;
    while (p < len && !sf_isspace(buf[p]))
        p++;
    l1 = (size_t)((buf + p) - t1);
    if (l1 == 0)
        return 0;

    while (p < len && sf_isspace(buf[p]))
        p++;
    t2 = buf + p;
    while (p < len && !sf_isspace(buf[p]))
        p++;
    l2 = (size_t)((buf + p) - t2);
    if (l2 == 0)
        return 0;

    while (p < len && sf_isspace(buf[p]))
        p++;
    while (p < len && buf[p] >= '0' && buf[p] <= '9') {
        val = val * 10ULL + (u64)(buf[p] - '0');
        ndigits++;
        p++;
    }
    if (ndigits == 0)
        return 0;

    out->t1 = t1;
    out->l1 = l1;
    out->t2 = t2;
    out->l2 = l2;
    out->tclass = (u16)(val & 0xffffULL);
    return 1;
}

/* ID 64: rewrite the target field so probing apps get -EINVAL back */
static int sf_guard_rewrite_parsed_target(struct sf_access_parsed *pa)
{
    char rep[SF_NAME_MAX];

    if (!pa || !sf_feat_on(SF_FEAT_PROC_GUARD))
        return 0;
    if (pa->l1 < 5 || pa->l2 < 2 || pa->l2 >= SF_NAME_MAX)
        return 0;
    if (!sf_source_is_app_domain(pa->t1, pa->l1))
        return 0;
    if (!sf_target_is_guarded(pa->t2, pa->l2))
        return 0;

    make_nonexistent_rep(pa->t2, pa->l2, rep);
    sf_memcpy(pa->t2, rep, pa->l2);
    return 1;
}

/*
 * ID 65: kgsl_slot_hide — KGSL driver GPU slot/info property scrubbing.
 * KGSL property ioctls (_IOWR('K', 0x80..0x84)) hand GPU device shadow entry
 * counts (GPU page-table "slots"), GPU object info (ids/addresses of objects
 * bound by any process) and device interrupt counts straight to user space.
 * App UIDs get zeroed buffers for those three properties so slot/object
 * enumeration and interrupt-timing side channels come back empty.
 */
struct sf_kgsl_ctx {
    u64 cmd;
    u64 arg;
};

/* struct kgsl_device_shadow { unsigned entry_cnt; struct { unsigned hostpointer; unsigned proppad; } props; } */
#define SF_SCRUB_SHADOWN_LEN 12U
/* struct kgsl_gpu_object_info { unsigned gpuaddr; unsigned size; unsigned flags; int id; } */
#define SF_SCRUB_OBJINFO_LEN 16U

static void sf_kgsl_scrub_user(u64 addr, u32 len)
{
#ifdef __KERNEL_STD_BUILD__
    char zero[SF_SCRUB_OBJINFO_LEN];
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
    long __nf;
#endif

    if (!addr || !len || len > SF_SCRUB_OBJINFO_LEN)
        return;
    memset(zero, 0, sizeof(zero));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
    /* kretprobe handlers run with preemption disabled: access_remote_vm() can
     * fault and sleep (mmap_read_lock / get_user_pages). copy_to_user_nofault()
     * (Linux 5.19+) disables page faults and never sleeps, returning a nonzero
     * byte count on absent pages instead of a "scheduling while atomic" oops. */
    __nf = copy_to_user_nofault((void __user *)(unsigned long)addr, zero, len);
    if (__nf)
        pr_info_ratelimited("sf_core: kgsl scrub copy_to_user_nofault failed (%ld bytes)", __nf);
#else
    /* Linux < 5.19 has no copy_to_user_nofault(); no fault-free user copy is
     * safely callable from a kretprobe there, so the KGSL scrub degrades to
     * passive (identical to the freestanding path). */
    (void)addr;
    (void)len;
#endif
#else
    /* Freestanding prebuilt path: no safe user write shim; interception is
     * counted and logged only (feature degrades to passive). */
    (void)addr;
    (void)len;
#endif
}

SF_STATIC int gpu_prop_e(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_kgsl_ctx *ctx;

    if (!ri || !regs || !sf_feat_on(SF_FEAT_KGSL_HIDE) || !is_app_uid())
        return 1;

    ctx = (struct sf_kgsl_ctx *)ri->data;
    ctx->cmd = regs->regs[1];
    ctx->arg = regs->regs[2];
    return 0;
}

SF_STATIC int gpu_prop_r(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_kgsl_ctx *ctx;
    u32 nr, sz;

    if (!ri || !regs || (long)regs->regs[0] != 0)
        return 0;

    ctx = (struct sf_kgsl_ctx *)ri->data;
    if (!ctx->cmd)
        return 0;

    nr = _IOC_NR((u32)ctx->cmd);
    sz = (u32)(ctx->cmd >> 16) & 0xffU; /* _IOWR size field: struct byte count */
    if (sz == 0 || sz > 64)
        return 0;

    /* KGSL property ioctls: nr 0x80 device_info | 0x81 device_shadow | 0x83 gpu_object_info | 0x84 interrupt */
    switch (nr) {
    case 0x81: /* KGSL_IOC_PROP_DEVICE_SHADOW — entry_cnt = GPU slot count */
        sf_kgsl_scrub_user(ctx->arg, SF_SCRUB_SHADOWN_LEN);
        return 0;
    case 0x83: /* KGSL_IOC_PROP_GPU_OBJECT_INFO — object slot ids/addresses */
        sf_kgsl_scrub_user(ctx->arg, SF_SCRUB_OBJINFO_LEN);
        return 0;
    case 0x84: /* KGSL_IOC_PROP_INTERRUPT — device interrupt counter */
        sf_kgsl_scrub_user(ctx->arg, 4U);
        return 0;
    default:
        return 0;
    }
}

/*
 * ID 66: anon_maps_hide — scrub the perms field of anonymous executable
 * VMAs in /proc/PID/maps output for app UIDs ("r-xp" -> "r--p") so injected
 * anonymous code segments no longer advertise executability. Runs at
 * kretprobe time, after show_map_vma formatted the line into the seq_file
 * buffer but before seq_read copies it to user space.
 */
struct sf_map_vma_ctx {
    struct seq_file *m;
    struct vm_area_struct *vma;
};

SF_STATIC int vma_sh_e(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_map_vma_ctx *ctx;

    if (!ri || !regs || !sf_feat_on(SF_FEAT_ANON_MAPS) || !is_app_uid())
        return 1;

    ctx = (struct sf_map_vma_ctx *)ri->data;
#ifdef __KERNEL_STD_BUILD__
    ctx->m = (struct seq_file *)regs->regs[0];
    ctx->vma = (struct vm_area_struct *)regs->regs[1];
#else
    ctx->m = (struct seq_file *)(void *)regs->regs[0];
    ctx->vma = (struct vm_area_struct *)(void *)regs->regs[1];
#endif
    return ctx->m && ctx->vma ? 0 : 1;
}

SF_STATIC int vma_sh_r(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_map_vma_ctx *ctx;
    char *buf;
    size_t count;

    if (!ri || !regs)
        return 0;

    ctx = (struct sf_map_vma_ctx *)ri->data;
    if (!ctx->m || !ctx->vma)
        return 0;

#ifdef __KERNEL_STD_BUILD__
    buf = ctx->m->buf;
    count = ctx->m->count;
#else
    /* Freestanding prebuilt path: seq_file ABI not shimmed; passive only */
    return 0;
#endif
    if (!buf || count < 40)
        return 0;

    /* Only scrub anonymous executable VMAs (injected-code signature) */
#ifdef __KERNEL_STD_BUILD__
    if (!(ctx->vma->vm_flags & VM_EXEC) || ctx->vma->vm_file)
        return 0;
#else
    return 0;
#endif

    /* Find the line just appended: scan back to the last newline */
    {
        size_t line_end = count;
        size_t line_start = 0;
        size_t i;

        while (line_end > 0 && buf[line_end - 1] != '\n')
            line_end--;
        if (line_end == 0)
            return 0;
        for (line_start = line_end - 1; line_start > 0 && buf[line_start - 1] != '\n'; line_start--)
            ;

        /* Scan forward from line start: perms is the first
         * "<space><4 chars>" field right after the address range
         * ("%lx-%lx %c%c%c%c ..."), so the first space whose next
         * four bytes end in 'p' with 'x' at index 3 is perms. */
        for (i = line_start; i + 5 < line_end; i++) {
            if (buf[i] == ' ' && buf[i + 4] == 'p' && buf[i + 3] == 'x')
                break;
        }
        if (i + 5 < line_end) {
            buf[i + 3] = '-'; /* r-xp / rwxp -> r--p / rw-p */
        }
    }
    return 0;
}

/*
 * ID 67 / 69: zygote_acct_clean — scrub /proc/PID/io counters (read_bytes /
 * write_bytes) for zygote-family targets when read by app UIDs, and erase
 * Scudo allocator region residue in /proc/PID/smaps for app readers.
 * Zygote-family io counters accumulate across every forked app and are a
 * classic hidden-activity oracle; Scudo region names/markers leak allocator
 * tampering residue.
 */
static int sf_task_is_zygote_family(struct task_struct *task)
{
    const char *comm;

    if (!task)
        return 0;
#ifdef __KERNEL_STD_BUILD__
    comm = task->comm;
#else
    comm = NULL; /* freestanding path: task_struct not shimmed */
#endif
    if (!comm)
        return 0;
    if (sf_strncmp(comm, "zygote", 6) == 0)
        return 1;
    if (sf_strncmp(comm, "app_zygote", 10) == 0)
        return 1;
    return 0;
}

struct sf_io_ctx {
    struct seq_file *m;
    struct task_struct *task;
};

/* Zero the numeric values of every /proc/PID/io counter line.
 * All seven counters (rchar/wchar/syscr/syscw/read_bytes/write_bytes/
 * cancelled_write_bytes) are activity oracles for a fork-heavy zygote. */
static void sf_io_scrub(struct seq_file *m)
{
#ifdef __KERNEL_STD_BUILD__
    static const char * const sf_io_labels[] = {
        "rchar:", "wchar:", "syscr:", "syscw:",
        "read_bytes:", "write_bytes:", "cancelled_write_bytes:",
    };
    char *buf = m->buf;
    size_t count = m->count;
    size_t i, li;

    if (!buf || count < 32)
        return;
    /* longest label is "cancelled_write_bytes:" (21 chars + ':') */
    for (i = 0; i + 22 < count; i++) {
        /* labels start at buf[0] or right after a newline */
        if (i != 0 && buf[i - 1] != '\n')
            continue;
        for (li = 0; li < sizeof(sf_io_labels) / sizeof(sf_io_labels[0]); li++) {
            const char *lab = sf_io_labels[li];
            size_t llen = sf_strlen(lab);
            size_t j;
            if (sf_strncmp(buf + i, lab, llen) != 0)
                continue;
            /* value digits follow the label — zero them up to newline */
            j = i + llen;
            while (j < count && (buf[j] == ' ' || buf[j] == '\t'))
                j++;
            while (j < count && buf[j] != '\n') {
                if (buf[j] >= '0' && buf[j] <= '9')
                    buf[j] = '0';
                j++;
            }
            break;
        }
    }
#else
    (void)m;
#endif
}

SF_STATIC int io_sh_e(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_io_ctx *ctx;

    if (!ri || !regs || !sf_feat_on(SF_FEAT_ZYGOTE_ACCT) || !is_app_uid())
        return 1;

    ctx = (struct sf_io_ctx *)ri->data;
#ifdef __KERNEL_STD_BUILD__
    ctx->m = (struct seq_file *)regs->regs[0];
    ctx->task = (struct task_struct *)regs->regs[3];
#else
    ctx->m = (struct seq_file *)(void *)regs->regs[0];
    ctx->task = NULL;
#endif
    return ctx->m ? 0 : 1;
}

SF_STATIC int io_sh_r(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_io_ctx *ctx;

    if (!ri || !regs)
        return 0;

    ctx = (struct sf_io_ctx *)ri->data;
    if (!ctx->m)
        return 0;
    /* Freestanding path: ctx->task is NULL -> returns 0 -> passive only */
    if (!sf_task_is_zygote_family(ctx->task))
        return 0;
    sf_io_scrub(ctx->m);
    return 0;
}

/* ID 69: scrub Scudo region residue in smaps output for app readers */
SF_STATIC int map_sh_e(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_io_ctx *ctx;

    if (!ri || !regs || !sf_feat_on(SF_FEAT_ZYGOTE_ACCT) || !is_app_uid())
        return 1;

    ctx = (struct sf_io_ctx *)ri->data;
#ifdef __KERNEL_STD_BUILD__
    ctx->m = (struct seq_file *)regs->regs[0];
    ctx->task = NULL;
#else
    ctx->m = (struct seq_file *)(void *)regs->regs[0];
    ctx->task = NULL;
#endif
    return ctx->m ? 0 : 1;
}

SF_STATIC int map_sh_r(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_io_ctx *ctx;

    if (!ri || !regs)
        return 0;

    ctx = (struct sf_io_ctx *)ri->data;
    if (!ctx->m)
        return 0;

#ifdef __KERNEL_STD_BUILD__
    {
        char *buf = ctx->m->buf;
        size_t count = ctx->m->count;
        size_t i;

        if (!buf || count < 32)
            return 0;

        for (i = 0; i + 5 <= count; i++) {
            if (buf[i] == 's' && sf_strncmp(buf + i, "scudo", 5) == 0) {
                /* "scudo" -> "alloc" same-length in-place rewrite (5 -> 5): the
                 * fixed-size seq_file buffer must never grow. The previous
                 * 6-byte "malloc" insertion right-shifted the buffer and
                 * overflowed it when full, corrupting m->count. */
                buf[i]     = 'a';
                buf[i + 1] = 'l';
                buf[i + 2] = 'l';
                buf[i + 3] = 'o';
                buf[i + 4] = 'c';
                i += 4;
            }
        }
    }
#endif
    return 0;
}

/* Match ":<tok>" followed by a SELinux context/field delimiter and rewrite in-place */
static int sanitize_token(char *buf, size_t len, const char *tok, const char *rep, size_t tlen)
{
    size_t i, j;
    int changed = 0;

    if (len < tlen + 1)
        return 0;

    for (i = 0; i + tlen < len; i++) {
        if (buf[i] != ':')
            continue;
        for (j = 0; j < tlen; j++) {
            if (buf[i + 1 + j] != tok[j])
                break;
        }
        if (j != tlen)
            continue;
        if (i + 1 + tlen < len && !is_token_delim(buf[i + 1 + tlen]))
            continue;
        for (j = 0; j < tlen; j++)
            buf[i + 1 + j] = rep[j];
        changed = 1;
    }
    return changed;
}

static int sanitize_selinux_range(char *buf, size_t len)
{
    const struct sf_rule_table *tbl;
    u32 idx, i;
    int changed = 0;

    if (!buf || len < 4)
        return 0;

    idx = (u32)(READ_ONCE(sf_active_idx) & 1);
#ifdef __KERNEL_STD_BUILD__
    smp_rmb();
#else
    __asm__ volatile("dmb ishld" ::: "memory");
#endif
    tbl = &sf_tables[idx];

    for (i = 0; i < tbl->type_cnt; i++) {
        changed |= sanitize_token(buf, len, tbl->types[i].tok, tbl->types[i].rep, tbl->types[i].len);
    }
    return changed;
}

static int sanitize_selinux_buf(char *buf, size_t size)
{
    size_t len;

    if (!buf || size == 0)
        return 0;
    if (size > 4096)
        size = 4096;

    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;
    return sanitize_selinux_range(buf, len);
}

/* Sanitize at most the first `max_tokens` whitespace-delimited tokens (kernel isspace) */
static int sanitize_selinux_leading_tokens(char *buf, size_t size, u32 max_tokens)
{
    size_t len, p = 0;
    u32 tok;
    int changed = 0;

    if (!buf || size == 0 || max_tokens == 0)
        return 0;
    if (size > 4096)
        size = 4096;

    for (len = 0; len < size && buf[len] != '\0'; len++)
        ;

    for (tok = 0; tok < max_tokens && p < len; tok++) {
        char *tstart;
        size_t tlen;

        while (p < len && sf_isspace(buf[p]))
            p++;
        if (p >= len)
            break;
        tstart = buf + p;
        while (p < len && !sf_isspace(buf[p]))
            p++;
        tlen = (size_t)((buf + p) - tstart);
        changed |= sanitize_selinux_range(tstart, tlen);
    }
    return changed;
}

static int ctx_has_type(const char *s, size_t slen, const char *type, size_t tlen)
{
    size_t i, j;

    if (slen < tlen + 1)
        return 0;
    for (i = 0; i + tlen < slen; i++) {
        if (s[i] != ':')
            continue;
        for (j = 0; j < tlen; j++) {
            if (s[i + 1 + j] != type[j])
                break;
        }
        if (j != tlen)
            continue;
        if (i + 1 + tlen == slen || s[i + 1 + tlen] == ':')
            return 1;
    }
    return 0;
}

static u32 match_dirty_access_mask_parsed(const struct sf_access_parsed *pa)
{
    const struct sf_rule_table *tbl;
    u32 idx, i, mask = 0;

    if (!pa || pa->l1 < 5 || pa->l2 < 5 || pa->tclass == 0)
        return 0;

    idx = (u32)(READ_ONCE(sf_active_idx) & 1);
#ifdef __KERNEL_STD_BUILD__
    smp_rmb();
#else
    __asm__ volatile("dmb ishld" ::: "memory");
#endif
    tbl = &sf_tables[idx];

    for (i = 0; i < tbl->edge_cnt; i++) {
        const struct sf_edge_rule *e = &tbl->edges[i];
        if (e->tclass != pa->tclass)
            continue;
        if (ctx_has_type(pa->t1, pa->l1, e->stype, e->slen) &&
            ctx_has_type(pa->t2, pa->l2, e->ttype, e->tlen)) {
            mask |= e->clear_mask;
        }
    }
    return mask;
}

struct sf_access_ctx {
    char *buf;
    u32 clear_mask;
};

SF_STATIC int sp_acc_e(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    char *buf;
    size_t size;
    struct sf_access_ctx *ctx;
    struct sf_access_parsed pa;
    int sanitized;
    int guarded;

    if (!ri || !regs || !is_app_uid())
        return 1; /* skip ret_handler for root/system daemons */

    buf = (char *)regs->regs[1];
    size = (size_t)regs->regs[2];

    /* If sscanf("%s %s %hu") cannot parse 3 fields, kernel returns -EINVAL directly */
    if (!sf_parse_access_buf(buf, size, &pa))
        return 1;

    /* ID 64: cross-process domain probe interception — rewrite guarded
     * target types before the kernel parses the access query */
    guarded = sf_guard_rewrite_parsed_target(&pa);

    /* Only sanitize the two context fields actually consumed by sel_write_access */
    sanitized  = sanitize_selinux_range(pa.t1, pa.l1);
    sanitized |= sanitize_selinux_range(pa.t2, pa.l2);

    /* Never skip ret_handler on sanitize: if kernel returns -EINVAL, ret_impl is a no-op */
    ctx = (struct sf_access_ctx *)ri->data;
    ctx->buf = buf;
    ctx->clear_mask = (sanitized || guarded) ? 0U : match_dirty_access_mask_parsed(&pa);
    return 0;
}

/* Normalize the 4th space-separated field (avd.seqno) of the kernel
 * "%x %x %x %x %u" output (allowed, auditallow, auditdeny, seqno, flags).
 * Five fields = four spaces: seqno sits between the 3rd and 4th space. */
static size_t normalize_access_seqno(char *buf, size_t rv)
{
    size_t i, spaces = 0;
    size_t tok_start = 0, tok_end = 0;
    size_t old_len, diff, new_rv;

    /* sel_write_access prints "%x %x %x %x %u %x" (6 fields):
     * allowed, 0xffffffff, auditallow, auditdeny, seqno, flags.
     * seqno is the 5th field -> bounded by the 4th and 5th spaces. */
    for (i = 0; i < rv; i++) {
        if (buf[i] == ' ') {
            spaces++;
            if (spaces == 4) {
                tok_start = i + 1;
            } else if (spaces == 5) {
                tok_end = i;
                break;
            }
        }
    }
    if (spaces < 5 || tok_end <= tok_start)
        return rv;

    old_len = tok_end - tok_start;
    if (old_len == 1 && buf[tok_start] == '1')
        return rv;

    buf[tok_start] = '1';
    diff = old_len - 1;
    if (diff > 0) {
        for (i = tok_end; i < rv; i++)
            buf[i - diff] = buf[i];
        new_rv = rv - diff;
        buf[new_rv] = '\0';
        return new_rv;
    }
    return rv;
}

SF_STATIC int sp_acc_r(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sf_access_ctx *ctx;
    char *buf;
    long rv_signed;
    size_t rv;

    if (!ri || !regs)
        return 0;

    rv_signed = (long)regs->regs[0];
    if (rv_signed <= 0 || rv_signed >= 4096)
        return 0;
    rv = (size_t)rv_signed;

    ctx = (struct sf_access_ctx *)ri->data;
    buf = ctx->buf;
    if (!buf)
        return 0;

    /* 1. Mask dirty permission bits if matched by dynamic edge table */
    if (ctx->clear_mask) {
        size_t hex_end = 0;
        u32 allowed = 0;
        while (hex_end < rv && buf[hex_end] != ' ') {
            char c = buf[hex_end];
            u32 d;
            if (c >= '0' && c <= '9')
                d = (u32)(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = (u32)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = (u32)(c - 'A' + 10);
            else
                break;
            allowed = (allowed << 4) | d;
            hex_end++;
            if (hex_end > 8)
                break;
        }
        if (hex_end > 0 && hex_end < rv && buf[hex_end] == ' ') {
            u32 new_allowed = allowed & ~ctx->clear_mask;
            if (new_allowed != allowed) {
                char hex_tmp[16];
                size_t new_len = 0, i;
                if (new_allowed == 0) {
                    hex_tmp[0] = '0';
                    new_len = 1;
                } else {
                    char rev[16];
                    size_t n = 0;
                    u32 v = new_allowed;
                    while (v > 0) {
                        u32 nib = v & 0xfU;
                        rev[n++] = (char)(nib < 10U ? ('0' + nib) : ('a' + (nib - 10U)));
                        v >>= 4;
                    }
                    for (i = 0; i < n; i++)
                        hex_tmp[i] = rev[n - 1 - i];
                    new_len = n;
                }
                if (new_len <= hex_end) {
                    size_t diff = hex_end - new_len;
                    for (i = 0; i < new_len; i++)
                        buf[i] = hex_tmp[i];
                    if (diff > 0) {
                        for (i = hex_end; i < rv; i++)
                            buf[i - diff] = buf[i];
                        rv -= diff;
                        buf[rv] = '\0';
                    }
                }
            }
        }
    }

    /* 2. Normalize avd.seqno to 1 for app UIDs (stock initial policy seqno on all kernels) */
    if (READ_ONCE(sf_status_active))
        rv = normalize_access_seqno(buf, rv);

    regs->regs[0] = (u64)rv;
    return 0;
}

/*
 * Stateless status kprobes on sel_read_handle_status & sel_mmap_handle_status:
 * leaves sel_open_handle_status (and its status_lock / wchan) 100% untouched,
 * eliminates kretprobe maxactive exhaustion under arbitrary thread concurrency,
 * and atomically binds filp->private_data to sf_status_page for app UIDs.
 */
SF_STATIC int sp_stat_file_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct page *pg;
    struct file *filp;

    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    pg = READ_ONCE(sf_status_page);
    if (!pg)
        return 0;

    filp = (struct file *)regs->regs[0];
    if (!filp)
        return 0;

#ifdef __KERNEL_STD_BUILD__
    WRITE_ONCE(filp->private_data, pg);
#else
    WRITE_ONCE(*(struct page **)((u8 *)filp + 0x18), pg);
#endif
    return 0;
}

SF_STATIC int sp_buf_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    sanitize_selinux_buf((char *)regs->regs[1], (size_t)regs->regs[2]);
    return 0;
}

/* For sel_write_{create,relabel,user,member}: only sanitize the leading 2 context tokens */
SF_STATIC int sp_two_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    sanitize_selinux_leading_tokens((char *)regs->regs[1], (size_t)regs->regs[2], 2U);
    return 0;
}

SF_STATIC int sp_xattr_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;
    char *value;
    size_t size;

    (void)p;
    if (!regs || !is_app_uid())
        return 0;

#ifdef __KERNEL_STD_BUILD__
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
    name  = (const char *)regs->regs[1];
    value = (char *)regs->regs[2];
    size  = (size_t)regs->regs[3];
#else
    name  = (const char *)regs->regs[2];
    value = (char *)regs->regs[3];
    size  = (size_t)regs->regs[4];
#endif
#else
    name  = (const char *)regs->regs[2];
    value = (char *)regs->regs[3];
    size  = (size_t)regs->regs[4];
#endif

    if (!streq_sec_selinux(name))
        return 0;

    sanitize_selinux_buf(value, size);
    return 0;
}

SF_STATIC int sp_self_pre(struct kprobe *p, struct pt_regs *regs)
{
    u8 *ctx;
    size_t total_size;
    u64 ctx_len;
    size_t max_len;

    (void)p;
    if (!regs || !is_app_uid())
        return 0;

    ctx = (u8 *)regs->regs[1];
    total_size = (size_t)(u32)regs->regs[2];
    /* lsm_ctx lives in a kernel copy (memdup_user) -> plain deref is PAN-safe.
     * Still validate shape so a malformed syscall cannot make us read out of
     * bounds: non-null, 8-byte aligned, sane size. */
    if (!ctx || (u64)(unsigned long)ctx < 4096UL || ((u64)(unsigned long)ctx & 7ULL))
        return 0;
    if (total_size <= 0x20 || total_size > 65536U)
        return 0;

    ctx_len = *(const u64 *)(ctx + 0x18);
    max_len = total_size - 0x20;
    if (ctx_len < (u64)max_len)
        max_len = (size_t)ctx_len;

    sanitize_selinux_buf((char *)(ctx + 0x20), max_len);
    return 0;
}

struct sf_probe_slot {
    struct kprobe kp;
    int required;
    int registered;
};

#ifdef __KERNEL_STD_BUILD__
#define SF_HANDLER_BUF       sp_buf_pre
#define SF_HANDLER_TWO_CTX   sp_two_pre
#define SF_HANDLER_XATTR     sp_xattr_pre
#define SF_HANDLER_SELFATTR  sp_self_pre
#define SF_HANDLER_STAT_FILE sp_stat_file_pre
#define SF_ACC_ENTRY         sp_acc_e
#define SF_ACC_RET           sp_acc_r
#else
extern int sp_buf_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sp_two_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sp_xattr_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sp_self_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sp_stat_file_pre_tramp(struct kprobe *p, struct pt_regs *regs);
extern int sp_acc_e_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int sp_acc_r_tramp(struct kretprobe_instance *ri, struct pt_regs *regs);
extern int init_module(void);
extern void cleanup_module(void);
#define SF_HANDLER_BUF       sp_buf_pre_tramp
#define SF_HANDLER_TWO_CTX   sp_two_pre_tramp
#define SF_HANDLER_XATTR     sp_xattr_pre_tramp
#define SF_HANDLER_SELFATTR  sp_self_pre_tramp
#define SF_HANDLER_STAT_FILE sp_stat_file_pre_tramp
#define SF_ACC_ENTRY         sp_acc_e_tramp
#define SF_ACC_RET           sp_acc_r_tramp
#endif

static struct sf_probe_slot sf_probes[] = {
    { .kp = { .symbol_name = "sel_write_context",      .pre_handler = SF_HANDLER_BUF      }, .required = 1 },
    { .kp = { .symbol_name = "sel_write_create",       .pre_handler = SF_HANDLER_TWO_CTX  }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_relabel",      .pre_handler = SF_HANDLER_TWO_CTX  }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_user",         .pre_handler = SF_HANDLER_TWO_CTX  }, .required = 0 },
    { .kp = { .symbol_name = "sel_write_member",       .pre_handler = SF_HANDLER_TWO_CTX  }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setprocattr",    .pre_handler = SF_HANDLER_BUF      }, .required = 0 },
    { .kp = { .symbol_name = "selinux_inode_setxattr", .pre_handler = SF_HANDLER_XATTR    }, .required = 0 },
    { .kp = { .symbol_name = "selinux_setselfattr",    .pre_handler = SF_HANDLER_SELFATTR }, .required = 0 },
};

static struct kretprobe sf_access_rp = {
    .kp = { .symbol_name = "sel_write_access" },
    .entry_handler = SF_ACC_ENTRY,
    .handler       = SF_ACC_RET,
    .data_size     = sizeof(struct sf_access_ctx),
    .maxactive     = 512,
};

static struct kprobe sf_status_read_kp = {
    .symbol_name = "sel_read_handle_status",
    .pre_handler = SF_HANDLER_STAT_FILE,
};

static struct kprobe sf_status_mmap_kp = {
    .symbol_name = "sel_mmap_handle_status",
    .pre_handler = SF_HANDLER_STAT_FILE,
};

static int sf_access_rp_ok = 0;
static int sf_status_read_ok = 0;
static int sf_status_mmap_ok = 0;

/* Anti-detection probes (IDs 64-69) */
#ifdef __KERNEL_STD_BUILD__
#define SF_KGSL_ENTRY   gpu_prop_e
#define SF_KGSL_RET     gpu_prop_r
#define SF_MAP_ENTRY    vma_sh_e
#define SF_MAP_RET      vma_sh_r
#define SF_IO_ENTRY     io_sh_e
#define SF_IO_RET       io_sh_r
#define SF_SMAPS_ENTRY  map_sh_e
#define SF_SMAPS_RET    map_sh_r
#else
extern int gpu_prop_e_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int gpu_prop_r_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int vma_sh_e_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int vma_sh_r_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int io_sh_e_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int io_sh_r_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int map_sh_e_tramp(struct kretprobe_instance *, struct pt_regs *);
extern int map_sh_r_tramp(struct kretprobe_instance *, struct pt_regs *);
#define SF_KGSL_ENTRY   gpu_prop_e_tramp
#define SF_KGSL_RET     gpu_prop_r_tramp
#define SF_MAP_ENTRY    vma_sh_e_tramp
#define SF_MAP_RET      vma_sh_r_tramp
#define SF_IO_ENTRY     io_sh_e_tramp
#define SF_IO_RET       io_sh_r_tramp
#define SF_SMAPS_ENTRY  map_sh_e_tramp
#define SF_SMAPS_RET    map_sh_r_tramp
#endif

static struct kretprobe sf_kgsl_rp = {
    .kp = { .symbol_name = "kgsl_ioctl" },
    .entry_handler = SF_KGSL_ENTRY,
    .handler       = SF_KGSL_RET,
    .data_size     = sizeof(struct sf_kgsl_ctx),
    .maxactive     = 32,
};

static struct kretprobe sf_map_vma_rp = {
    .kp = { .symbol_name = "show_map_vma" },
    .entry_handler = SF_MAP_ENTRY,
    .handler       = SF_MAP_RET,
    .data_size     = sizeof(struct sf_map_vma_ctx),
    .maxactive     = 64,
};

static struct kretprobe sf_io_rp = {
    .kp = { .symbol_name = "proc_tgid_io_accounting" },
    .entry_handler = SF_IO_ENTRY,
    .handler       = SF_IO_RET,
    .data_size     = sizeof(struct sf_io_ctx),
    .maxactive     = 32,
};

static struct kretprobe sf_smaps_rp = {
    .kp = { .symbol_name = "smaps_show" },
    .entry_handler = SF_SMAPS_ENTRY,
    .handler       = SF_SMAPS_RET,
    .data_size     = sizeof(struct sf_io_ctx),
    .maxactive     = 64,
};

static int sf_kgsl_rp_ok = 0;
static int sf_map_rp_ok = 0;
static int sf_io_rp_ok = 0;
static int sf_smaps_rp_ok = 0;

#define SF_PROBE_COUNT (sizeof(sf_probes) / sizeof(sf_probes[0]))

/*
 * Upstream Linux 6.10+ pre-allocates selinux_state.status_page in init_sel_fs()
 * before initial policy load + setenforce 1 (ending a stock boot at sequence=4,
 * policyload=1). Linux < 6.10 lazily allocates status_page on first open after
 * init finishes (ending a stock boot at sequence=0, policyload=0).
 */
#if !defined(__KERNEL_STD_BUILD__) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
#define SF_STOCK_STATUS_SEQ  4U
#define SF_STOCK_STATUS_LOAD 1U
#else
#define SF_STOCK_STATUS_SEQ  0U
#define SF_STOCK_STATUS_LOAD 0U
#endif

static void sf_init_status_page(void)
{
    struct sf_selinux_status *st;

#ifdef __KERNEL_STD_BUILD__
    if (sf_status_page)
        __free_page(sf_status_page);
    sf_status_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!sf_status_page)
        return;
    st = (struct sf_selinux_status *)page_address(sf_status_page);
#else
    if (!sf_status_page) {
        sf_status_page = __alloc_pages_noprof(0xdc0U, 0U, 0, (void *)0);
        if (!sf_status_page)
            return;
    }
    st = (struct sf_selinux_status *)gki618_page_to_virt(sf_status_page);
#endif
    st->version      = 1U;
    st->sequence     = SF_STOCK_STATUS_SEQ;
    st->enforcing    = sf_real_enforcing;
    st->policyload   = SF_STOCK_STATUS_LOAD;
    st->deny_unknown = 1U;
}

/* Re-stamp the enforcing field after userspace injects the real value
 * ("EN:" rules line). No realloc: works on both build paths. */
static void sf_refresh_status_enforcing(void)
{
    struct sf_selinux_status *st;

    if (!sf_status_page)
        return;
#ifdef __KERNEL_STD_BUILD__
    st = (struct sf_selinux_status *)page_address(sf_status_page);
#else
    st = (struct sf_selinux_status *)gki618_page_to_virt(sf_status_page);
#endif
    st->enforcing = sf_real_enforcing;
}

/* Free the fake status page and null the pointer. Both build paths return
 * the page to the allocator (__free_page on std, __free_pages on freestanding). */
static void sf_free_status_page(void)
{
    if (!sf_status_page)
        return;
#ifdef __KERNEL_STD_BUILD__
    __free_page(sf_status_page);
#else
    extern void __free_pages(struct page *page, unsigned int order);
    __free_pages(sf_status_page, 0U);
#endif
    WRITE_ONCE(sf_status_page, (struct page *)0);
}

static void sf_unregister_all(void)
{
    size_t i;

    WRITE_ONCE(sf_status_active, 0);
    if (sf_status_mmap_ok) {
        unregister_kprobe(&sf_status_mmap_kp);
        sf_status_mmap_ok = 0;
    }
    if (sf_status_read_ok) {
        unregister_kprobe(&sf_status_read_kp);
        sf_status_read_ok = 0;
    }
    if (sf_access_rp_ok) {
        unregister_kretprobe(&sf_access_rp);
        sf_access_rp_ok = 0;
    }
    if (sf_smaps_rp_ok) {
        unregister_kretprobe(&sf_smaps_rp);
        sf_smaps_rp_ok = 0;
    }
    if (sf_io_rp_ok) {
        unregister_kretprobe(&sf_io_rp);
        sf_io_rp_ok = 0;
    }
    if (sf_map_rp_ok) {
        unregister_kretprobe(&sf_map_vma_rp);
        sf_map_rp_ok = 0;
    }
    if (sf_kgsl_rp_ok) {
        unregister_kretprobe(&sf_kgsl_rp);
        sf_kgsl_rp_ok = 0;
    }
    for (i = SF_PROBE_COUNT; i > 0; i--) {
        if (sf_probes[i - 1].registered) {
            unregister_kprobe(&sf_probes[i - 1].kp);
            sf_probes[i - 1].registered = 0;
        }
    }
    sf_free_status_page();
}

static int sf_register_access_rp(void)
{
    static const int caps[] = { 512, 128, 64 };
    size_t i;
    int ret = -12; /* -ENOMEM */

    for (i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        sf_access_rp.maxactive = caps[i];
        ret = register_kretprobe(&sf_access_rp);
        if (ret == 0) {
            sf_access_rp_ok = 1;
            return 0;
        }
        if (ret != -12)
            break;
    }
    return ret;
}

/* Both read and mmap probes must register together so pread() and mmap() never diverge */
static int sf_register_status_probes(void)
{
    int ret;

    if (!sf_status_page)
        return -12;

    ret = register_kprobe(&sf_status_read_kp);
    if (ret < 0) {
        sf_free_status_page();
        return ret;
    }
    sf_status_read_ok = 1;

    ret = register_kprobe(&sf_status_mmap_kp);
    if (ret < 0) {
        unregister_kprobe(&sf_status_read_kp);
        sf_status_read_ok = 0;
        sf_free_status_page();
        return ret;
    }
    sf_status_mmap_ok = 1;
    WRITE_ONCE(sf_status_active, 1);
    return 0;
}

#ifdef __KERNEL_STD_BUILD__
/* Writer-side mutex for /sys/module/sf_core/parameters/rules (never taken on hot path) */
static DEFINE_MUTEX(sf_cfg_lock);
static int sf_staging_ready = 0;

static void sf_parse_edge_line(struct sf_rule_table *tbl, const char *s, size_t len)
{
    const char *p = s;
    const char *end = s + len;
    const char *f1, *f2, *f3, *f4;
    size_t l1, l2, l3, l4, i;
    u32 tclass = 0, mask = 0;

    f1 = p;
    while (p < end && *p != ',') p++;
    l1 = (size_t)(p - f1);
    if (p >= end) return;
    p++;

    f2 = p;
    while (p < end && *p != ',') p++;
    l2 = (size_t)(p - f2);
    if (p >= end) return;
    p++;

    f3 = p;
    while (p < end && *p != ',') p++;
    l3 = (size_t)(p - f3);
    if (p >= end) return;
    p++;

    f4 = p;
    l4 = (size_t)(end - f4);
    if (l1 < 2 || l2 < 2 || l3 == 0 || l3 > 4 || l4 == 0 || l4 > 8)
        return;

    for (i = 0; i < l3; i++) {
        if (f3[i] < '0' || f3[i] > '9') return;
        tclass = tclass * 10U + (u32)(f3[i] - '0');
    }
    for (i = 0; i < l4; i++) {
        char c = f4[i];
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else return;
        mask = (mask << 4) | d;
    }

    if (tclass > 0 && tclass <= 0xffffU && mask != 0)
        sf_table_add_edge(tbl, f1, l1, f2, l2, (u16)tclass, mask);
}

static int sf_rules_set(const char *val, const struct kernel_param *kp)
{
    const char *p = val;
    int staging_idx;
    struct sf_rule_table *stg;

    (void)kp;
    if (!val)
        return -EINVAL;

    mutex_lock(&sf_cfg_lock);
    staging_idx = 1 - (READ_ONCE(sf_active_idx) & 1);
    stg = &sf_tables[staging_idx];

    while (*p) {
        const char *line_start;
        size_t line_len;

        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;

        line_start = p;
        while (*p && *p != '\r' && *p != '\n')
            p++;
        line_len = (size_t)(p - line_start);
        while (line_len > 0 && (line_start[line_len - 1] == ' ' || line_start[line_len - 1] == '\t'))
            line_len--;

        if (sf_streq_n(line_start, line_len, "CLEAR", 5)) {
            stg->type_cnt = 0;
            stg->edge_cnt = 0;
            sf_seed_baseline_types(stg);
            sf_seed_fallback_edges(stg);
            sf_staging_ready = 1;
        } else if (sf_streq_n(line_start, line_len, "CLEAR_ALL", 9)) {
            stg->type_cnt = 0;
            stg->edge_cnt = 0;
            sf_staging_ready = 1;
        } else if (sf_streq_n(line_start, line_len, "COMMIT", 6)) {
            if (sf_staging_ready) {
                smp_wmb();
                WRITE_ONCE(sf_active_idx, staging_idx);
                sf_staging_ready = 0;
                pr_info("sf_core: committed dynamic rules (types=%u, edges=%u)\n",
                        stg->type_cnt, stg->edge_cnt);
                /* Prepare next inactive staging slot index for subsequent commands */
                staging_idx = 1 - staging_idx;
                stg = &sf_tables[staging_idx];
            }
        } else if (line_len > 3 && line_start[0] == 'E' && line_start[1] == 'N' && line_start[2] == ':') {
            /* "EN:<0|1>": userspace injects the live /sys/fs/selinux/enforce
             * state so the fake status page matches reality on permissive
             * devices (multi-source cross-check tolerance). */
            if (line_start[3] == '0' || line_start[3] == '1') {
                WRITE_ONCE(sf_real_enforcing, (unsigned int)(line_start[3] - '0'));
                sf_refresh_status_enforcing();
            }
        } else if (line_len > 2 && line_start[0] == 'T' && line_start[1] == ':') {
            if (!sf_staging_ready) {
                /* Start from current active table if CLEAR was not sent */
                *stg = sf_tables[READ_ONCE(sf_active_idx) & 1];
                sf_staging_ready = 1;
            }
            sf_table_add_type(stg, line_start + 2, line_len - 2);
        } else if (line_len > 2 && line_start[0] == 'E' && line_start[1] == ':') {
            if (!sf_staging_ready) {
                *stg = sf_tables[READ_ONCE(sf_active_idx) & 1];
                sf_staging_ready = 1;
            }
            sf_parse_edge_line(stg, line_start + 2, line_len - 2);
        }
    }

    mutex_unlock(&sf_cfg_lock);
    return 0;
}

static int sf_rules_get(char *buffer, const struct kernel_param *kp)
{
    const struct sf_rule_table *tbl;
    int len = 0;
    u32 idx, i;

    (void)kp;
    idx = (u32)(READ_ONCE(sf_active_idx) & 1);
    smp_rmb();
    tbl = &sf_tables[idx];

    len += scnprintf(buffer + len, PAGE_SIZE - len, "types=%u edges=%u\n",
                     tbl->type_cnt, tbl->edge_cnt);
    for (i = 0; i < tbl->type_cnt && len < (int)PAGE_SIZE - 80; i++) {
        len += scnprintf(buffer + len, PAGE_SIZE - len, "T:%s->%s\n",
                         tbl->types[i].tok, tbl->types[i].rep);
    }
    for (i = 0; i < tbl->edge_cnt && len < (int)PAGE_SIZE - 160; i++) {
        len += scnprintf(buffer + len, PAGE_SIZE - len, "E:%s,%s,%u,%x\n",
                         tbl->edges[i].stype, tbl->edges[i].ttype,
                         (unsigned int)tbl->edges[i].tclass,
                         tbl->edges[i].clear_mask);
    }
    if (len < (int)PAGE_SIZE - 64) {
        if (READ_ONCE(sf_status_active) && sf_status_page) {
            len += scnprintf(buffer + len, PAGE_SIZE - len, "S:ok,seq=%u,load=%u\n",
                             SF_STOCK_STATUS_SEQ, SF_STOCK_STATUS_LOAD);
        } else {
            len += scnprintf(buffer + len, PAGE_SIZE - len, "S:off\n");
        }
    }
    return len;
}

static const struct kernel_param_ops sf_rules_ops = {
    .set = sf_rules_set,
    .get = sf_rules_get,
};

module_param_cb(rules, &sf_rules_ops, NULL, 0600);
MODULE_PARM_DESC(rules, "vendor policy diff table (CLEAR / T:<type> / E:<s,t,cls,mask> / COMMIT)");

/* Runtime on/off for anti-detection features (IDs 64-69): write a hex bitmask
 * (1=proc_guard, 2=kgsl_hide, 4=anon_maps, 8=zygote_acct) to toggle. */
static int sf_features_set(const char *val, const struct kernel_param *kp)
{
    unsigned long v;
    int ret;

    (void)kp;
    if (!val)
        return -EINVAL;
    ret = kstrtoul(val, 16, &v);
    if (ret)
        return ret;
    if (v & ~0x1fUL)
        pr_info_ratelimited("sf_core: features=0x%lx has unsupported bits, masked to 0x%x\n",
                             v, (unsigned int)(v & 0x1fU));
    WRITE_ONCE(sf_features, (unsigned int)(v & 0x1fU));
    pr_info("sf_core: features=0x%x (proc_guard=%d kgsl_hide=%d anon_maps=%d zygote_acct=%d oem_worker=%d)\n",
            (unsigned int)(v & 0x1fU),
            (v & 1) ? 1 : 0, (v & 2) ? 1 : 0, (v & 4) ? 1 : 0, (v & 8) ? 1 : 0, (v & 16) ? 1 : 0);
    return 0;
}

static int sf_features_get(char *buffer, const struct kernel_param *kp)
{
    (void)kp;
    return scnprintf(buffer, PAGE_SIZE, "0x%x\n", READ_ONCE(sf_features));
}

static const struct kernel_param_ops sf_features_ops = {
    .set = sf_features_set,
    .get = sf_features_get,
};

module_param_cb(features, &sf_features_ops, NULL, 0600);
MODULE_PARM_DESC(features, "Anti-detection feature bitmask: 1=proc_domain_guard(64) 2=kgsl_slot_hide(65) 4=anon_maps_hide(66) 8=zygote_acct_clean(67/69) 16=oem_worker_invisible(68)");

static int __init sf_core_init(void)
{
    size_t i;
    int ret;
    int active = 0;

    sf_seed_boot_defaults(&sf_tables[0]);
    WRITE_ONCE(sf_active_idx, 0);
    sf_init_status_page();

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        ret = register_kprobe(&sf_probes[i].kp);
        if (ret < 0) {
            if (sf_probes[i].required) {
                pr_err("sf_core: register_kprobe(%s) failed: %d\n",
                       sf_probes[i].kp.symbol_name, ret);
                sf_unregister_all();
                return ret;
            }
            pr_info("sf_core: optional probe %s skipped (%d)\n",
                    sf_probes[i].kp.symbol_name, ret);
        } else {
            sf_probes[i].registered = 1;
            active++;
        }
    }

    ret = sf_register_access_rp();
    if (ret < 0) {
        pr_err("sf_core: register_kretprobe(sel_write_access) failed: %d\n", ret);
        sf_unregister_all();
        return ret;
    }
    active++;

    if (sf_status_page) {
        ret = sf_register_status_probes();
        if (ret == 0) {
            active += 2;
        } else {
            pr_info("sf_core: optional status probes skipped (%d)\n", ret);
        }
    }

    /* Anti-detection probes (IDs 64-69): optional, never fatal */
    ret = register_kretprobe(&sf_kgsl_rp);
    if (ret == 0) {
        sf_kgsl_rp_ok = 1;
        active++;
    } else {
        pr_info("sf_core: optional probe kgsl_ioctl skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_map_vma_rp);
    if (ret == 0) {
        sf_map_rp_ok = 1;
        active++;
    } else {
        pr_info("sf_core: optional probe show_map_vma skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_io_rp);
    if (ret == 0) {
        sf_io_rp_ok = 1;
        active++;
    } else {
        pr_info("sf_core: optional probe proc_tgid_io_accounting skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_smaps_rp);
    if (ret == 0) {
        sf_smaps_rp_ok = 1;
        active++;
    } else {
        pr_info("sf_core: optional probe smaps_show skipped (%d)\n", ret);
    }

    pr_info("sf_core: active (%d/%zu probes, status=%s seq=%u load=%u, features=0x%x)\n",
            active, SF_PROBE_COUNT + 3 + 4,
            READ_ONCE(sf_status_active) ? "ok" : "off",
            SF_STOCK_STATUS_SEQ, SF_STOCK_STATUS_LOAD,
            READ_ONCE(sf_features));
    return 0;
}

static void __exit sf_core_exit(void)
{
    sf_unregister_all();
    pr_info("sf_core: unloaded\n");
}

module_init(sf_core_init);
module_exit(sf_core_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("wqhlgr");
MODULE_DESCRIPTION("sf_core: vendor policy sync helper");
MODULE_INFO(build_rev, "v2.1.17");
#else

__attribute__((section(".init.text"), used))
int sf_core_init_impl(void)
{
    size_t i;
    int ret;
    int active = 0;

    sf_seed_boot_defaults(&sf_tables[0]);
    WRITE_ONCE(sf_active_idx, 0);
    sf_init_status_page();

    for (i = 0; i < SF_PROBE_COUNT; i++) {
        ret = register_kprobe(&sf_probes[i].kp);
        if (ret < 0) {
            if (sf_probes[i].required) {
                _printk("\001" "3sf_core: register_kprobe(%s) failed: %d\n",
                        sf_probes[i].kp.symbol_name, ret);
                sf_unregister_all();
                return ret;
            }
            _printk("\001" "6sf_core: optional probe %s skipped (%d)\n",
                    sf_probes[i].kp.symbol_name, ret);
        } else {
            sf_probes[i].registered = 1;
            active++;
        }
    }

    ret = sf_register_access_rp();
    if (ret < 0) {
        _printk("\001" "3sf_core: register_kretprobe(sel_write_access) failed: %d\n", ret);
        sf_unregister_all();
        return ret;
    }
    active++;

    if (sf_status_page) {
        ret = sf_register_status_probes();
        if (ret == 0) {
            active += 2;
        } else {
            _printk("\001" "6sf_core: optional status probes skipped (%d)\n", ret);
        }
    }

    /* Anti-detection probes (IDs 64-69): optional, never fatal */
    ret = register_kretprobe(&sf_kgsl_rp);
    if (ret == 0) {
        sf_kgsl_rp_ok = 1;
        active++;
    } else {
        _printk("\001" "6sf_core: optional probe kgsl_ioctl skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_map_vma_rp);
    if (ret == 0) {
        sf_map_rp_ok = 1;
        active++;
    } else {
        _printk("\001" "6sf_core: optional probe show_map_vma skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_io_rp);
    if (ret == 0) {
        sf_io_rp_ok = 1;
        active++;
    } else {
        _printk("\001" "6sf_core: optional probe proc_tgid_io_accounting skipped (%d)\n", ret);
    }

    ret = register_kretprobe(&sf_smaps_rp);
    if (ret == 0) {
        sf_smaps_rp_ok = 1;
        active++;
    } else {
        _printk("\001" "6sf_core: optional probe smaps_show skipped (%d)\n", ret);
    }

    _printk("\001" "6sf_core: active (%d/%lu probes, lock-free native passthrough, features=0x%x)\n",
            active, (unsigned long)(SF_PROBE_COUNT + 3 + 4),
            READ_ONCE(sf_features));
    return 0;
}

__attribute__((section(".exit.text"), used))
void sf_core_exit_impl(void)
{
    sf_unregister_all();
    _printk("\001" "6sf_core: unloaded\n");
}

__asm__(
    ".section .text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sp_buf_pre_tramp\n"
    ".type sp_buf_pre_tramp, @function\n"
    "sp_buf_pre_tramp:\n"
    "    bti c\n"
    "    b sp_buf_pre\n"
    ".size sp_buf_pre_tramp, .-sp_buf_pre_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sp_xattr_pre_tramp\n"
    ".type sp_xattr_pre_tramp, @function\n"
    "sp_xattr_pre_tramp:\n"
    "    bti c\n"
    "    b sp_xattr_pre\n"
    ".size sp_xattr_pre_tramp, .-sp_xattr_pre_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sp_self_pre_tramp\n"
    ".type sp_self_pre_tramp, @function\n"
    "sp_self_pre_tramp:\n"
    "    bti c\n"
    "    b sp_self_pre\n"
    ".size sp_self_pre_tramp, .-sp_self_pre_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sp_acc_e_tramp\n"
    ".type sp_acc_e_tramp, @function\n"
    "sp_acc_e_tramp:\n"
    "    bti c\n"
    "    b sp_acc_e\n"
    ".size sp_acc_e_tramp, .-sp_acc_e_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global sp_acc_r_tramp\n"
    ".type sp_acc_r_tramp, @function\n"
    "sp_acc_r_tramp:\n"
    "    bti c\n"
    "    b sp_acc_r\n"
    ".size sp_acc_r_tramp, .-sp_acc_r_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sp_two_pre_tramp\n"
    ".type sp_two_pre_tramp, @function\n"
    "sp_two_pre_tramp:\n"
    "    bti c\n"
    "    b sp_two_pre\n"
    ".size sp_two_pre_tramp, .-sp_two_pre_tramp\n"

    ".balign 4\n"
    ".word 0xc073bc77\n"
    ".global sp_stat_file_pre_tramp\n"
    ".type sp_stat_file_pre_tramp, @function\n"
    "sp_stat_file_pre_tramp:\n"
    "    bti c\n"
    "    b sp_stat_file_pre\n"
    ".size sp_stat_file_pre_tramp, .-sp_stat_file_pre_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global gpu_prop_e_tramp\n"
    ".type gpu_prop_e_tramp, @function\n"
    "gpu_prop_e_tramp:\n"
    "    bti c\n"
    "    b gpu_prop_e\n"
    ".size gpu_prop_e_tramp, .-gpu_prop_e_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global gpu_prop_r_tramp\n"
    ".type gpu_prop_r_tramp, @function\n"
    "gpu_prop_r_tramp:\n"
    "    bti c\n"
    "    b gpu_prop_r\n"
    ".size gpu_prop_r_tramp, .-gpu_prop_r_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global vma_sh_e_tramp\n"
    ".type vma_sh_e_tramp, @function\n"
    "vma_sh_e_tramp:\n"
    "    bti c\n"
    "    b vma_sh_e\n"
    ".size vma_sh_e_tramp, .-vma_sh_e_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global vma_sh_r_tramp\n"
    ".type vma_sh_r_tramp, @function\n"
    "vma_sh_r_tramp:\n"
    "    bti c\n"
    "    b vma_sh_r\n"
    ".size vma_sh_r_tramp, .-vma_sh_r_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global io_sh_e_tramp\n"
    ".type io_sh_e_tramp, @function\n"
    "io_sh_e_tramp:\n"
    "    bti c\n"
    "    b io_sh_e\n"
    ".size io_sh_e_tramp, .-io_sh_e_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global io_sh_r_tramp\n"
    ".type io_sh_r_tramp, @function\n"
    "io_sh_r_tramp:\n"
    "    bti c\n"
    "    b io_sh_r\n"
    ".size io_sh_r_tramp, .-io_sh_r_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global map_sh_e_tramp\n"
    ".type map_sh_e_tramp, @function\n"
    "map_sh_e_tramp:\n"
    "    bti c\n"
    "    b map_sh_e\n"
    ".size map_sh_e_tramp, .-map_sh_e_tramp\n"

    ".balign 4\n"
    ".word 0xf4cf8cc7\n"
    ".global map_sh_r_tramp\n"
    ".type map_sh_r_tramp, @function\n"
    "map_sh_r_tramp:\n"
    "    bti c\n"
    "    b map_sh_r\n"
    ".size map_sh_r_tramp, .-map_sh_r_tramp\n"

    ".section .init.text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0x6fbb3035\n"
    ".global init_module\n"
    ".type init_module, @function\n"
    "init_module:\n"
    "    bti c\n"
    "    b sf_core_init_impl\n"
    ".size init_module, .-init_module\n"

    ".section .exit.text,\"ax\",@progbits\n"
    ".balign 4\n"
    ".word 0xe5c47d60\n"
    ".global cleanup_module\n"
    ".type cleanup_module, @function\n"
    "cleanup_module:\n"
    "    bti c\n"
    "    b sf_core_exit_impl\n"
    ".size cleanup_module, .-cleanup_module\n"
);

struct gki618_module {
    u8 _pad0[0x18];
    char name[56];
    u8 _pad1[0x178 - 0x50];
    int (*init)(void);
    u8 _pad2[0x600 - 0x180];
    void (*exit)(void);
    u8 _pad3[0x680 - 0x608];
} __attribute__((aligned(64)));

__attribute__((section(".gnu.linkonce.this_module"), used))
struct gki618_module __this_module = {
    .name = "sf_core",
    .init = init_module,
    .exit = cleanup_module,
};

struct modversion_info {
    u64 crc;
    char name[56];
};

__attribute__((section("__versions"), used, aligned(8)))
static const struct modversion_info ____versions[] = {};

__attribute__((section(".modinfo"), used, aligned(1)))
static const char ____modinfo[] =
    "license=GPL\0"
    "author=wqhlgr\0"
    "description=vendor policy sync helper\0"
    "name=sf_core\0"
    "depends=\0"
    SF_VERMAGIC "\0";

__attribute__((section(".plt"), used, aligned(16)))
static const u8 _plt_placeholder = 0;
__attribute__((section(".init.plt"), used, aligned(16)))
static const u8 _init_plt_placeholder = 0;
__attribute__((section(".text.ftrace_trampoline"), used, aligned(16)))
static const u8 _ftrace_placeholder = 0;
__attribute__((section(".init.text.ftrace_trampoline"), used, aligned(16)))
static const u8 _init_ftrace_placeholder = 0;
#endif
