/* Laplace: what a node's disk holds when its power fails. See include/vdisk.h. */

#include <stddef.h>
#include "vdisk.h"

void* kmalloc(size_t size);
void  kfree(void* p);

#define PAGE   4096u
#define SECTOR 512u
enum { VD_CREATE = 1, VD_LINK, VD_UNLINK, VD_RENAME };

static void copy(void* d, const void* s, uint64_t n) {
    for (uint64_t i = 0; i < n; i++) ((uint8_t*)d)[i] = ((const uint8_t*)s)[i];
}

static uint32_t length(const char* s) { uint32_t n = 0; while (s[n]) n++; return n; }

/* Room for one more element. */
static bool grow(void** a, uint32_t n, uint32_t* cap, uint32_t size) {
    if (n < *cap) return true;
    uint32_t c = *cap ? *cap * 2 : 16;
    void* b = kmalloc((size_t)c * size);
    if (!b) return false;
    if (*a) {
        copy(b, *a, (uint64_t)n * size);
        kfree(*a);
    }
    *a = b;
    *cap = c;
    return true;
}

static uint32_t shadow_of(const vdisk_t* v, uint32_t live) {
    if (!live) return 0;
    for (uint32_t i = 0; i < v->nmap; i++) if (v->map[i].live == live) return v->map[i].shadow;
    return 0;
}

bool vdisk_knows(const vdisk_t* v, uint32_t ino) { return shadow_of(v, ino) != 0; }

/* Both inodes stay, unlinked or not, while the pair is known. */
static int add_map(vdisk_t* v, uint32_t live, uint32_t shadow) {
    if (!grow((void**)&v->map, v->nmap, &v->cmap, sizeof(vdisk_map_t))) return -MEMFS_ENOMEM;
    memfs_open_ref(v->fs, live, 1);
    memfs_open_ref(v->fs, shadow, 1);
    v->map[v->nmap++] = (vdisk_map_t){ live, shadow };
    return 0;
}

static void drop_map(vdisk_t* v, uint32_t i) {
    vdisk_map_t m = v->map[i];
    for (v->nmap--; i < v->nmap; i++) v->map[i] = v->map[i + 1];
    memfs_open_ref(v->fs, m.live, -1);
    memfs_open_ref(v->fs, m.shadow, -1);
}

bool vdisk_has(const vdisk_t* v, uint32_t dir) {
    for (uint32_t i = 0; i < 4096 && dir < v->fs->ninodes && v->fs->inodes[dir].used; i++) {
        if (dir == v->live) return true;
        if (dir == MEMFS_ROOT || v->fs->inodes[dir].type != MEMFS_DIR) return false;
        dir = v->fs->inodes[dir].parent;
    }
    return false;
}

static int copy_data(memfs_t* fs, uint32_t from, uint32_t to) {
    uint8_t buf[SECTOR], old[SECTOR];
    memfs_stat_t st, dt;
    int rc = memfs_stat(fs, from, &st);
    if (rc < 0 || (rc = memfs_stat(fs, to, &dt)) < 0) return rc;
    if (dt.size > st.size && (rc = memfs_truncate(fs, to, st.size)) < 0) return rc;
    for (uint64_t off = 0; off < st.size; off += SECTOR) {
        int64_t n = memfs_read(fs, from, off, buf, SECTOR), m = memfs_read(fs, to, off, old, SECTOR);
        if (n < 0) return (int)n;
        bool same = m == n;
        for (int64_t i = 0; same && i < n; i++) same = buf[i] == old[i];
        if (!same && (m = memfs_write(fs, to, off, buf, (uint64_t)n)) < 0) return (int)m;
    }
    return 0;
}

/* A copy of `from`'s entries in the empty directory `to`; with `v`, each pair
 * is remembered (from: the shadow side when `swap`). */
static int clone_tree(vdisk_t* v, uint32_t from, uint32_t to, bool swap, int depth) {
    memfs_t* fs = v->fs;
    if (depth > 64) return -MEMFS_ELOOP;
    for (uint32_t i = 0; i < fs->inodes[from].nents; i++) {
        uint32_t src = fs->inodes[from].ents[i].ino, dst = 0;
        const char* name = fs->inodes[from].ents[i].name;
        uint16_t type = fs->inodes[src].type;
        for (uint32_t k = 0; k < v->nmap && !dst; k++) {       /* another name of a file already copied */
            if ((swap ? v->map[k].shadow : v->map[k].live) == src) dst = swap ? v->map[k].live : v->map[k].shadow;
        }
        int rc;
        if (dst) {
            if ((rc = memfs_link_ino(fs, to, name, dst)) < 0) return rc;
            continue;
        }
        char target[MEMFS_PATH_MAX];
        target[0] = 0;
        if (type == MEMFS_LNK && (rc = memfs_readlink(fs, src, target, sizeof(target) - 1)) >= 0) target[rc] = 0;
        rc = memfs_create(fs, to, name, type, fs->inodes[src].mode, type == MEMFS_LNK ? target : 0, &dst);
        if (rc < 0) return rc;
        if ((rc = swap ? add_map(v, dst, src) : add_map(v, src, dst)) < 0) return rc;
        if (type == MEMFS_DIR && (rc = clone_tree(v, src, dst, swap, depth + 1)) < 0) return rc;
        if (type == MEMFS_REG && (rc = copy_data(fs, src, dst)) < 0) return rc;
    }
    return 0;
}

int vdisk_init(vdisk_t* v, memfs_t* fs, uint32_t live, uint32_t shadow) {
    *v = (vdisk_t){ .fs = fs, .live = live, .shadow = shadow };
    int rc = add_map(v, live, shadow);
    return rc < 0 ? rc : clone_tree(v, live, shadow, false, 0);
}

static void free_op(vdisk_op_t* o) {
    kfree(o->name);
    if (o->name2) kfree(o->name2);
}

void vdisk_free(vdisk_t* v) {
    for (uint32_t i = 0; i < v->nlog; i++) free_op(&v->log[i]);
    if (v->log) kfree(v->log);
    if (v->map) kfree(v->map);
    *v = (vdisk_t){ 0 };
}

/* ---- The log of names ---- */

static char* dup_name(const char* s) {
    uint32_t n = length(s);
    char* d = (char*)kmalloc(n + 1);
    if (d) copy(d, s, n + 1);
    return d;
}

static int note(vdisk_t* v, uint8_t op, uint32_t dir, const char* name, uint32_t dir2, const char* name2, uint32_t ino) {
    if (!grow((void**)&v->log, v->nlog, &v->clog, sizeof(vdisk_op_t))) return -MEMFS_ENOMEM;
    vdisk_op_t o = { op, dir, dir2, ino, dup_name(name), name2 ? dup_name(name2) : 0 };
    if (!o.name || (name2 && !o.name2)) return -MEMFS_ENOMEM;
    v->log[v->nlog++] = o;
    return 0;
}

int vdisk_created(vdisk_t* v, uint32_t dir, const char* name, uint32_t ino) {
    if (!vdisk_has(v, dir)) return 0;
    uint16_t type = v->fs->inodes[ino].type;
    uint32_t s = 0;
    int rc;
    if (type == MEMFS_REG) {
        if ((rc = memfs_create_unnamed(v->fs, v->fs->inodes[ino].mode, "", &s)) < 0) return rc;
    } else {
        /* Directories and symlinks get their shadow's place when the log is
         * put on the disk; until then it has another name. */
        static const char hex[] = "0123456789abcdef";
        char tmp[16] = "\x01";
        uint32_t k = 1;
        for (int b = 28; b >= 0; b -= 4) tmp[k++] = hex[(ino >> b) & 15];
        tmp[k] = 0;
        char target[MEMFS_PATH_MAX];
        target[0] = 0;
        if (type == MEMFS_LNK && (rc = memfs_readlink(v->fs, ino, target, sizeof(target) - 1)) >= 0) target[rc] = 0;
        rc = memfs_create(v->fs, v->shadow, tmp, type, v->fs->inodes[ino].mode, type == MEMFS_LNK ? target : 0, &s);
        if (rc < 0) return rc;
    }
    if ((rc = add_map(v, ino, s)) < 0) return rc;
    return note(v, VD_CREATE, dir, name, 0, 0, ino);
}

int vdisk_linked(vdisk_t* v, uint32_t dir, const char* name, uint32_t ino) {
    return vdisk_has(v, dir) ? note(v, VD_LINK, dir, name, 0, 0, ino) : 0;
}

int vdisk_unlinked(vdisk_t* v, uint32_t dir, const char* name) {
    return vdisk_has(v, dir) ? note(v, VD_UNLINK, dir, name, 0, 0, 0) : 0;
}

int vdisk_renamed(vdisk_t* v, uint32_t dir, const char* name, uint32_t dir2, const char* name2) {
    return vdisk_has(v, dir) ? note(v, VD_RENAME, dir, name, dir2, name2, 0) : 0;
}

static uint32_t entry(memfs_t* fs, uint32_t dir, const char* name) {
    memfs_inode_t* d = &fs->inodes[dir];
    for (uint32_t i = 0; i < d->nents; i++) {
        uint32_t k = 0;
        while (name[k] && k < d->ents[i].len && d->ents[i].name[k] == name[k]) k++;
        if (!name[k] && k == d->ents[i].len) return d->ents[i].ino;
    }
    return 0;
}

static int put_op(vdisk_t* v, const vdisk_op_t* o) {
    memfs_t* fs = v->fs;
    uint32_t dir = shadow_of(v, o->dir), ino = shadow_of(v, o->ino);
    if (!dir) return -MEMFS_EIO;
    switch (o->op) {
    case VD_CREATE:
        if (ino && fs->inodes[ino].type != MEMFS_REG) {
            memfs_inode_t* r = &fs->inodes[v->shadow];
            for (uint32_t i = 0; i < r->nents; i++) {
                if (r->ents[i].ino != ino) continue;
                char tmp[16];
                copy(tmp, r->ents[i].name, r->ents[i].len + 1u);
                return memfs_rename_at(fs, v->shadow, tmp, dir, o->name);
            }
            return -MEMFS_EIO;
        }
        /* fall through */
    case VD_LINK: return ino ? memfs_link_ino(fs, dir, o->name, ino) : -MEMFS_EIO;
    case VD_UNLINK: {
        uint32_t e = entry(fs, dir, o->name);
        return e ? memfs_unlink(fs, dir, o->name, fs->inodes[e].type == MEMFS_DIR) : -MEMFS_EIO;
    }
    default: {
        uint32_t dir2 = shadow_of(v, o->dir2);
        return dir2 ? memfs_rename_at(fs, dir, o->name, dir2, o->name2) : -MEMFS_EIO;
    }
    }
}

/* The first `n` operations reach the disk. */
static int put_log(vdisk_t* v, uint32_t n) {
    int rc = 0;
    for (uint32_t i = 0; i < n; i++) {
        int r = put_op(v, &v->log[i]);
        if (r < 0 && !rc) rc = r;
        free_op(&v->log[i]);
    }
    for (uint32_t i = n; i < v->nlog; i++) v->log[i - n] = v->log[i];
    v->nlog -= n;
    if (v->nlog) return rc;
    /* Files without a name on either side, that nobody has open. */
    for (uint32_t i = 1; i < v->nmap;) {
        const memfs_inode_t* l = &v->fs->inodes[v->map[i].live];
        if (l->nlink == 0 && l->opens == 1) drop_map(v, i);
        else i++;
    }
    return rc;
}

int vdisk_fsync(vdisk_t* v, uint32_t ino) {
    uint32_t s = shadow_of(v, ino);
    if (!s) return 0;
    if (v->fs->inodes[ino].type == MEMFS_DIR) return put_log(v, v->nlog);
    return copy_data(v->fs, ino, s);
}

int vdisk_sync(vdisk_t* v) {
    int rc = 0;
    for (uint32_t i = 0; i < v->nmap; i++) {
        if (v->fs->inodes[v->map[i].live].type != MEMFS_REG) continue;
        int r = copy_data(v->fs, v->map[i].live, v->map[i].shadow);
        if (r < 0) rc = r;
    }
    int r = put_log(v, v->nlog);
    return rc < 0 ? rc : r;
}

/* ---- A power cut ---- */

static uint64_t mix(uint64_t z) {
    z += 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static uint32_t read_page(memfs_t* fs, uint32_t ino, uint64_t off, uint8_t* b) {
    for (uint32_t i = 0; i < PAGE; i++) b[i] = 0;
    int64_t n = memfs_read(fs, ino, off, b, PAGE);
    return n < 0 ? 0 : (uint32_t)n;
}

static int cut_file(vdisk_t* v, uint32_t live, uint32_t shadow, uint64_t seed, vdisk_cut_t* w) {
    static uint8_t now[PAGE], old[PAGE];
    memfs_t* fs = v->fs;
    uint64_t was = fs->inodes[shadow].size, is = fs->inodes[live].size, size = was;
    if (is != was && (mix(seed) & 1)) size = is;
    w->sizes_lost += size != is;
    int rc = 0;
    if (size != was && (rc = memfs_truncate(fs, shadow, size)) < 0) return rc;
    for (uint64_t off = 0; off < size; off += PAGE) {
        if (off >= is) break;                                 /* the file shrank; the old size was kept */
        read_page(fs, live, off, now);
        read_page(fs, shadow, off, old);
        bool same = true;
        uint32_t n = size - off < PAGE ? (uint32_t)(size - off) : PAGE;
        for (uint32_t i = 0; same && i < n; i++) same = now[i] == old[i];
        if (same) continue;
        w->pages++;
        uint64_t r = mix(seed ^ mix(off + 1));
        uint32_t keep = n;
        if (r % 8 < 4) {
            w->pages_lost++;
            continue;
        }
        if (r % 8 == 7) {
            keep = (uint32_t)((r >> 8) % (PAGE / SECTOR)) * SECTOR;
            if (keep >= n) keep = n;
            else w->pages_torn++;
        }
        int64_t k = memfs_write(fs, shadow, off, now, keep);
        if (k < 0) return (int)k;
    }
    return 0;
}

static void remove_tree(memfs_t* fs, uint32_t dir) {
    while (fs->inodes[dir].nents) {
        memfs_dirent_t* e = &fs->inodes[dir].ents[fs->inodes[dir].nents - 1];
        char name[MEMFS_NAME_MAX + 1];
        copy(name, e->name, e->len + 1u);
        bool is_dir = fs->inodes[e->ino].type == MEMFS_DIR;
        if (is_dir) remove_tree(fs, e->ino);
        if (memfs_unlink(fs, dir, name, is_dir) < 0) return;
    }
}

int vdisk_power_cut(vdisk_t* v, uint64_t seed, vdisk_cut_t* w) {
    *w = (vdisk_cut_t){ 0 };
    w->names = v->nlog;
    uint32_t keep = (uint32_t)(mix(seed) % (v->nlog + 1u));
    w->names_lost = v->nlog - keep;
    int rc = put_log(v, keep), r;
    for (uint32_t i = 0; i < v->nlog; i++) free_op(&v->log[i]);
    v->nlog = 0;
    for (uint32_t i = 1; i < v->nmap; i++) {
        uint32_t s = v->map[i].shadow;
        if (v->fs->inodes[s].type != MEMFS_REG || !v->fs->inodes[s].nlink) continue;
        if ((r = cut_file(v, v->map[i].live, s, mix(seed + i), w)) < 0) rc = r;
    }
    /* Directories and symlinks that never got their name. */
    memfs_inode_t* root = &v->fs->inodes[v->shadow];
    for (uint32_t i = 0; i < root->nents;) {
        if (root->ents[i].name[0] != 1) { i++; continue; }
        char tmp[16];
        copy(tmp, root->ents[i].name, root->ents[i].len + 1u);
        uint32_t ino = root->ents[i].ino;
        bool is_dir = v->fs->inodes[ino].type == MEMFS_DIR;
        if (is_dir) remove_tree(v->fs, ino);
        if (memfs_unlink(v->fs, v->shadow, tmp, is_dir) < 0) break;
        root = &v->fs->inodes[v->shadow];
    }
    remove_tree(v->fs, v->live);
    while (v->nmap > 1) drop_map(v, v->nmap - 1);
    r = clone_tree(v, v->shadow, v->live, true, 0);
    return rc < 0 ? rc : r;
}

/* ---- Keyframes ---- */

static void put_name(ksf_writer_t* w, const char* s) {
    uint32_t n = s ? length(s) : 0;
    ksf_put_u32(w, n);
    if (n) ksf_put(w, s, n);
}

static char* get_name(ksf_reader_t* r) {
    uint32_t n = ksf_get_u32(r);
    if (!r->ok || n > MEMFS_NAME_MAX) return 0;
    char* s = (char*)kmalloc(n + 1);
    if (!s) return 0;
    if (n) ksf_get(r, s, n);
    s[n] = 0;
    return s;
}

void vdisk_save(const vdisk_t* v, ksf_writer_t* w) {
    ksf_put_u32(w, v->live);
    ksf_put_u32(w, v->shadow);
    ksf_put_u32(w, v->nmap);
    ksf_put(w, v->map, v->nmap * (uint32_t)sizeof(vdisk_map_t));
    ksf_put_u32(w, v->nlog);
    for (uint32_t i = 0; i < v->nlog; i++) {
        const vdisk_op_t* o = &v->log[i];
        ksf_put_u32(w, o->op);
        ksf_put_u32(w, o->dir);
        ksf_put_u32(w, o->dir2);
        ksf_put_u32(w, o->ino);
        put_name(w, o->name);
        put_name(w, o->name2);
    }
}

/* The inodes' reference counts come back with the filesystem's own section. */
int vdisk_restore(vdisk_t* v, memfs_t* fs, ksf_reader_t* r) {
    vdisk_free(v);
    v->fs = fs;
    v->live = ksf_get_u32(r);
    v->shadow = ksf_get_u32(r);
    uint32_t n = ksf_get_u32(r);
    if (!r->ok || n > 1u << 20) return -MEMFS_EIO;
    for (uint32_t i = 0; i < n && r->ok; i++) {
        if (!grow((void**)&v->map, v->nmap, &v->cmap, sizeof(vdisk_map_t))) return -MEMFS_ENOMEM;
        ksf_get(r, &v->map[v->nmap++], sizeof(vdisk_map_t));
    }
    n = ksf_get_u32(r);
    if (!r->ok || n > 1u << 20) return -MEMFS_EIO;
    for (uint32_t i = 0; i < n && r->ok; i++) {
        if (!grow((void**)&v->log, v->nlog, &v->clog, sizeof(vdisk_op_t))) return -MEMFS_ENOMEM;
        vdisk_op_t o = { 0 };
        o.op = (uint8_t)ksf_get_u32(r);
        o.dir = ksf_get_u32(r);
        o.dir2 = ksf_get_u32(r);
        o.ino = ksf_get_u32(r);
        o.name = get_name(r);
        o.name2 = get_name(r);
        if (!o.name || !o.name2) return -MEMFS_EIO;
        v->log[v->nlog++] = o;
    }
    return r->ok ? 0 : -MEMFS_EIO;
}
