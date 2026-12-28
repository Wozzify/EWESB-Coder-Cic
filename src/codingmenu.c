/* codingmenu: plug-in overlay for the CIC coding stick.
 *
 * Interaction copied from bmw-cic-mmi com/instmenu at
 * 0c9c3b160d7c8b5ddc32083ad2b8d2b08844048f: a layer-manager screen, and the
 * iDrive knob read from HmiMain and muted while the menu is up. Turn the knob
 * to move, press to choose.
 *
 *   codingmenu <run_dir>     show the menu. READ talks only to 127.0.0.1:6801.
 *                            WRITE is offered only after a successful READ,
 *                            and asks once more. Settings opens Dump.
 *                            Dump is an explicit Settings action.
 *                            It copies the same car files CarPlay Extract FS0
 *                            copies: L6Version.txt, hbdata.version, starter.cfg,
 *                            HmiMain*.core, and /dev/fs0 as CICVER/fs0.img.
 *                            Dump does not write coding and does not reboot.
 *                            After a verified choice write this program marks
 *                            /tmp/codingmenu.reboot so the launcher can reboot
 *                            the CIC. If every chosen value is already at the
 *                            target, it does not write and does not reboot. A
 *                            failed write, a failed read-back, or no change does
 *                            not mark the reboot file. The home screen shows
 *                            head-unit firmware from /etc/L6Version.txt,
 *                            software from /mnt/hbdata/.version, and HU from
 *                            starter.cfg VariantName. Those files are read
 *                            as files. This menu does not identify chassis
 *                            or VIN, and it does not search HmiMain memory
 *                            for a build string. Hot load paints Loading...
 *                            once. There is no progress bar. If the HmiMain
 *                            layout cannot be read, the menu still opens
 *                            Settings so Dump can run. READ and WRITE
 *                            stay unavailable until the layout
 *                            is known.
 *   codingmenu restore       give HmiMain the knob back from /tmp/codingmenu.state
 *
 * READ runs the checked diag_read client, and only after READ is pressed.
 * WRITE runs the checked choice write with the confirmed READ block.
 * After READ the menu shows six toggle lines, each with its current
 * aktiv or nicht_aktiv value: REMOTE_HMI, A4A, A4A_REMOTE_APPS,
 * TERMINAL_UI, CONNECTED_DRIVE, and SVS. Press a line to toggle it.
 * WRITE writes those six choices. Confirm rows use " > ". There is no
 * separate SVS menu item. WRITE and the six toggles are the coding path.
 * A later diagnostic read is not used to skip the write. No write tool is
 * started until that write is confirmed. Tools are started with QNX
 * spawn(), not fork(), because this menu already has the knob sampler pthread.
 *
 * C89 for ntosh-gcc-3.3.5. */
#include "codingmenu_core.h"
#include "codingmenu_kw.h"
#include "codingmenu_id.h"
#include "codingmenu_dump.h"
#include "codingmenu_recover.h"
#include "codingmenu_text.h"
#include <devctl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/procfs.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef unsigned gf_sid_t;
typedef unsigned gf_color_t;
typedef struct _gf_dev *gf_dev_t;
typedef struct _gf_display *gf_display_t;
typedef struct _gf_surface *gf_surface_t;
typedef struct _gf_context *gf_context_t;
#pragma pack(1)
typedef struct { unsigned ndisplays, flags; const char *description; unsigned vendor_id, device_id;
                 int index; long reserved[3]; } gf_dev_info_t;
typedef struct { unsigned nlayers, main_layer_index; unsigned short xres, yres; unsigned format;
                 int refresh; long reserved[6]; } gf_display_info_t;
typedef struct { gf_sid_t sid; int w, h; unsigned format, stride; unsigned char *vaddr;
                 unsigned long long paddr; int ncolors; void *colors; unsigned flags;
                 long reserved[6]; } gf_surface_info_t;
#pragma pack()
#define GF_ERR_OK 0
#define GF_DEVICE_INDEX(n) ((const char *)(n))
extern int gf_dev_attach(gf_dev_t *, const char *, gf_dev_info_t *);
extern int gf_display_attach(gf_display_t *, gf_dev_t, unsigned, gf_display_info_t *);
extern int gf_surface_attach_by_sid(gf_surface_t *, gf_dev_t, gf_sid_t);
extern void gf_surface_free(gf_surface_t);
extern gf_surface_info_t *gf_surface_get_info(gf_surface_t, gf_surface_info_t *);
extern int gf_context_create(gf_context_t *);
extern int gf_context_set_surface(gf_context_t, gf_surface_t);
extern gf_color_t gf_context_set_fgcolor(gf_context_t, gf_color_t);
extern int gf_draw_begin(gf_context_t);
extern void gf_draw_end(gf_context_t);
extern int gf_draw_rect(gf_context_t, int, int, int, int);
extern int gf_draw_flush(gf_context_t);
extern int lmgrComponentConnect(void);
extern int lmgrComponentDisconnect(void);
extern int lmgrRegisterDisplayable(int cid, int w, int h, int flags);
extern int lmgrUnregisterDisplayable(int cid);
extern int lmgrGetVfb(int cid, int out[3]);
extern int lmgrUpdateVfb(int cid);
extern int lmgrShowDisplayables(int *cids, int n, int display);

#define USB "/fs/usb0"
#define CICVER USB "/CICVER"
#define FS0_DEV "/dev/fs0"
#define LOGF USB "/CODINGMENU.TXT"
#define STATEF "/tmp/codingmenu.state"
#define READBIN "/tmp/diag_read"
#define WRITEAKTIV "/tmp/diag_write_aktiv"
#define PROBEBIN "/tmp/diag_probe"
#define ROUTEBIN "/tmp/diag_route"
#define REBOOTF "/tmp/codingmenu.reboot"
#define HOST "127.0.0.1"
#define PORT "6801"
#define TIMEOUT "5000"
#define CID 300
#define HMI_CID 256
#define MENU_IDLE_S 180
#define HOLD_S 8
#define POLL_US 20000
#define PRIO 9
#define KNOB_PRIO 11
#define LOG_TURNS 200
#define CHUNK 65536
#define MAX_MAPS 2048
#define MAXB 4

#define C_BG 0x101418
#define C_FG 0xffffff
#define C_DIM 0x8a96a3
#define C_BAR 0x2f8f4e
#define C_BARBG 0x2a3038
#define C_ERR 0xd23c3c

static FILE *g_log;
static volatile sig_atomic_t g_stop;
static char g_run[256];
static unsigned char g_hmi[CM_HMI_LEN];
static int g_have_hmi;
static int g_svs_aktiv;
static int g_choice[CM_NVALS];
static char g_choice_spec[CM_CHOICE_LEN];
static int g_write_choices;
static char g_series;   /* 0 unknown, 'e' diag write route, 'f' file route */
static char g_route_why[32];   /* unknown-series reason; empty when e or f */
static void series_detect(void);
static void route_why_line(char *out, int n);
static int g_layout_known;
static char g_id[CM_ID_N][CM_ID_LEN];
static int g_nid;

static void say(const char *fmt, ...) {
    va_list ap;
    if (!g_log) return;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
}

static unsigned long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int stick_present(void) { return access(USB "/CFW", F_OK) == 0; }

static int flag_get(pthread_mutex_t *mx, const int *f) {
    int v;
    pthread_mutex_lock(mx);
    v = *f;
    pthread_mutex_unlock(mx);
    return v;
}
static void flag_set(pthread_mutex_t *mx, int *f, int v) {
    pthread_mutex_lock(mx);
    *f = v;
    pthread_mutex_unlock(mx);
}

static int as_rd(void *c, im_u32 a, void *b, im_u32 n) {
    int fd = *(int *)c;
    if (lseek(fd, (off_t)a, SEEK_SET) == (off_t)-1) return -1;
    return (int)read(fd, b, n);
}
static int as_wr(void *c, im_u32 a, const void *b, im_u32 n) {
    int fd = *(int *)c, r;
    if (lseek(fd, (off_t)a, SEEK_SET) == (off_t)-1) { say("write: lseek 0x%08x errno %d", a, errno); return -1; }
    r = (int)write(fd, b, n);
    if (r != (int)n) say("write: 0x%08x -> %d errno %d", a, r, errno);
    return r;
}

static int hmi_pid(im_u32 *base) {
    DIR *d = opendir("/proc");
    struct dirent *e;
    int pid = 0, seen = 0;
    if (!d) { say("opendir /proc: errno %d", errno); return 0; }
    while ((e = readdir(d)) != 0) {
        int p = atoi(e->d_name), fd;
        char path[40];
        union { procfs_debuginfo i; char room[1100]; } u;
        if (p <= 1) continue;
        sprintf(path, "/proc/%d/as", p);
        if ((fd = open(path, O_RDONLY)) < 0) continue;
        memset(&u, 0, sizeof u);
        if (devctl(fd, DCMD_PROC_MAPDEBUG_BASE, &u, sizeof u, 0) == EOK) {
            const char *s;
            u.room[sizeof u - 1] = 0;
            s = strrchr(u.i.path, '/');
            if (!strcmp(s ? s + 1 : u.i.path, "HmiMain")) {
                ++seen;
                pid = p;
                *base = (im_u32)u.i.vaddr;
            }
        }
        close(fd);
    }
    closedir(d);
    return seen > 1 ? -1 : pid;
}

static procfs_mapinfo g_maps[MAX_MAPS];
static unsigned char g_buf[CHUNK];

static int find_controllers(const im_io *io, int fd, const im_layout *l, im_ctrl *found, int *n) {
    int nm = 0, i, j, more = 0, failed = 0;
    im_u32 bytes = 0, unread = 0, was;
    *n = 0;
    if (devctl(fd, DCMD_PROC_MAPINFO, g_maps, sizeof g_maps, &nm) != EOK) {
        say("MAPINFO failed: errno %d", errno);
        return IM_ERR_READ;
    }
    if (nm > MAX_MAPS) { say("ERROR %d mappings, room for %d", nm, MAX_MAPS); nm = MAX_MAPS; }
    for (i = 1; i < nm; i++)
        for (j = i; j > 0 && g_maps[j - 1].vaddr > g_maps[j].vaddr; j--) {
            procfs_mapinfo t = g_maps[j]; g_maps[j] = g_maps[j - 1]; g_maps[j - 1] = t;
        }
    for (i = 0; i < nm; i++) {
        im_u32 a = (im_u32)g_maps[i].vaddr, s = (im_u32)g_maps[i].size, f = g_maps[i].flags;
        if (!(f & PROT_WRITE) || (f & (PROT_NOCACHE | MAP_PHYS)) || g_maps[i].vaddr >= 0x7fff0000ULL || !s) continue;
        if (s > 0x7fff0000u - a) s = 0x7fff0000u - a;
        was = unread;
        if (im_scan_range(io, l, a, s, g_buf, CHUNK, found, n, &more, &bytes, &unread) != IM_OK) {
            say("mapping 0x%08x: 0x%x bytes not readable errno %d", a, unread - was, errno);
            failed++;
        }
    }
    say("searched %u bytes in %d mappings; %u bytes in %d of them not readable", bytes, nm, unread, failed);
    if (more) say("ERROR %d more controllers than room", more);
    return *n ? IM_OK : IM_ERR_NOT_FOUND;
}

/* After a layout-code fail, fill CCS offsets from a live controller object.
 * Same writable-map filter as find_controllers. No build-string search. */
static int recover_ccs_layout(const im_io *io, int fd, im_u32 base, im_layout *l) {
    int nm = 0, i, rc;
    const char *which = "";
    im_u32 a, s, f, off, w;
    if (!cm_ccs_layout_ready(l)) {
        if ((rc = cm_ccs_vtables(io, base, l, &which)) != IM_OK) {
            say("recover: CCS vtables code %d at %s", rc, which);
            return IM_ERR_SYMBOL;
        }
    }
    if (devctl(fd, DCMD_PROC_MAPINFO, g_maps, sizeof g_maps, &nm) != EOK) {
        say("recover: MAPINFO failed: errno %d", errno);
        return IM_ERR_READ;
    }
    if (nm > MAX_MAPS) nm = MAX_MAPS;
    for (i = 0; i < nm; i++) {
        a = (im_u32)g_maps[i].vaddr;
        s = (im_u32)g_maps[i].size;
        f = g_maps[i].flags;
        if (!(f & PROT_WRITE) || (f & (PROT_NOCACHE | MAP_PHYS)) || g_maps[i].vaddr >= 0x7fff0000ULL || !s) continue;
        if (s > 0x7fff0000u - a) s = 0x7fff0000u - a;
        for (off = 0; off + 4 <= s; off += 4) {
            if (im_rd32(io, a + off, &w)) break;
            if (w != l->k[IM_KIND_CCS].vt_ctrl) continue;
            if (cm_recover_ccs_object(io, a + off, l)) {
                say("recover: CCS object at 0x%08x gate +0x%x proxy +0x%x turn +0x%x push +0x%x vals +0x%x range +0x%x",
                    a + off, l->k[IM_KIND_CCS].gate, l->k[IM_KIND_CCS].proxy,
                    l->k[IM_KIND_CCS].m_turn, l->k[IM_KIND_CCS].m_push,
                    l->k[IM_KIND_CCS].vals, l->k[IM_KIND_CCS].range);
                return IM_OK;
            }
        }
    }
    say("recover: no CCS object");
    return IM_ERR_NOT_FOUND;
}

static const char kChars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,:-%/()_>!+abcdefghijklmnopqrstuvwxyz_'";
static const unsigned char kGlyph[][8] = {
    {14,17,17,31,17,17,17},{30,17,17,30,17,17,30},{14,17,16,16,16,17,14},{30,17,17,17,17,17,30},
    {31,16,16,30,16,16,31},{31,16,16,30,16,16,16},{14,17,16,23,17,17,15},{17,17,17,31,17,17,17},
    {14,4,4,4,4,4,14},{7,2,2,2,2,18,12},{17,18,20,24,20,18,17},{16,16,16,16,16,16,31},
    {17,27,21,21,17,17,17},{17,17,25,21,19,17,17},{14,17,17,17,17,17,14},{30,17,17,30,16,16,16},
    {14,17,17,17,21,18,13},{30,17,17,30,20,18,17},{15,16,16,14,1,1,30},{31,4,4,4,4,4,4},
    {17,17,17,17,17,17,14},{17,17,17,17,17,10,4},{17,17,17,21,21,21,10},{17,17,10,4,10,17,17},
    {17,17,10,4,4,4,4},{31,1,2,4,8,16,31},
    {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},{31,2,4,2,1,17,14},
    {2,6,10,18,31,2,2},{31,16,30,1,1,17,14},{6,8,16,30,17,17,14},{31,1,2,4,8,8,8},
    {14,17,17,14,17,17,14},{14,17,17,15,1,2,12},
    {0,0,0,0,0,12,12},{0,0,0,0,12,4,8},{0,12,12,0,12,12,0},{0,0,0,31,0,0,0},
    {24,25,2,4,8,19,3},{1,1,2,4,8,16,16},{2,4,8,8,8,4,2},{8,4,2,2,2,4,8},
    {0,0,0,0,0,0,31},{8,4,2,1,2,4,8},{4,4,4,4,4,0,4},{0,4,4,31,4,4,0},
    {0,0,14,1,15,17,15},{16,16,22,25,17,17,30},{0,0,14,16,16,17,14},{1,1,13,19,17,17,15},
    {0,0,14,17,31,16,14},{6,9,8,28,8,8,8},{0,0,15,17,17,15,1,14},{16,16,22,25,17,17,17},
    {4,0,12,4,4,4,14},{2,0,6,2,2,2,18,12},{16,16,18,20,24,20,18},{12,4,4,4,4,4,14},
    {0,0,26,21,21,17,17},{0,0,22,25,17,17,17},{0,0,14,17,17,17,14},{0,0,30,17,17,30,16,16},
    {0,0,15,17,17,15,1,1},{0,0,22,25,16,16,16},{0,0,14,16,14,1,30},{8,8,28,8,8,9,6},
    {0,0,17,17,17,19,13},{0,0,17,17,17,10,4},{0,0,17,17,21,21,10},{0,0,17,10,4,10,17},
    {0,0,17,17,17,15,1,14},{0,0,31,2,4,8,31},
    {0,0,0,0,0,0,31},{12,12,4,8,0,0,0}};

static gf_dev_t g_dev;
static gf_context_t g_ctx;
static gf_surface_t g_sf[MAXB];
static gf_context_t g_cx[MAXB];
static int g_sid[MAXB], g_n, g_w, g_h, g_shown, g_registered;

static int sid_said(int sid) {
    static int said[16], n;
    int i;
    for (i = 0; i < n; i++) if (said[i] == sid) return 1;
    if (n < 16) said[n++] = sid;
    return 0;
}

static void collect(const int vfb[3]) {
    int sid = vfb[0], i, rc, first;
    gf_surface_t sf = 0;
    gf_surface_info_t si;
    gf_context_t cx;
    if (sid < 0 || g_n >= MAXB) return;
    for (i = 0; i < g_n; i++)
        if (g_sid[i] == sid) return;
    if ((rc = gf_surface_attach_by_sid(&sf, g_dev, (gf_sid_t)sid)) != GF_ERR_OK) { say("attach sid %d -> %d", sid, rc); return; }
    memset(&si, 0, sizeof si);
    gf_surface_get_info(sf, &si);
    first = !sid_said(sid);
    if (first) say("sid %d: %dx%d fmt %x stride %u", sid, si.w, si.h, si.format, si.stride);
    if (si.w != g_w || si.h != g_h) {
        if (first) say("ERROR sid %d is not the screen size", sid);
        gf_surface_free(sf);
        return;
    }
    if (gf_context_create(&cx) != GF_ERR_OK) { gf_surface_free(sf); return; }
    if (gf_context_set_surface(cx, sf) != GF_ERR_OK) { gf_surface_free(sf); return; }
    g_sf[g_n] = sf; g_cx[g_n] = cx; g_sid[g_n] = sid; g_n++;
}

static int screen_open(void) {
    gf_display_t disp;
    gf_dev_info_t di;
    gf_display_info_t dpi;
    int rc, vfb[3] = {-1, -1, -1};
    memset(&di, 0, sizeof di);
    memset(&dpi, 0, sizeof dpi);
    if ((rc = gf_dev_attach(&g_dev, GF_DEVICE_INDEX(0), &di)) != GF_ERR_OK) { say("gf_dev_attach %d", rc); return -1; }
    if ((rc = gf_display_attach(&disp, g_dev, 0, &dpi)) != GF_ERR_OK) { say("gf_display_attach %d", rc); return -1; }
    g_w = dpi.xres;
    g_h = dpi.yres;
    say("display %dx%d", g_w, g_h);
    if ((rc = lmgrComponentConnect()) != 0) { say("lmgrComponentConnect %d", rc); return -1; }
    if ((rc = lmgrRegisterDisplayable(CID, g_w, g_h, 0)) != 0) { say("lmgrRegisterDisplayable %d", rc); lmgrComponentDisconnect(); return -1; }
    g_registered = 1;
    if ((rc = lmgrGetVfb(CID, vfb)) != 0) { say("lmgrGetVfb %d", rc); return -1; }
    collect(vfb);
    if (!g_n) { say("no usable surface"); return -1; }
    return 0;
}

static void screen_close(void) {
    int i, rc;
    if (g_shown) {
        int hmi[1] = {HMI_CID};
        rc = lmgrShowDisplayables(hmi, 1, 0);
        say("screen back to the HMI: %d", rc);
    }
    for (i = 0; i < g_n; i++) gf_surface_free(g_sf[i]);
    if (g_registered) {
        lmgrUnregisterDisplayable(CID);
        lmgrComponentDisconnect();
    }
}

static void rect(int x, int y, int w, int h, gf_color_t c) {
    if (w <= 0 || h <= 0) return;
    gf_context_set_fgcolor(g_ctx, c);
    gf_draw_rect(g_ctx, x, y, x + w - 1, y + h - 1);
}

static int text_w(const char *s, int sc) { return (int)strlen(s) * 6 * sc - sc; }

static void text(int x, int y, const char *s, int sc, gf_color_t c) {
    gf_context_set_fgcolor(g_ctx, c);
    for (; *s; ++s, x += 6 * sc) {
        int ch = (unsigned char)*s, r, col;
        const char *p = ch == ' ' ? 0 : strchr(kChars, ch);
        const unsigned char *g;
        if (!p) continue;
        g = kGlyph[p - kChars];
        for (r = 0; r < 8; ++r)
            for (col = 0; col < 5; ++col)
                if (g[r] & (16 >> col))
                    gf_draw_rect(g_ctx, x + col * sc, y + r * sc, x + col * sc + sc - 1, y + r * sc + sc - 1);
    }
}

static void ctext(int y, const char *s, int sc, gf_color_t c) {
    while (sc > 1 && text_w(s, sc) > g_w - 20) sc--;
    text((g_w - text_w(s, sc)) / 2, y, s, sc, c);
}

enum { SCR_MSG, SCR_MENU };
typedef struct {
    int kind, err, sel, n, nval, nid, pct, spin;
    const char *items[IM_MAX_ITEMS];
    char title[48], sub[48], line1[64], line2[64];
    char values[CM_NVALS][40];
    char idlines[CM_ID_N][CM_ID_LEN];
} screen;

static void paint(const screen *s) {
    int i;
    rect(0, 0, g_w, g_h, C_BG);
    ctext(24, s->title, 4, C_FG);
    text(16, g_h - 26, T_FOOT, 2, C_DIM);
    text(g_w - 16 - text_w(T_VER, 2), g_h - 26, T_VER, 2, C_DIM);
    if (s->kind == SCR_MENU) {
        int rh = 36, top = 56, bw = g_w / 2, bx;
        if (s->sub[0]) {
            ctext(top, s->sub, 2, C_DIM);
            top += 22;
        }
        for (i = 0; i < s->nid; i++) {
            ctext(top, s->idlines[i], 2, C_FG);
            top += 16;
        }
        if (s->nid) top += 4;
        for (i = 0; i < s->nval; i++) {
            ctext(top, s->values[i], 2, C_FG);
            top += 18;
        }
        if (s->nval) top += 6;
        for (i = 0; i < s->n; i++)
            if (text_w(s->items[i], 3) + 24 > bw) bw = text_w(s->items[i], 3) + 24;
        if (bw > g_w - 40) bw = g_w - 40;
        bx = (g_w - bw) / 2;
        while (rh > 22 && top + s->n * (rh + 4) > g_h - 34) rh--;
        /* Home menu: READ sits in the vertical middle, Settings and Close under it. */
        if (s->n == 3 && s->items[0] && !strcmp(s->items[0], T_READ)) {
            int home_top = g_h / 2 - rh / 2;
            int stack = s->n * (rh + 4) - 4;
            if (home_top + stack > g_h - 56)
                home_top = g_h - 56 - stack;
            if (home_top > top)
                top = home_top;
        }
        for (i = 0; i < s->n; i++) {
            int y = top + i * (rh + 4), sc = 3;
            while (sc > 1 && text_w(s->items[i], sc) > bw - 16) sc--;
            rect(bx, y, bw, rh, i == s->sel ? C_BAR : C_BARBG);
            text((g_w - text_w(s->items[i], sc)) / 2, y + (rh - 7 * sc) / 2, s->items[i], sc, C_FG);
        }
        if (s->line1[0]) ctext(g_h - 52, s->line1, 2, s->err ? C_ERR : C_DIM);
        return;
    }
    ctext(g_h / 2 - 20, s->line1, 3, s->err ? C_ERR : C_FG);
    ctext(g_h / 2 + 16, s->line2, 2, C_DIM);
}

static void show(const screen *s) {
    int i, rc, nb, vfb[3] = {-1, -1, -1};
    for (i = 0; i < g_n; i++) {
        g_ctx = g_cx[i];
        if (gf_draw_begin(g_ctx) != GF_ERR_OK) continue;
        paint(s);
        gf_draw_flush(g_ctx);
        gf_draw_end(g_ctx);
    }
    rc = lmgrUpdateVfb(CID);
    nb = g_n;
    if (lmgrGetVfb(CID, vfb) == 0) collect(vfb);
    if (g_n != nb) {
        for (i = nb; i < g_n; i++) {
            g_ctx = g_cx[i];
            if (gf_draw_begin(g_ctx) != GF_ERR_OK) continue;
            paint(s);
            gf_draw_flush(g_ctx);
            gf_draw_end(g_ctx);
        }
        rc = lmgrUpdateVfb(CID);
    }
    if (!g_shown) {
        int cids[1] = {CID};
        int rs = lmgrShowDisplayables(cids, 1, 0);
        say("UpdateVfb %d, ShowDisplayables %d", rc, rs);
        g_shown = 1;
    }
}

static void message(const char *title, const char *l1, const char *l2, int err) {
    screen s;
    memset(&s, 0, sizeof s);
    s.kind = SCR_MSG;
    s.err = err;
    im_copy(s.title, title, sizeof s.title);
    im_copy(s.line1, l1, sizeof s.line1);
    im_copy(s.line2, l2, sizeof s.line2);
    show(&s);
}

static int state_write(int pid, const im_ctrl *c, int n) {
    FILE *f = fopen(STATEF, "w");
    int i, ok;
    if (!f) return -1;
    fprintf(f, "%d\n", pid);
    for (i = 0; i < n; i++) if (c[i].muted) fprintf(f, "%u %u\n", c[i].gate, c[i].saved);
    ok = fclose(f) == 0;
    return ok ? 0 : -1;
}

static int unmute_all(const im_io *io, im_ctrl *c, int n) {
    int i, bad = 0;
    for (i = 0; i < n; i++) {
        int rc;
        if (!c[i].muted) continue;
        rc = im_unmute(io, &c[i]);
        say("knob given back at 0x%08x: %s", c[i].obj, rc ? "FAILED" : "ok");
        if (rc) bad++;
    }
    if (!bad) unlink(STATEF);
    return bad ? -1 : 0;
}

static int restore(void) {
    FILE *f = fopen(STATEF, "r");
    int pid, now, fd, bad = 0;
    unsigned gate, saved;
    im_u32 base = 0;
    char path[40];
    im_io io;
    if (!f) { say("restore: no state file"); return 0; }
    if (fscanf(f, "%d", &pid) != 1) { fclose(f); say("ERROR restore: state unreadable"); return 1; }
    now = hmi_pid(&base);
    if (now != pid) { fclose(f); say("restore: HmiMain pid changed"); unlink(STATEF); return 0; }
    sprintf(path, "/proc/%d/as", pid);
    if ((fd = open(path, O_RDWR)) < 0) { fclose(f); say("ERROR restore: open errno %d", errno); return 1; }
    io.ctx = &fd; io.rd = as_rd; io.wr = as_wr;
    while (fscanf(f, "%u %u", &gate, &saved) == 2) {
        im_ctrl c;
        memset(&c, 0, sizeof c);
        c.gate = gate; c.saved = saved; c.muted = 1;
        if (im_unmute(&io, &c) != IM_OK) bad++;
        say("restore 0x%08x -> %u: %s", gate, saved, c.muted ? "FAILED" : "ok");
    }
    fclose(f);
    close(fd);
    if (!bad) unlink(STATEF);
    return bad ? 1 : 0;
}

static void on_signal(int s) { (void)s; g_stop = 1; }

static int give_up(const char *code, const char *why) {
    say("ERROR %s", code);
    message(T_TITLE, T_MENU_FAILED, why, 1);
    sleep(HOLD_S);
    return 3;
}

typedef struct {
    im_io io;
    im_layout l;
    im_ctrl c[IM_MAX_CTRL];
    int n, fd;
} knob_t;

typedef struct {
    im_io io;
    im_layout l;
    im_ctrl c[IM_MAX_CTRL];
    int n;
    pthread_mutex_t mx;
    im_events q;
    int stop, failed;
    int err;
    pthread_t th;
} sampler;

static void *sampler_main(void *arg) {
    sampler *s = (sampler *)arg;
    struct sched_param sp;
    int i, rc;
    memset(&sp, 0, sizeof sp);
    sp.sched_priority = KNOB_PRIO;
    if ((rc = pthread_setschedparam(pthread_self(), SCHED_RR, &sp)) != 0)
        say("knob thread priority: error %d", rc);
    while (!flag_get(&s->mx, &s->stop)) {
        for (i = 0; i < s->n; i++) {
            if (im_read_knob(&s->io, &s->l, &s->c[i]) != IM_OK) {
                int err = errno;
                pthread_mutex_lock(&s->mx);
                s->err = err;
                s->failed = 1 + i;
                pthread_mutex_unlock(&s->mx);
                return 0;
            }
            pthread_mutex_lock(&s->mx);
            im_events_read(&s->q, i, &s->c[i]);
            pthread_mutex_unlock(&s->mx);
        }
        usleep(POLL_US);
    }
    return 0;
}

static int sampler_start(sampler *s, const im_io *io, const im_layout *l, const im_ctrl *c, int n) {
    memset(s, 0, sizeof *s);
    s->io = *io;
    s->l = *l;
    memcpy(s->c, c, (size_t)n * sizeof *c);
    s->n = n;
    im_events_init(&s->q, c, n);
    pthread_mutex_init(&s->mx, 0);
    return pthread_create(&s->th, 0, sampler_main, s);
}

static void sampler_end(sampler *s) {
    flag_set(&s->mx, &s->stop, 1);
    pthread_join(s->th, 0);
    pthread_mutex_destroy(&s->mx);
}

static int sampler_next(sampler *s, im_event *e) {
    int r;
    pthread_mutex_lock(&s->mx);
    r = im_events_next(&s->q, e);
    pthread_mutex_unlock(&s->mx);
    return r;
}

static void sampler_restart(sampler *s) {
    pthread_mutex_lock(&s->mx);
    im_events_restart(&s->q);
    pthread_mutex_unlock(&s->mx);
}

static void knob_keep(knob_t *k, unsigned long *check0) {
    int i;
    if (now_ms() - *check0 < 1000) return;
    *check0 = now_ms();
    for (i = 0; i < k->n; i++) {
        int krc;
        if (im_keep_muted(&k->io, &k->c[i], &krc))
            say("controller %d: muted again: %d", i, krc);
    }
}

static int mkdir_one(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) return 0;
    return -1;
}

static int load_block(const char *path, unsigned char *out) {
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f) return -1;
    n = fread(out, 1, CM_HMI_LEN, f);
    if (fclose(f) != 0) return -1;
    return n == CM_HMI_LEN ? 0 : -1;
}

static int save_block(const char *path, const unsigned char *in) {
    FILE *f = fopen(path, "wb");
    size_t n;
    if (!f) return -1;
    n = fwrite(in, 1, CM_HMI_LEN, f);
    if (fclose(f) != 0) return -1;
    return n == CM_HMI_LEN ? 0 : -1;
}

static int read_small(const char *path, char *out, unsigned n) {
    FILE *f = fopen(path, "r");
    size_t got;
    if (!f || !out || n < 2) { if (f) fclose(f); return -1; }
    got = fread(out, 1, n - 1, f);
    fclose(f);
    out[got] = 0;
    cm_id_trim(out);
    return out[0] ? 0 : -1;
}

static void id_add(const char *label, const char *value) {
    if (g_nid >= CM_ID_N || !value || !value[0]) return;
    cm_id_line(g_id[g_nid], CM_ID_LEN, label, value);
    if (g_id[g_nid][0]) {
        say("ID %s", g_id[g_nid]);
        g_nid++;
    }
}

/* Firmware, software, and HU come from CIC files. Do not open /proc/<pid>/as
 * to search HmiMain memory for these values. VariantName is near the start of
 * starter.cfg, so the first 2048 bytes are enough. */
static void read_hu_info(void) {
    char val[CM_ID_LEN];
    char xml[2048];
    memset(g_id, 0, sizeof g_id);
    g_nid = 0;
    if (read_small("/etc/L6Version.txt", val, sizeof val) == 0)
        id_add(T_ID_FW, val);
    if (read_small("/mnt/hbdata/.version", val, sizeof val) == 0)
        id_add(T_ID_SW, val);
    xml[0] = 0;
    if (read_small("/etc/starter.cfg", xml, sizeof xml) == 0 &&
        cm_id_xml_tag(xml, "VariantName", val, sizeof val) == 0)
        id_add(T_ID_HU, val);
}

static int file_has(const char *path, const char *want) {
    FILE *f = fopen(path, "r");
    char line[160];
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strcmp(line, want)) { fclose(f); return 1; }
    }
    fclose(f);
    return 0;
}

/* Run one checked tool. argv is NULL-terminated and includes argv[0].
 * spawn() is used because QNX fork() returns ENOSYS after pthread_create. */
static int run_tool(const char *bin, char *const argv[]) {
    pid_t pid;
    int st;
    if (access(bin, X_OK) != 0) {
        say("TOOL_MISSING %s errno %d", bin, errno);
        return 127;
    }
    pid = spawn(bin, 0, 0, 0, argv, 0);
    if (pid < 0) { say("spawn errno %d", errno); return 126; }
    say("SPAWN_OK %s pid %d", bin, (int)pid);
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) {
            say("waitpid errno %d", errno);
            return 125;
        }
    }
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 124;
}

static int do_read(screen *s, knob_t *k, unsigned long *check0) {
    char dir[300], raw[320], result[320];
    unsigned char hmi[CM_HMI_LEN];
    char *args[8];
    int rc, i;

    message(T_TITLE, T_READING, T_SUB, 0);
    knob_keep(k, check0);
    if (!g_layout_known) {
        say("READ_SKIPPED unknown_hmimain");
        return -1;
    }
    if (snprintf(dir, sizeof dir, "%s/read", g_run) >= (int)sizeof dir) return -1;
    if (mkdir_one(g_run) != 0 || mkdir_one(dir) != 0) {
        say("READ mkdir failed errno %d", errno);
        return -1;
    }
    snprintf(raw, sizeof raw, "%s/coding.raw", dir);
    snprintf(result, sizeof result, "%s/result.txt", dir);
    unlink(raw);
    unlink(result);
    args[0] = READBIN;
    args[1] = "hsfz";
    args[2] = HOST;
    args[3] = PORT;
    args[4] = TIMEOUT;
    args[5] = dir;
    args[6] = "3000";
    args[7] = 0;
    say("READ_BEGIN host=%s port=%s", HOST, PORT);
    rc = run_tool(READBIN, args);
    say("READ_RC %d", rc);
    (void)result;
    if (rc == 0) series_detect();   /* v2.0.0: e/f route detection */
    if (rc != 0 || load_block(raw, hmi) != 0 ||
        cm_decode_show(hmi, CM_HMI_LEN, s->values) != 0) {
        s->nval = 0;
        g_have_hmi = 0;
        g_svs_aktiv = 0;
        say("READ_FAILED");
        return -1;
    }
    memcpy(g_hmi, hmi, CM_HMI_LEN);
    g_have_hmi = 1;
    g_svs_aktiv = 0;
    cm_choices_from_read(g_hmi, g_choice);
    cm_format_choices(g_choice, g_choice_spec, (int)sizeof g_choice_spec);
    for (i = 0; i < CM_NVALS; i++) say("READ %s", s->values[i]);
    say("CHOICES %s", g_choice_spec);
    say("READ_OK");
    s->nval = 0;
    return 0;
}

static int mark_reboot(const char *why) {
    if (im_write_line(REBOOTF, why) != 0) {
        say("ERROR reboot: cannot create %s errno %d", REBOOTF, errno);
        return -1;
    }
    say("reboot: marked %s %s", REBOOTF, why);
    return 0;
}

/* v2.0.0: prefix match - probe result lines carry trailing fields. */
static int file_has_prefix(const char *path, const char *want) {
    FILE *f = fopen(path, "r");
    char line[160];
    size_t n;
    if (!f) return 0;
    n = strlen(want);
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strncmp(line, want, n) == 0) { fclose(f); return 1; }
    }
    fclose(f);
    return 0;
}

static void route_why_set(const char *why) {
    int i;

    if (why == NULL) why = "";
    for (i = 0; i < (int)sizeof g_route_why - 1 && why[i] != '\0'; i++)
        g_route_why[i] = why[i];
    g_route_why[i] = '\0';
}

static void route_why_line(char *out, int n) {
    if (out == NULL || n < 1) return;
    if (g_route_why[0] == '\0')
        im_copy(out, T_NO_ROUTE, n);
    else
        snprintf(out, (size_t)n, T_NO_ROUTE_WHY, g_route_why);
}

/* Unique route-log lines only.  PROBE_RESULT NO_REPLY is the generic
 * unknown footer and is not a reason.  WRITE_TEST refused nrc=33 is
 * the F-series success path and is not unknown. */
static void route_why_from_line(const char *line) {
    const char *nrc;

    if (line == NULL) return;
    if (!strncmp(line, "CONNECT_FAIL", 12))
        route_why_set("connect");
    else if (!strncmp(line, "TX_FAIL", 7))
        route_why_set("tx_fail");
    else if (!strncmp(line, "RETRY ", 6)) {
        if (!strcmp(g_route_why, "tx_fail"))
            route_why_set("missing");
    } else if (!strncmp(line, "READ_FAIL", 9)) {
        if (strcmp(g_route_why, "tx_fail") != 0)
            route_why_set("no_reply");
    } else if (!strncmp(line, "WRITE_TEST no reply", 19)) {
        if (strcmp(g_route_why, "tx_fail") != 0)
            route_why_set("no_reply");
    }
    else if (!strncmp(line, "WRITE_TEST unexpected svc=", 26))
        route_why_set("unexpected");
    else if (!strncmp(line, "WRITE_TEST refused nrc=", 23)) {
        nrc = line + 23;
        if (!(nrc[0] == '3' && nrc[1] == '3' &&
            (nrc[2] == '\0' || nrc[2] == ' '))) {
            char tok[16];
            tok[0] = 'r'; tok[1] = 'e'; tok[2] = 'f'; tok[3] = 'u';
            tok[4] = 's'; tok[5] = 'e'; tok[6] = 'd'; tok[7] = '_';
            tok[8] = nrc[0] ? nrc[0] : '0';
            tok[9] = nrc[1] ? nrc[1] : '0';
            tok[10] = '\0';
            route_why_set(tok);
        }
    }
}

/* v2.0.0: series detection - identical-byte 2E write probe.
 * accepted -> 'e' (diag write route); NRC 33 -> 'f' (file route). */
static void series_detect(void) {
    char dir[300], result[320], line[160];
    char *rargs[6];
    FILE *f;
    int route_rc;

    g_series = 0;
    route_why_set("missing");
    if (snprintf(dir, sizeof dir, "%s/route", g_run) >= (int)sizeof dir) {
        say("ROUTE_WHY %s", g_route_why);
        say("SERIES_DETECTED unknown - coding refused");
        return;
    }
    if (mkdir_one(dir) != 0) {
        say("ROUTE_WHY %s", g_route_why);
        say("SERIES_DETECTED unknown - coding refused");
        return;
    }
    snprintf(result, sizeof result, "%s/result.txt", dir);
    unlink(result);
    rargs[0] = (char *)ROUTEBIN;
    rargs[1] = (char *)HOST;
    rargs[2] = (char *)PORT;
    rargs[3] = (char *)TIMEOUT;
    rargs[4] = dir;
    rargs[5] = 0;
    say("ROUTE_BEGIN host=%s port=%s", HOST, PORT);
    route_rc = run_tool(ROUTEBIN, rargs);
    say("ROUTE_RC %d", route_rc);
    g_series = 0;
    route_why_set("missing");
    f = fopen(result, "r");
    if (f != NULL) {
        while (fgets(line, sizeof line, f) != NULL) {
            line[strcspn(line, "\r\n")] = 0;
            if (!strcmp(line, "SERIES_DETECTED e")) g_series = 'e';
            else if (!strcmp(line, "SERIES_DETECTED f")) g_series = 'f';
            else
                route_why_from_line(line);
        }
        fclose(f);
    }
    if (g_series == 'e' || g_series == 'f')
        route_why_set("");
    else
        say("ROUTE_WHY %s", g_route_why[0] ? g_route_why : "missing");
    say("SERIES_DETECTED %s", g_series == 'e' ? "e (diag write route)" :
        g_series == 'f' ? "f (file route)" : "unknown - coding refused");
}

/* v2.0.0: F-series read-back via diag_read DID 0x3000 into
 * <dir>/readback, decode into s->values / g_hmi. Returns 0 or -1. */
static int fseries_readback(screen *s, const char *dir, unsigned char *hmi) {
    char rdir[300], raw[320];
    char *rargs[8];
    int rc, i;

    if (snprintf(rdir, sizeof rdir, "%s/readback", dir) >= (int)sizeof rdir)
        return -1;
    if (mkdir_one(rdir) != 0) {
        say("READBACK mkdir failed errno %d", errno);
        return -1;
    }
    snprintf(raw, sizeof raw, "%s/coding.raw", rdir);
    unlink(raw);
    rargs[0] = READBIN;
    rargs[1] = "hsfz";
    rargs[2] = HOST;
    rargs[3] = PORT;
    rargs[4] = TIMEOUT;
    rargs[5] = rdir;
    rargs[6] = "3000";
    rargs[7] = 0;
    rc = run_tool(READBIN, rargs);
    say("READBACK_RC %d", rc);
    if (rc != 0 || load_block(raw, hmi) != 0) return -1;
    if (cm_decode_show(hmi, CM_HMI_LEN, s->values) != 0) return -1;
    memcpy(g_hmi, hmi, CM_HMI_LEN);
    g_have_hmi = 1;
    for (i = 0; i < CM_NVALS; i++) say("AFTER %s", s->values[i]);
    s->nval = 0;
    return 0;
}

static int do_write(screen *s, knob_t *k, unsigned long *check0) {
    char dir[300], raw[320], result[320], confirmed[320];
    unsigned char before[CM_HMI_LEN], hmi[CM_HMI_LEN];
    char *args[9];
    int rc, i, ok_rb;

    if (!g_layout_known) {
        say("WRITE_SKIPPED unknown_hmimain");
        return -2;
    }
    if (!g_have_hmi) {
        say("WRITE_REFUSED_NO_READ");
        return -2;
    }
    if (g_series != 'e' && g_series != 'f') {
        say("WRITE_REFUSED series_unknown (run READ again)");
        return -2;
    }
    g_write_choices = 1;
    if (g_write_choices) {
        if (!cm_choices_needed(g_hmi, CM_HMI_LEN, g_choice)) {
            say("WRITE_SKIPPED choices_match");
            return 1;
        }
    } else if (g_series == 'e' && !cm_write_needed(g_hmi, CM_HMI_LEN, g_svs_aktiv)) {
        if (cm_all_aktiv(g_hmi, CM_HMI_LEN) && (!g_svs_aktiv || cm_svs_value(g_hmi, CM_HMI_LEN) == 1)) {
            say("WRITE_SKIPPED already_aktiv");
            return 1;
        }
        say("WRITE_SKIPPED no_nicht_aktiv");
        return -2;
    }
    memcpy(before, g_hmi, CM_HMI_LEN);
    if (g_write_choices) {
        cm_format_choices(g_choice, g_choice_spec, (int)sizeof g_choice_spec);
        say("WRITE_CHOICES %s", g_choice_spec);
        for (i = 0; i < CM_NVALS; i++) {
            unsigned int v = cm_value6(before, i);
            if (g_choice[i] != 0 && g_choice[i] != 1)
                say("WRITE_KEEP %s leave value %u", cm_name6(i), v);
            else if ((int)v == g_choice[i])
                say("WRITE_KEEP %s %s", cm_name6(i),
                    g_choice[i] ? "aktiv" : "nicht_aktiv");
            else
                say("WRITE_PLAN %s value %u -> %s", cm_name6(i), v,
                    g_choice[i] ? "aktiv" : "nicht_aktiv");
        }
    } else {
    for (i = 0; i < CM_NKEYS; i++) {
        unsigned int v = cm_value(before, i);
        if (v == 0)
            say("WRITE_PLAN %s nicht_aktiv -> aktiv", CM_KEYS[i].name);
        else if (v == 1)
            say("WRITE_KEEP %s aktiv", CM_KEYS[i].name);
        else
            say("WRITE_KEEP %s value %u", CM_KEYS[i].name, v);
    }
    if (!g_svs_aktiv)
        say("WRITE_KEEP SVS leave");
    else if (cm_svs_value(before, CM_HMI_LEN) == 0)
        say("WRITE_PLAN SVS nicht_aktiv -> aktiv");
    else if (cm_svs_value(before, CM_HMI_LEN) == 1)
        say("WRITE_KEEP SVS aktiv");
    else
        say("WRITE_KEEP SVS value %u", cm_svs_value(before, CM_HMI_LEN));
    }
    message(T_TITLE, T_WRITING, g_write_choices ? T_WRITE_CHOICES : T_WRITE_AKTIV, 0);
    knob_keep(k, check0);
    if (snprintf(dir, sizeof dir, "%s/write-aktiv", g_run) >= (int)sizeof dir)
        return -1;
    if (mkdir_one(dir) != 0) {
        say("WRITE mkdir failed errno %d", errno);
        return -1;
    }
    snprintf(result, sizeof result, "%s/result.txt", dir);
    snprintf(raw, sizeof raw, "%s/after.raw", dir);
    snprintf(confirmed, sizeof confirmed, "%s/confirmed.raw", dir);
    unlink(result);
    unlink(raw);
    unlink(confirmed);
    if (save_block(confirmed, before) != 0) {
        say("WRITE_CONFIRMED_SAVE_FAILED errno %d", errno);
        return -1;
    }
    if (g_series == 'f') {
        /* f-series: the diag write is gated; the probe patches the
         * eeprom block + fresh signature (only nicht_aktiv keywords). */
        args[0] = (char *)PROBEBIN;
        args[1] = HOST;
        args[2] = PORT;
        args[3] = TIMEOUT;
        args[4] = dir;
        args[5] = g_write_choices ? (char *)"set" : (char *)"aktiv";
        if (g_write_choices) {
            args[6] = g_choice_spec;
            args[7] = 0;
        } else
            args[6] = 0;
        say("WRITE_BEGIN probe host=%s port=%s mode=%s file_route", HOST, PORT, args[5]);
        rc = run_tool(PROBEBIN, args);
        say("WRITE_RC %d", rc);
        ok_rb = fseries_readback(s, dir, hmi) == 0;
        if (rc != 0 ||
            !file_has_prefix(result, g_write_choices ?
                "FLIP_RESULT code=1 flip_ok mode=set" :
                "FLIP_RESULT code=1 flip_ok mode=aktiv")) {
            if (file_has_prefix(result, "FLIP_RESULT code=6 skipped")) {
                say("WRITE_SKIPPED nothing_to_write");
                return 1;
            }
            say("WRITE_FAILED file_route (see write-aktiv result)");
            return -1;
        }
        if (g_write_choices) {
            if (ok_rb && cm_confirm_choices(before, hmi, CM_HMI_LEN, g_choice) == 0)
                say("VERIFY choices_ok file_route readback_ok");
            else
                say("VERIFY choices_ok file_route diag_view_deferred_to_reboot");
        } else if (ok_rb && cm_confirm_aktiv_write(before, hmi, CM_HMI_LEN) == 0 &&
            cm_all_aktiv(hmi, CM_HMI_LEN))
            say("VERIFY full_write_ok file_route readback_ok");
        else
            say("VERIFY full_write_ok file_route diag_view_deferred_to_reboot");
        return 0;
    }
    args[0] = (char *)WRITEAKTIV;
    args[1] = HOST;
    args[2] = PORT;
    args[3] = TIMEOUT;
    args[4] = dir;
    args[5] = confirmed;
    args[6] = g_svs_aktiv ? "aktiv" : "leave";
    if (g_write_choices) {
        args[7] = g_choice_spec;
        args[8] = 0;
    } else
        args[7] = 0;
    say("WRITE_BEGIN host=%s port=%s target=aktiv confirmed=1 svs=%s choices=%s",
        HOST, PORT, args[6], g_write_choices ? g_choice_spec : "-");
    rc = run_tool(WRITEAKTIV, args);
    say("WRITE_RC %d", rc);
    if (load_block(raw, hmi) == 0 && cm_decode_show(hmi, CM_HMI_LEN, s->values) == 0) {
        memcpy(g_hmi, hmi, CM_HMI_LEN);
        g_have_hmi = 1;
        s->nval = 0;
        for (i = 0; i < CM_NVALS; i++) say("AFTER %s", s->values[i]);
    } else {
        say("READBACK_FAILED");
        return -1;
    }
    if (rc == 3 || file_has(result, "WRITE_REFUSED no_positive_reply")) {
        say("WRITE_REFUSED");
        return 3;
    }
    if (rc != 0 || !file_has(result, "WRITE_ACCEPTED")) {
        say("WRITE_FAILED");
        return -1;
    }
    for (i = 0; i < CM_NVALS; i++) say("CONFIRM %s", s->values[i]);
    if (g_write_choices) {
        if (cm_confirm_choices(before, hmi, CM_HMI_LEN, g_choice) != 0) {
            say("VERIFY mismatch");
            return -1;
        }
        say("VERIFY choices_ok");
    } else {
        if (cm_confirm_aktiv_write(before, hmi, CM_HMI_LEN) != 0) {
            say("VERIFY mismatch");
            return -1;
        }
        if (!cm_all_aktiv(hmi, CM_HMI_LEN)) {
            say("VERIFY mismatch");
            return -1;
        }
        if (cm_confirm_svs_write(before, hmi, CM_HMI_LEN, g_svs_aktiv) != 0) {
            say("VERIFY mismatch");
            return -1;
        }
        say("VERIFY five_keywords_aktiv");
        if (g_svs_aktiv)
            say("VERIFY svs_aktiv");
        else
            say("VERIFY svs_unchanged");
    }
    if (!file_has(result, "VERIFY full_write_ok")) {
        say("VERIFY mismatch");
        return -1;
    }
    say("VERIFY full_write_ok");
    return 0;
}

typedef struct {
    knob_t *k;
    unsigned long *check0;
    unsigned long last;
} dump_tick_t;

static int dump_tick(void *ctx) {
    dump_tick_t *t = (dump_tick_t *)ctx;
    if (!t) return 0;
    if (now_ms() - t->last < 400) return 0;
    t->last = now_ms();
    if (t->k && t->check0) knob_keep(t->k, t->check0);
    if (!stick_present() || g_stop) return -1;
    return 0;
}

static int dump_fail(const char *code) {
    say("ERROR %s errno %d", code, errno);
    unlink(CICVER "/fs0.img.part");
    message(T_TITLE, T_DUMP_FAIL, code, 1);
    sleep(HOLD_S);
    return -1;
}

/* Explicit Settings action. Same files and CICVER/ names as CarPlay Extract FS0.
 * Static Copying... only. No progress percentage. Does not search HmiMain. */
static int do_dump(knob_t *k, unsigned long *check0) {
    static const char *small[][2] = {{"/etc/L6Version.txt", "L6Version.txt"},
                                     {"/mnt/hbdata/.version", "hbdata.version"},
                                     {"/etc/starter.cfg", "starter.cfg"}};
    char dst[128], src[128];
    DIR *d;
    int i, r;
    unsigned long long copied = 0;
    dump_tick_t tick;

    message(T_TITLE, T_DUMPING, T_SUB, 0);
    knob_keep(k, check0);
    say("DUMP_BEGIN " CICVER);
    if (mkdir(CICVER, 0777) != 0 && errno != EEXIST)
        return dump_fail("codingmenu.dump.no_dir");
    for (i = 0; i < 3; i++) {
        snprintf(dst, sizeof dst, CICVER "/%s", small[i][1]);
        r = cm_dump_copy_file(small[i][0], dst, g_buf, CHUNK);
        say("DUMP %s -> %s", small[i][0], r == 0 ? "copied" : r > 0 ? "not on this CIC" : "FAILED");
    }
    if ((d = opendir("/mnt/hbdebug/core")) != 0) {
        struct dirent *e;
        while ((e = readdir(d)) != 0) {
            if (!cm_dump_is_hmi_core(e->d_name)) continue;
            snprintf(src, sizeof src, "/mnt/hbdebug/core/%s", e->d_name);
            snprintf(dst, sizeof dst, CICVER "/%s", e->d_name);
            say("DUMP %s -> %s", src, cm_dump_copy_file(src, dst, g_buf, CHUNK) == 0 ? "copied" : "FAILED");
        }
        closedir(d);
    }
    tick.k = k;
    tick.check0 = check0;
    tick.last = now_ms();
    if (cm_dump_fs0(CICVER, FS0_DEV, g_buf, CHUNK, dump_tick, &tick, &copied) != 0)
        return dump_fail("codingmenu.dump.fs0");
    sync();
    say("DUMP_OK %llu bytes", copied);
    message(T_TITLE, T_DUMP_OK, T_SUB, 0);
    sleep(3);
    return 0;
}

typedef struct { const char *label, *code; } item;

static void menu_fill(screen *s, const item *it, int n) {
    int i, nval = s->nval, err = s->err;
    char values[CM_NVALS][40];
    char line1[64];
    memcpy(values, s->values, sizeof values);
    memcpy(line1, s->line1, sizeof line1);
    memset(s, 0, sizeof *s);
    s->kind = SCR_MENU;
    s->n = n;
    s->nval = nval;
    s->nid = g_nid;
    s->err = err;
    memcpy(s->values, values, sizeof values);
    memcpy(s->idlines, g_id, sizeof s->idlines);
    memcpy(s->line1, line1, sizeof line1);
    for (i = 0; i < n; i++) s->items[i] = it[i].label;
    im_copy(s->title, T_TITLE, sizeof s->title);
    im_copy(s->sub, T_SUB, sizeof s->sub);
}

static char g_param_label[CM_NVALS][40];
static char g_change_label[CM_NVALS][40];

static void fill_toggles(item *it, int *n) {
    int i;

    for (i = 0; i < CM_NVALS; i++) {
        cm_fill_label(g_param_label[i], cm_name6(i),
            cm_choice_word(g_hmi, i, g_choice[i]));
        it[i].label = g_param_label[i];
        it[i].code = "toggle-param";
    }
    it[CM_NVALS].label = T_WRITE; it[CM_NVALS].code = "ask-choices";
    it[CM_NVALS + 1].label = T_SETTINGS; it[CM_NVALS + 1].code = "settings";
    it[CM_NVALS + 2].label = T_CLOSE; it[CM_NVALS + 2].code = "close";
    *n = CM_NVALS + 3;
}

static void fill_confirm(item *it, int nchg, int *n) {
    int i;

    for (i = 0; i < nchg; i++) {
        it[i].label = g_change_label[i];
        it[i].code = "confirm-line";
    }
    it[nchg].label = T_BACK; it[nchg].code = "back";
    it[nchg + 1].label = T_WRITE; it[nchg + 1].code = "write";
    *n = nchg + 2;
}

static void fill_main(item *it, int done_read, int layout_known, int *n) {
    if (!layout_known) {
        it[0].label = T_SETTINGS; it[0].code = "settings";
        it[1].label = T_CLOSE; it[1].code = "close";
        *n = 2;
        return;
    }
    if (done_read) {
        fill_toggles(it, n);
    } else {
        it[0].label = T_READ; it[0].code = "read";
        it[1].label = T_SETTINGS; it[1].code = "settings";
        it[2].label = T_CLOSE; it[2].code = "close";
        *n = 3;
    }
}

static void fill_settings(item *it, int done_read, int *n) {
    (void)done_read;
    if (g_series == 'f') {
        it[0].label = T_FSPROBE; it[0].code = "fsprobe";
        it[1].label = T_DUMP; it[1].code = "dump";
        it[2].label = T_BACK; it[2].code = "back";
        *n = 3;
    } else {
        it[0].label = T_DUMP; it[0].code = "dump";
        it[1].label = T_BACK; it[1].code = "back";
        *n = 2;
    }
}

static int run(void) {
    item main_it[12], settings_it[4], toggle_it[12], confirm_it[8];
    const item *items;
    int n, pid, rc, i, nccs = 0, done_read = 0, write_asked = 0, reboot_now = 0;
    int in_settings = 0, in_toggles = 0, layout_known = 0, have_sampler = 0, recovered = 0;
    im_u32 base = 0;
    char path[40];
    const char *which = "";
    knob_t k;
    im_menu m;
    screen s;
    static sampler smp;
    im_io sio;
    unsigned long idle0, check0;
    int nturns = 0, sfd = -1;

    fill_main(main_it, 0, 1, &n);
    fill_settings(settings_it, 0, &n);
    fill_main(main_it, 0, 1, &n);

    memset(&k, 0, sizeof k);
    memset(&s, 0, sizeof s);
    message(T_TITLE, T_LOADING, T_SUB, 0);
    pid = hmi_pid(&base);
    if (pid <= 0) return give_up("codingmenu.hmi.not_running", T_HMI_NOT_FOUND);
    say("HmiMain pid %d at 0x%08x", pid, base);
    sprintf(path, "/proc/%d/as", pid);
    if ((k.fd = open(path, O_RDWR)) < 0) return give_up("codingmenu.hmi.no_access", T_HMI_NO_ACCESS);
    k.io.ctx = &k.fd; k.io.rd = as_rd; k.io.wr = as_wr;
    read_hu_info();
    g_layout_known = 0;
    if ((rc = im_layout_read(&k.io, base, &k.l, &which)) == IM_OK) {
        layout_known = 1;
        g_layout_known = 1;
        say("layout: CCS gate +0x%x proxy +0x%x turn +0x%x push +0x%x vals +0x%x range +0x%x",
            k.l.k[IM_KIND_CCS].gate, k.l.k[IM_KIND_CCS].proxy,
            k.l.k[IM_KIND_CCS].m_turn, k.l.k[IM_KIND_CCS].m_push,
            k.l.k[IM_KIND_CCS].vals, k.l.k[IM_KIND_CCS].range);
    } else {
        say("layout: code %d at %s", rc, which);
        say("SETTINGS_ONLY unknown_hmimain=1 read_unavailable=1 write_unavailable=1");
        if (cm_ccs_layout_ready(&k.l) || recover_ccs_layout(&k.io, k.fd, base, &k.l) == IM_OK)
            recovered = 1;
        else
            say("recover: CCS layout unavailable");
    }
    if (layout_known || recovered) {
        if (find_controllers(&k.io, k.fd, &k.l, k.c, &k.n) != IM_OK) {
            if (layout_known) {
                close(k.fd);
                return give_up("codingmenu.ctrl.not_found", T_CTRL_NOT_FOUND);
            }
            say("SETTINGS_ONLY controller_not_found");
            k.n = 0;
        } else {
            for (i = 0; i < k.n; i++) {
                if (im_read_knob(&k.io, &k.l, &k.c[i]) != IM_OK) say("controller %d: knob read errno %d", i, errno);
                say("controller %d at 0x%08x gate %u", i, k.c[i].obj, k.c[i].gate0);
                if (k.c[i].kind == IM_KIND_CCS) nccs++;
            }
            if (!nccs) {
                if (layout_known) {
                    close(k.fd);
                    return give_up("codingmenu.ctrl.not_found", T_CTRL_NOT_FOUND);
                }
                say("SETTINGS_ONLY no_ccs");
                k.n = 0;
            }
        }
    }
    if (k.n && layout_known) {
        int mute_ok = 1;
        for (i = 0; i < k.n; i++) {
            if ((rc = im_mute(&k.io, &k.c[i])) != IM_OK) {
                mute_ok = 0;
                break;
            }
        }
        if (!mute_ok) {
            unmute_all(&k.io, k.c, k.n);
            close(k.fd);
            return give_up("codingmenu.ctrl.mute_failed", T_CTRL_BUSY);
        }
        if (state_write(pid, k.c, k.n) != 0) say("ERROR state file errno %d", errno);
    } else if (k.n) {
        say("SETTINGS_ONLY mute_skipped recovered_layout=1");
    }
    if (k.n) {
        sio.ctx = &sfd; sio.rd = as_rd; sio.wr = as_wr;
        sfd = -1;
        if ((sfd = open(path, O_RDONLY)) < 0 || (rc = sampler_start(&smp, &sio, &k.l, k.c, k.n)) != 0) {
            if (sfd >= 0) close(sfd);
            unmute_all(&k.io, k.c, k.n);
            if (layout_known) {
                close(k.fd);
                return give_up("codingmenu.ctrl.thread_failed", T_CTRL_CANNOT_READ);
            }
            say("SETTINGS_ONLY knob_thread_failed");
            sfd = -1;
        } else {
            have_sampler = 1;
        }
    }

    fill_main(main_it, 0, layout_known, &n);
    items = main_it;
    menu_fill(&s, items, n);
    if (!layout_known) im_copy(s.line1, T_HMI_UNKNOWN, sizeof s.line1);
    im_menu_init(&m, n);
    show(&s);
    if (have_sampler) sampler_restart(&smp);
    idle0 = check0 = now_ms();
    for (;;) {
        int r = IM_MENU_NONE;
        im_event e;
        if (g_stop) { say("stopped by a signal"); break; }
        if (!stick_present()) { say("stick removed"); break; }
        if (have_sampler && flag_get(&smp.mx, &smp.failed)) {
            say("controller %d: knob read errno %d", smp.failed - 1, smp.err);
            sampler_end(&smp);
            close(sfd);
            have_sampler = 0;
            unmute_all(&k.io, k.c, k.n);
            if (layout_known) {
                close(k.fd);
                return give_up("codingmenu.ctrl.read_failed", T_CTRL_LOST);
            }
            say("SETTINGS_ONLY knob_lost");
        }
        while (have_sampler && r != IM_MENU_CHOSEN && sampler_next(&smp, &e)) {
            int ri = im_menu_feed(&m, e.c, e.pos, e.push);
            if (nturns < LOG_TURNS) {
                nturns++;
                say("controller %d: knob %d, push %d%s", e.c, e.pos, e.push,
                    ri == IM_MENU_MOVED ? ": moved" : ri == IM_MENU_CHOSEN ? ": pressed" : "");
            }
            if (ri != IM_MENU_NONE) r = ri;
        }
        if (r != IM_MENU_NONE) idle0 = now_ms();
        if (r == IM_MENU_CHOSEN) {
            const char *code = items[m.sel].code;
            say("chosen: %s", items[m.sel].label);
            if (!strcmp(code, "read")) {
                if (!layout_known) {
                    s.err = 1;
                    im_copy(s.line1, T_HMI_UNKNOWN, sizeof s.line1);
                    say("READ_SKIPPED unknown_hmimain");
                } else if (do_read(&s, &k, &check0) == 0) {
                    done_read = 1;
                    write_asked = 0;
                    in_settings = 0;
                    in_toggles = 1;
                    s.nval = 0;
                    fill_main(main_it, 1, layout_known, &n);
                    items = main_it;
                    if (g_series != 'e' && g_series != 'f') {
                        char why[64];
                        s.err = 1;
                        route_why_line(why, (int)sizeof why);
                        im_copy(s.line1, why, sizeof s.line1);
                    } else {
                        s.err = 0;
                        im_copy(s.line1, "", sizeof s.line1);
                    }
                } else {
                    done_read = 0;
                    write_asked = 0;
                    in_settings = 0;
                    in_toggles = 0;
                    fill_main(main_it, 0, layout_known, &n);
                    items = main_it;
                    s.err = 1;
                    im_copy(s.line1, T_READ_FAILED, sizeof s.line1);
                }
            } else if (!strcmp(code, "dump")) {
                rc = do_dump(&k, &check0);
                in_settings = 1;
                fill_settings(settings_it, layout_known && done_read && g_have_hmi, &n);
                items = settings_it;
                if (rc == 0) {
                    s.err = 0;
                    im_copy(s.line1, T_DUMP_OK, sizeof s.line1);
                } else {
                    s.err = 1;
                    im_copy(s.line1, T_DUMP_FAIL, sizeof s.line1);
                }
            } else if (!strcmp(code, "settings")) {
                write_asked = 0;
                in_settings = 1;
                fill_settings(settings_it, layout_known && done_read && g_have_hmi, &n);
                items = settings_it;
                if (!layout_known) {
                    s.err = 0;
                    im_copy(s.line1, T_HMI_UNKNOWN, sizeof s.line1);
                    say("SETTINGS_OPEN dump_available=1 unknown_hmimain=1");
                } else if (!done_read || !g_have_hmi) {
                    s.err = 0;
                    im_copy(s.line1, "", sizeof s.line1);
                    say("SETTINGS_OPEN no_read dump_available=1");
                } else {
                    s.err = 0;
                    if (g_series != 'e' && g_series != 'f' && done_read) {
                        char why[64];
                        s.err = 1;
                        route_why_line(why, (int)sizeof why);
                        im_copy(s.line1, why, sizeof s.line1);
                    } else
                        im_copy(s.line1, "", sizeof s.line1);
                    say("SETTINGS_OPEN series=%c "
                        "fsprobe_available=%d dump_available=1 route_why=%s",
                        g_series ? g_series : '?',
                        g_series == 'f' ? 1 : 0,
                        (g_series == 'e' || g_series == 'f') ? "-" :
                        (g_route_why[0] ? g_route_why : "missing"));
                }
            } else if (!strcmp(code, "fsprobe")) {
                char dir[300], result[320], line[160];
                char *pargs[7];
                FILE *f;
                int fs_read_ok = 0;

                write_asked = 0;
                in_settings = 1;
                if (access(PROBEBIN, X_OK) != 0) {
                    s.err = 1;
                    im_copy(s.line1, T_TOOL_MISSING, sizeof s.line1);
                    say("FSPROBE tool_missing");
                } else {
                    message(T_TITLE, T_PROBING, T_SUB, 0);
                    knob_keep(&k, &check0);
                    if (snprintf(dir, sizeof dir, "%s/fsprobe", g_run)
                        >= (int)sizeof dir) {
                        s.err = 1;
                        im_copy(s.line1, T_FSPROBE_FAIL, sizeof s.line1);
                    } else {
                        mkdir_one(dir);
                        snprintf(result, sizeof result, "%s/result.txt", dir);
                        unlink(result);
                        pargs[0] = (char *)PROBEBIN;
                        pargs[1] = (char *)HOST;
                        pargs[2] = (char *)PORT;
                        pargs[3] = (char *)TIMEOUT;
                        pargs[4] = dir;
                        pargs[5] = (char *)"read";
                        pargs[6] = 0;
                        say("FSPROBE_BEGIN host=%s port=%s mode=read", HOST, PORT);
                        rc = run_tool(PROBEBIN, pargs);
                        say("FSPROBE_RC %d", rc);
                        im_copy(s.line1, T_FSPROBE_FAIL, sizeof s.line1);
                        f = fopen(result, "r");
                        if (f != NULL) {
                            while (fgets(line, sizeof line, f) != NULL) {
                                if (strncmp(line,
                                    "FSRESULT READ_OK", 16) == 0)
                                    fs_read_ok = 1;
                                if (strncmp(line, "PROBE_RESULT ", 13) == 0) {
                                    const char *tok = line + 13;
                                    if (strncmp(tok, "UNLOCKED", 8) == 0)
                                        im_copy(s.line1, T_FSPROBE_UNLOCKED,
                                            sizeof s.line1);
                                    else if (strncmp(tok, "LOCKED", 6) == 0 ||
                                        strncmp(tok, "NO_SEED", 7) == 0 ||
                                        strncmp(tok, "NO_SESSION", 10) == 0)
                                        im_copy(s.line1, T_FSPROBE_LOCKED,
                                            sizeof s.line1);
                                    else if (strncmp(tok, "NO_REPLY", 8) == 0)
                                        im_copy(s.line1, T_FSPROBE_NOREPLY,
                                            sizeof s.line1);
                                }
                            }
                            fclose(f);
                        }
                        if (fs_read_ok)
                            im_copy(s.line1, T_FSPROBE_READOK,
                                sizeof s.line1);
                        if (rc == 127)
                            im_copy(s.line1, T_TOOL_MISSING,
                                sizeof s.line1);
                        say("FSPROBE_DONE verdict=%s fs_read_ok=%d",
                            s.line1, fs_read_ok);
                        s.err = (strncmp(s.line1, T_FSPROBE_FAIL,
                            (int)sizeof T_FSPROBE_FAIL - 1) == 0 ||
                            strncmp(s.line1, T_FSPROBE_NOREPLY,
                            (int)sizeof T_FSPROBE_NOREPLY - 1) == 0) ? 1 : 0;
                    }
                    fill_settings(settings_it,
                        layout_known && done_read && g_have_hmi, &n);
                    items = settings_it;
                    menu_fill(&s, items, n);
                    show(&s);
                }
            } else if (!strcmp(code, "toggle-param")) {
                int pi = m.sel;
                if (!in_toggles || !done_read || !g_have_hmi || pi < 0 || pi >= CM_NVALS) {
                    s.err = 1;
                    im_copy(s.line1, T_NO_READ, sizeof s.line1);
                } else {
                    if (g_choice[pi] == 1)
                        g_choice[pi] = 0;
                    else
                        g_choice[pi] = 1;
                    cm_format_choices(g_choice, g_choice_spec,
                        (int)sizeof g_choice_spec);
                    s.nval = 0;
                    fill_toggles(toggle_it, &n);
                    items = toggle_it;
                    s.err = 0;
                    im_copy(s.line1, "", sizeof s.line1);
                    say("CHOICE %s %s spec=%s", cm_name6(pi),
                        g_choice[pi] ? "aktiv" : "nicht_aktiv",
                        g_choice_spec);
                }
            } else if (!strcmp(code, "ask-choices")) {
                g_write_choices = 1;
                if (!layout_known) {
                    s.err = 1;
                    im_copy(s.line1, T_HMI_UNKNOWN, sizeof s.line1);
                    say("WRITE_SKIPPED unknown_hmimain");
                } else if (g_series != 'e' && g_series != 'f') {
                    char why[64];
                    s.err = 1;
                    route_why_line(why, (int)sizeof why);
                    im_copy(s.line1, why, sizeof s.line1);
                    say("WRITE_SKIPPED series_unknown (run READ again) why=%s",
                        g_route_why[0] ? g_route_why : "missing");
                    s.nval = 0;
                    fill_toggles(toggle_it, &n);
                    items = toggle_it;
                    in_toggles = 1;
                } else if (!done_read || !g_have_hmi) {
                    s.err = 1;
                    im_copy(s.line1, T_NO_READ, sizeof s.line1);
                    say("WRITE_SKIPPED no_read");
                } else if (!cm_choices_needed(g_hmi, CM_HMI_LEN, g_choice)) {
                    s.err = 0;
                    im_copy(s.line1, T_ALREADY, sizeof s.line1);
                    say("WRITE_SKIPPED choices_match");
                    s.nval = 0;
                    fill_toggles(toggle_it, &n);
                    items = toggle_it;
                    in_toggles = 1;
                } else {
                    int nchg, ci;
                    write_asked = 1;
                    nchg = cm_fill_changes(g_hmi, g_choice, g_change_label);
                    s.nval = 0;
                    fill_confirm(confirm_it, nchg, &n);
                    items = confirm_it;
                    for (ci = 0; ci < nchg; ci++)
                        say("WRITE_CONFIRM %s", g_change_label[ci]);
                    s.err = 0;
                    im_copy(s.line1, T_ASK_CHOICES, sizeof s.line1);
                    say("WRITE_ASK choices %s", g_choice_spec);
                }
            } else if (!strcmp(code, "confirm-line")) {
                s.err = 0;
                im_copy(s.line1, T_ASK_CHOICES, sizeof s.line1);
            } else if (!strcmp(code, "back")) {
                s.err = 0;
                im_copy(s.line1, "", sizeof s.line1);
                if (write_asked) {
                    in_toggles = 1;
                    in_settings = 0;
                    s.nval = 0;
                    fill_toggles(toggle_it, &n);
                    items = toggle_it;
                } else if (in_settings) {
                    in_settings = 0;
                    in_toggles = done_read ? 1 : 0;
                    s.nval = 0;
                    fill_main(main_it, done_read, layout_known, &n);
                    items = main_it;
                } else {
                    fill_main(main_it, done_read, layout_known, &n);
                    items = main_it;
                }
                write_asked = 0;
                g_write_choices = 0;
            } else if (!strcmp(code, "write")) {
                if (!layout_known) {
                    s.err = 1;
                    im_copy(s.line1, T_HMI_UNKNOWN, sizeof s.line1);
                    say("WRITE_SKIPPED unknown_hmimain");
                    write_asked = 0;
                    in_settings = 0;
                    fill_main(main_it, 0, 0, &n);
                    items = main_it;
                } else if (!done_read || !write_asked) {
                    s.err = 1;
                    im_copy(s.line1, T_NO_READ, sizeof s.line1);
                    say("WRITE_SKIPPED no_read");
                    write_asked = 0;
                    in_settings = 0;
                    fill_main(main_it, done_read, layout_known, &n);
                    items = main_it;
                } else {
                    rc = do_write(&s, &k, &check0);
                    write_asked = 0;
                    in_settings = 0;
                    in_toggles = 0;
                    g_write_choices = 0;
                    if (rc == 0) {
                        s.err = 0;
                        im_copy(s.line1, T_REBOOTING, sizeof s.line1);
                        fill_main(main_it, 1, layout_known, &n);
                        items = main_it;
                        menu_fill(&s, items, n);
                        show(&s);
                        if (mark_reboot("aktiv") == 0) {
                            reboot_now = 1;
                            say("VERIFY_OK reboot_allowed");
                            break;
                        }
                        s.err = 1;
                        im_copy(s.line1, T_WRITE_FAILED, sizeof s.line1);
                    } else if (rc == 1) {
                        s.err = 0;
                        im_copy(s.line1, T_ALREADY, sizeof s.line1);
                    } else if (rc == 3) {
                        s.err = 1;
                        im_copy(s.line1, T_WRITE_REFUSED, sizeof s.line1);
                    } else if (s.nval == CM_NVALS) {
                        s.err = 1;
                        im_copy(s.line1, T_VERIFY_FAIL, sizeof s.line1);
                    } else {
                        s.err = 1;
                        im_copy(s.line1, T_WRITE_FAILED, sizeof s.line1);
                    }
                    s.nval = 0;
                    in_toggles = 1;
                    fill_main(main_it, 1, layout_known, &n);
                    items = main_it;
                }
            } else {
                break;
            }
            menu_fill(&s, items, n);
            im_menu_init(&m, n);
            show(&s);
            if (have_sampler) sampler_restart(&smp);
            idle0 = now_ms();
        }
        if (m.sel != s.sel) { s.sel = m.sel; show(&s); }
        if (now_ms() - idle0 > MENU_IDLE_S * 1000UL) { say("no input for %d s: close", MENU_IDLE_S); break; }
        knob_keep(&k, &check0);
        usleep(POLL_US);
    }
    if (have_sampler) {
        sampler_end(&smp);
        close(sfd);
    }
    unmute_all(&k.io, k.c, k.n);
    close(k.fd);
    if (reboot_now) {
        message(T_TITLE, T_REBOOTING, T_SUB, 0);
        sleep(2);
        return 4;
    }
    message(T_TITLE, T_DONE, "Eject the stick", 0);
    sleep(3);
    return 0;
}

int main(int argc, char **argv) {
    int rc, prc;
    struct sched_param sp;
    g_log = fopen(LOGF, "a");
    say("=== codingmenu");
    say("EWESB %s", T_VER);
    say("reboot_only_after_verified_write=1");
    say("diag_host=127.0.0.1");
    say("diag_port=6801");
    say("write_only_after_read_choice=1");
    if (argc == 2 && !strcmp(argv[1], "restore")) {
        rc = restore();
        if (g_log) fclose(g_log);
        return rc;
    }
    unlink(REBOOTF);
    if (argc != 2 || !argv[1][0] || strlen(argv[1]) >= sizeof g_run) {
        say("USAGE codingmenu run_dir|restore");
        if (g_log) fclose(g_log);
        return 2;
    }
    strcpy(g_run, argv[1]);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);
    memset(&sp, 0, sizeof sp);
    sp.sched_priority = PRIO;
    prc = pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    if (prc) say("priority left as it was: %d", prc);
    if (screen_open() != 0) {
        say("ERROR codingmenu.screen.failed");
        screen_close();
        if (g_log) fclose(g_log);
        return 2;
    }
    if (access(READBIN, X_OK) != 0 || access(WRITEAKTIV, X_OK) != 0) {
        say("ERROR tool missing");
        message(T_TITLE, T_TOOL_MISSING, "", 1);
        sleep(HOLD_S);
        screen_close();
        if (g_log) fclose(g_log);
        return 2;
    }
    rc = run();
    screen_close();
    say("exit %d", rc);
    say(rc == 4 ? "reboot_marked=1" : "reboot_marked=0");
    if (g_log) fclose(g_log);
    return rc;
}
