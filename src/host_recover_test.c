/* Host check for CCS object recovery. Not for the CIC. */
#include <stdio.h>
#include <string.h>
#include "codingmenu_recover.h"

static int fail;
static unsigned char mem[0x23000];

static int
mem_rd(void *c, im_u32 a, void *b, im_u32 n)
{
	(void)c;
	if (a + n > sizeof mem) return -1;
	memcpy(b, mem + a, n);
	return (int)n;
}

static int
mem_wr(void *c, im_u32 a, const void *b, im_u32 n)
{
	(void)c;
	(void)a;
	(void)b;
	(void)n;
	return -1;
}

static void
put32(im_u32 a, im_u32 v)
{
	mem[a] = (unsigned char)v;
	mem[a + 1] = (unsigned char)(v >> 8);
	mem[a + 2] = (unsigned char)(v >> 16);
	mem[a + 3] = (unsigned char)(v >> 24);
}

static void
ok(const char *msg)
{
	printf("OK %s\n", msg);
}

static void
bad(const char *msg)
{
	printf("FAIL %s\n", msg);
	fail = 1;
}

static void
setup_vt(im_layout *l)
{
	memset(l, 0, sizeof *l);
	l->k[IM_KIND_CCS].vt_ctrl = 0x11111111u;
	l->k[IM_KIND_CCS].vt_turn = 0x22222222u;
	l->k[IM_KIND_CCS].vt_push = 0x33333333u;
}

int
main(void)
{
	im_io io;
	im_layout l;
	im_u32 obj = 0x100, proxy = 0x20000;

	io.ctx = 0;
	io.rd = mem_rd;
	io.wr = mem_wr;

	memset(mem, 0, sizeof mem);
	setup_vt(&l);
	put32(obj, 0x11111111u);
	put32(obj + 0x10, 4);          /* gate, power mode */
	put32(obj + 0x14, proxy);      /* proxy pointer */
	put32(proxy + 0x754, 0x22222222u);
	put32(proxy + 0x7e8, 0x33333333u);

	if (!cm_recover_ccs_object(&io, obj, &l)) bad("recover 1123 object");
	else ok("recover 1123 object");
	if (l.k[IM_KIND_CCS].proxy != 0x14) bad("1123 proxy offset");
	else ok("1123 proxy offset");
	if (l.k[IM_KIND_CCS].gate != 0x10) bad("1123 gate offset");
	else ok("1123 gate offset");
	if (l.k[IM_KIND_CCS].m_turn != 0x754) bad("1123 turn member");
	else ok("1123 turn member");
	if (l.k[IM_KIND_CCS].m_push != 0x7e8) bad("1123 push member");
	else ok("1123 push member");
	if (l.k[IM_KIND_CCS].vals != 0x7c) bad("1123 vals");
	else ok("1123 vals");
	if (l.k[IM_KIND_CCS].range != 0x28) bad("1123 range");
	else ok("1123 range");
	if (!cm_ccs_layout_ready(&l)) bad("1123 layout ready");
	else ok("1123 layout ready");

	memset(&l.k[IM_KIND_CCS].gate, 0, sizeof l.k[IM_KIND_CCS].gate);
	l.k[IM_KIND_CCS].gate = 0;
	if (cm_ccs_layout_ready(&l)) bad("zero gate should not be ready");
	else ok("zero gate refused");

	memset(mem, 0, sizeof mem);
	setup_vt(&l);
	put32(obj, 0x11111111u);
	put32(obj + 0x1c, 4);
	put32(obj + 0x20, proxy);
	put32(proxy + 0x1620, 0x22222222u);
	put32(proxy + 0x17ec, 0x33333333u);
	if (!cm_recover_ccs_object(&io, obj, &l)) bad("recover B0909 object");
	else ok("recover B0909 object");
	if (l.k[IM_KIND_CCS].proxy != 0x20) bad("B0909 proxy offset");
	else ok("B0909 proxy offset");
	if (l.k[IM_KIND_CCS].gate != 0x1c) bad("B0909 gate offset");
	else ok("B0909 gate offset");
	if (l.k[IM_KIND_CCS].m_turn != 0x1620) bad("B0909 turn member");
	else ok("B0909 turn member");
	if (l.k[IM_KIND_CCS].m_push != 0x17ec) bad("B0909 push member");
	else ok("B0909 push member");
	if (l.k[IM_KIND_CCS].vals != 0x1b4) bad("B0909 vals");
	else ok("B0909 vals");
	if (l.k[IM_KIND_CCS].range != 0x28) bad("B0909 range");
	else ok("B0909 range");
	if (!cm_ccs_layout_ready(&l)) bad("B0909 layout ready");
	else ok("B0909 layout ready");

	memset(mem, 0, sizeof mem);
	setup_vt(&l);
	put32(obj, 0x11111111u);
	put32(obj + 0x10, 4);
	put32(obj + 0x14, proxy);
	put32(proxy + 0x74c, 0x22222222u);
	put32(proxy + 0x7e0, 0x33333333u);
	if (!cm_recover_ccs_object(&io, obj, &l)) bad("recover 0947B object");
	else ok("recover 0947B object");
	if (l.k[IM_KIND_CCS].vals != 0x7c) bad("0947B vals");
	else ok("0947B vals");
	if (l.k[IM_KIND_CCS].range != 0) bad("0947B range stays unread");
	else ok("0947B range stays unread");

	memset(mem, 0, sizeof mem);
	setup_vt(&l);
	put32(obj, 0x11111111u);
	if (cm_recover_ccs_object(&io, obj, &l)) bad("empty object should fail");
	else ok("empty object refused");

	memset(mem, 0, sizeof mem);
	setup_vt(&l);
	put32(obj, 0x11111111u);
	put32(obj + 0x10, 4);
	put32(obj + 0x14, proxy);
	put32(proxy + 0x754, 0x22222222u);
	put32(proxy + 0x748, 0x33333333u);
	if (cm_recover_ccs_object(&io, obj, &l)) bad("push before turn should fail");
	else ok("push before turn refused");

	return fail ? 1 : 0;
}
