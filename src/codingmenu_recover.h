/* codingmenu_recover.h: CCS knob layout from a live controller object.
 * Used only when im_layout_read() cannot parse HmiMain handler code.
 * Reads .dynsym vtables and the controller object. Does not search for a
 * build string, and does not write HmiMain. Recovery fills vals and range
 * the same way as the pr2 layout reader. It does not set layout_known. C89. */
#ifndef CODINGMENU_RECOVER_H
#define CODINGMENU_RECOVER_H

#include "codingmenu_core.h"

static int
cm_ccs_layout_ready(const im_layout *l)
{
	const im_kind *k;
	if (!l) return 0;
	k = &l->k[IM_KIND_CCS];
	return k->vt_ctrl && k->vt_turn && k->vt_push && k->gate && k->proxy &&
	       k->m_turn && k->m_push && k->m_push > k->m_turn &&
	       (k->vals == IM_CCS_VALUES || k->vals == IM_CCS_VALUES_0920E);
}

/* Fill CCS vtables from .dynsym. Handler code is not read. */
static int
cm_ccs_vtables(const im_io *io, im_u32 base, im_layout *l, const char **which)
{
	im_dynsym d;
	int rc;
	if (!io || !l) return IM_ERR_READ;
	memset(l, 0, sizeof *l);
	if (which) *which = "ELF";
	if ((rc = im_dynsym_open(io, base, &d)) != IM_OK) return rc;
	return im_vtables(io, &d, IM_SYM_CCS_CTRL, IM_SYM_CCS_TURN, IM_SYM_CCS_PUSH,
	                  &l->k[IM_KIND_CCS], which);
}

/* Inspect one CCS controller object. The first word must already be vt_ctrl.
 * Proxy is the first pointer whose target holds the turn and push members.
 * Gate is the word immediately before that proxy pointer, matching the CCS
 * objects this menu already mutes when handler code can be read. A power
 * mode such as 4 is not taken as a proxy pointer. Members are scanned in
 * 0x700..0x2000 so B0909 offsets can be found. vals is push less turn less
 * 0x18, accepted only as 0x7c or 0x1b4. Range follows the same turn-member
 * rule as im_layout_read. */
static int
cm_recover_ccs_object(const im_io *io, im_u32 obj, im_layout *l)
{
	im_kind *k;
	im_u32 off, p, m, w, gate, vals, range;
	if (!io || !l) return 0;
	k = &l->k[IM_KIND_CCS];
	if (!k->vt_turn || !k->vt_push) return 0;
	for (off = 4; off <= 0x40; off += 4) {
		im_u32 m_turn = 0, m_push = 0;
		if (im_rd32(io, obj + off, &p) || p < 0x10000u || (p & 3)) continue;
		for (m = IM_CCS_MEMBER_MIN; m < IM_CCS_MEMBER_END; m += 4) {
			if (im_rd32(io, p + m, &w)) break;
			if (!m_turn && w == k->vt_turn) m_turn = m;
			if (!m_push && w == k->vt_push) m_push = m;
			if (m_turn && m_push) break;
		}
		if (!m_turn || !m_push || m_push <= m_turn) continue;
		gate = off - 4;
		if (gate < 8) continue;
		vals = m_push - m_turn - IM_CCS_TURN_SIZE;
		if (vals == IM_CCS_VALUES)
			range = m_turn == IM_CCS_RANGE_TURN ? off + IM_CCS_RANGE : 0;
		else if (vals == IM_CCS_VALUES_0920E)
			range = m_turn == IM_CCS_RANGE_TURN_0920E ? off + IM_CCS_RANGE_0920E : 0;
		else
			continue;
		k->proxy = off;
		k->gate = gate;
		k->m_turn = m_turn;
		k->m_push = m_push;
		k->vals = vals;
		k->range = range;
		return 1;
	}
	return 0;
}

#endif
