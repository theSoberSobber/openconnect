/*
 * CSTP per-packet metadata container.
 *
 * Carries the identity of the application that sent a packet, in the payload
 * of a CSTP data packet, ahead of the IP packet itself. Only used when the
 * gateway negotiated `X-CSTP-Metadata: tlv1`; see docs/cstp-metadata.md for
 * the wire format and the reasoning.
 *
 * Layout (all integers big endian):
 *
 *   uint8  magic      0x4d ('M')
 *   uint8  version    1
 *   uint16 meta_len   total container length, including these four bytes
 *   sub-TLV...        type:u8, length:u8, value
 *   <IP packet>
 *
 * The container deliberately matches the payload of EDNS0 option 65001 used
 * by the DNS attribution path, so both carriers share one decoder.
 */

#include <config.h>

#include <string.h>

#include "cstp-meta.h"

void cstp_meta_init(struct cstp_meta *m, unsigned char *buf, int max)
{
	m->buf = buf;
	m->max = max;
	m->len = 0;
}

int cstp_meta_add(struct cstp_meta *m, int type, const void *val, int vlen)
{
	int need = 4 + m->len + 2 + vlen;

	if (vlen < 0 || vlen > 255 || type < 0 || type > 255)
		return -1;
	/* leave room for at least the smallest IP header */
	if (need + 20 > m->max)
		return -1;

	m->buf[4 + m->len] = (unsigned char)type;
	m->buf[4 + m->len + 1] = (unsigned char)vlen;
	if (vlen)
		memcpy(m->buf + 4 + m->len + 2, val, (size_t)vlen);
	m->len += 2 + vlen;
	return 0;
}

int cstp_meta_add_u32(struct cstp_meta *m, int type, unsigned int val)
{
	unsigned char v[4];

	v[0] = (val >> 24) & 0xff;
	v[1] = (val >> 16) & 0xff;
	v[2] = (val >> 8) & 0xff;
	v[3] = val & 0xff;
	return cstp_meta_add(m, type, v, 4);
}

int cstp_meta_add_u16(struct cstp_meta *m, int type, unsigned int val)
{
	unsigned char v[2];

	v[0] = (val >> 8) & 0xff;
	v[1] = val & 0xff;
	return cstp_meta_add(m, type, v, 2);
}

int cstp_meta_add_u8(struct cstp_meta *m, int type, unsigned int val)
{
	unsigned char v = (unsigned char)(val & 0xff);

	return cstp_meta_add(m, type, &v, 1);
}

/* Fill in the header. Returns the total container length, or -1. */
int cstp_meta_finish(struct cstp_meta *m)
{
	int total = 4 + m->len;

	if (total > m->max || total > 0xffff)
		return -1;

	m->buf[0] = CSTP_META_MAGIC;
	m->buf[1] = CSTP_META_VERSION;
	m->buf[2] = (total >> 8) & 0xff;
	m->buf[3] = total & 0xff;
	return total;
}

/*
 * If buf starts with a plausible container, return its length (which is also
 * the offset of the IP packet). Returns 0 when the packet carries no
 * container, and -1 when a container is present but malformed.
 */
int cstp_meta_len(const unsigned char *buf, int len)
{
	int metalen;
	int off;

	if (len < 4 || buf[0] != CSTP_META_MAGIC)
		return 0;
	if (buf[1] != CSTP_META_VERSION)
		return -1;

	metalen = (buf[2] << 8) | buf[3];
	if (metalen < 4 || metalen > len)
		return -1;

	/* Walk the sub-TLVs so a malformed block is rejected here rather than
	 * being handed on as if it were part of the packet. */
	off = 4;
	while (off < metalen) {
		int vlen;

		if (off + 2 > metalen)
			return -1;
		vlen = buf[off + 1];
		if (off + 2 + vlen > metalen)
			return -1;
		off += 2 + vlen;
	}

	return metalen;
}

int cstp_meta_walk(const unsigned char *buf, int metalen,
		   int (*cb)(void *priv, int type, const unsigned char *val, int vlen),
		   void *priv)
{
	int off = 4;

	if (metalen < 4)
		return -1;

	while (off + 2 <= metalen) {
		int type = buf[off];
		int vlen = buf[off + 1];

		if (off + 2 + vlen > metalen)
			return -1;
		if (cb && cb(priv, type, buf + off + 2, vlen) < 0)
			return -1;
		off += 2 + vlen;
	}
	return 0;
}
