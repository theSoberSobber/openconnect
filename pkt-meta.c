/*
 * Per-packet application attribution for CSTP.
 *
 * When the gateway negotiated `X-CSTP-Metadata: tlv1`, every packet read from
 * the tun device gets a metadata container prepended to its payload, ahead of
 * the IP packet. The container format lives in cstp-meta.c; this file decides
 * what goes in it and keeps the flow -> UID cache.
 *
 * The UID comes from the client (on Android, ConnectivityManager
 * getConnectionOwnerUid via onLookupUid()), resolved once per flow. Where no
 * lookup is available, packets still carry source port and protocol, and the
 * UID is explicitly marked unknown, so flows remain groupable.
 *
 * Set OPENCONNECT_NO_CSTP_META to disable prepending.
 */

#include <config.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>

#include "openconnect-internal.h"
#include "cstp-meta.h"

struct flow_ent {
	int proto;
	unsigned short sport;
	unsigned int uid;
	time_t stamp;
};

#define FLOW_CACHE_SIZE 256

static struct flow_ent flow_cache[FLOW_CACHE_SIZE];
static int enabled = -1;

static int meta_enabled(void)
{
	if (enabled < 0)
		enabled = (getenv("OPENCONNECT_NO_CSTP_META") ? 0 : 1);
	return enabled;
}

static unsigned int uid_for_flow(struct openconnect_info *vpninfo, int proto,
				 unsigned short sport,
				 const unsigned char *src, int src_len,
				 const unsigned char *dst, int dst_len, int dport)
{
	struct flow_ent *ent;
	time_t now = time(NULL);
	unsigned int uid = CSTP_UID_UNKNOWN;
	int slot = (int)(((unsigned)proto * 31u) + sport) % FLOW_CACHE_SIZE;

	ent = &flow_cache[slot];
	if (ent->proto == proto && ent->sport == sport && now - ent->stamp < 60)
		return ent->uid;

	if (vpninfo->uid_lookup) {
		int u = vpninfo->uid_lookup(vpninfo->cbdata, proto, src, src_len, sport,
					    dst, dst_len, dport);
		if (u >= 0)
			uid = (unsigned int)u;
	}

	ent->proto = proto;
	ent->sport = sport;
	ent->uid = uid;
	ent->stamp = now;
	return uid;
}

/*
 * Returns the new packet length, or the original length when the packet is
 * not ours to annotate (not IP, not negotiated, no room).
 */
int oc_cstp_meta_prepend(struct openconnect_info *vpninfo, unsigned char *pkt, int len, int alloc)
{
	unsigned char meta[CSTP_META_MAX];
	struct cstp_meta m;
	const unsigned char *src = NULL, *dst = NULL;
	int src_len = 0, dst_len = 0;
	int proto, off, l4len, sport = 0, dport = 0;
	int family, metalen;

	if (!vpninfo->cstp_metadata || !meta_enabled())
		return len;
	if (len < 20)
		return len;

	family = pkt[0] >> 4;
	if (family == 4) {
		int ihl = (pkt[0] & 0x0f) * 4;

		if (ihl < 20 || len < ihl + 4)
			return len;
		proto = pkt[9];
		off = ihl;
		src = pkt + 12;
		dst = pkt + 16;
		src_len = dst_len = 4;
	} else if (family == 6) {
		int next, guard = 0;

		if (len < 44)
			return len;
		next = pkt[6];
		off = 40;
		while ((next == 0 || next == 43 || next == 60) && guard++ < 8) {
			if (off + 8 > len)
				return len;
			next = pkt[off];
			off += (pkt[off + 1] + 1) * 8;
		}
		proto = next;
		if (off + 4 > len)
			return len;
		src = pkt + 8;
		dst = pkt + 24;
		src_len = dst_len = 16;
	} else {
		return len;
	}

	if (proto == IPPROTO_TCP)
		l4len = ((pkt[off + 12] >> 4) & 0x0f) * 4;
	else if (proto == IPPROTO_UDP)
		l4len = 8;
	else
		l4len = 0;

	if (l4len >= 4 && off + 4 <= len) {
		sport = (pkt[off] << 8) | pkt[off + 1];
		dport = (pkt[off + 2] << 8) | pkt[off + 3];
	}

	cstp_meta_init(&m, meta, (int)sizeof(meta));
	cstp_meta_add_u32(&m, CSTP_ATTR_UID,
			  uid_for_flow(vpninfo, proto, (unsigned short)sport,
				       src, src_len, dst, dst_len, dport));
	cstp_meta_add_u8(&m, CSTP_ATTR_PROTO, proto);
	if (l4len >= 4)
		cstp_meta_add_u16(&m, CSTP_ATTR_SPORT, (unsigned short)sport);

	metalen = cstp_meta_finish(&m);
	if (metalen <= 0 || len + metalen > alloc)
		return len;

	memmove(pkt + metalen, pkt, (size_t)len);
	memcpy(pkt, meta, (size_t)metalen);
	return len + metalen;
}
