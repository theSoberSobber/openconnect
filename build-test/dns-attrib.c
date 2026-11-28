/*
 * Per-application DNS attribution for OpenConnect (Android).
 *
 * The Android client knows which application owns an outbound socket, but
 * that knowledge normally dies at the tun device: by the time a packet is
 * read from the tun it is just an IP packet. This file stamps that
 * knowledge onto the DNS queries themselves so that it survives the tunnel
 * and is visible to whatever receives the query on the far side.
 *
 * A query is modified on its way into the tunnel by appending one EDNS(0)
 * option (RFC 6891). Option code 65001 is in the "local/experimental use"
 * range, and RFC 6891 requires resolvers to ignore options they do not
 * understand, so stock resolvers, forwarders and ocserv are unaffected:
 * they see a slightly larger query and answer it as usual. Anything that
 * does understand the option can read the attribution without any change
 * to the tunnel or the server.
 *
 * Wire format of option 65001 ("OCAT"): a small versioned container of
 * sub-TLVs, so that new attributes never need new wire plumbing.
 *
 *   uint8   version            currently 1
 *   uint8   flags              reserved, 0
 *   sub-TLV...                 type:u8, length:u8, value
 *
 * Attribute types defined so far:
 *
 *   1  uid         uint32, network order; 0xffffffff = unknown
 *   2  protocol    uint8, 6 = TCP, 17 = UDP
 *   3  sport       uint16, network order; client-side port of the query
 *   4  appname     utf-8 Android package name, when known
 *
 * Types 5..127 are free for future use; a receiver must skip types it does
 * not know (that is what makes this equivalent to a GENEVE option set
 * rather than a bespoke header), and unused option codes stay unassigned.
 *
 * UIDs are resolved from /proc/net/{tcp,udp}{,6} and cached per
 * (protocol, port). When the lookup fails the query is still tagged, with
 * uid 0xffffffff, so queries remain groupable by flow.
 *
 * Set OPENCONNECT_NO_DNS_ATTRIB in the environment to disable rewriting.
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>

#include "openconnect-internal.h"

#define DNS_PORT			53
#define DNS_OPT_ATTRIB		65001
#define DNS_ATTRIB_VERSION	1
#define DNS_ATTRIB_UID_UNKNOWN	0xffffffffu

#define DNS_HEADER_LEN		12
#define DNS_TYPE_OPT		41
#define DNS_CLASS_EDNS		1232	/* conventional advertised UDP payload size */
#define DNS_MAX_TTL		60

struct uid_cache_ent {
	int proto;
	unsigned short port;
	unsigned int uid;
	time_t stamp;
};

#define UID_CACHE_SIZE 256
static struct uid_cache_ent uid_cache[UID_CACHE_SIZE];

static int enabled = -1;

static int dns_attrib_enabled(void)
{
	if (enabled < 0)
		enabled = (getenv("OPENCONNECT_NO_DNS_ATTRIB") ? 0 : 1);
	return enabled;
}

/* ------------------------------------------------------------------ */
/* UID resolution                                                      */

/*
 * Parse one /proc/net/{tcp,udp} table and return the UID owning a socket
 * with the given local port. Format:
 *
 *   sl  local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid ...
 */
static int read_proc_uid(const char *path, unsigned short port, unsigned int *uid)
{
	char line[512];
	FILE *fp;
	int found = 0;

	fp = fopen(path, "re");
	if (!fp)
		return 0;

	/* skip the header line */
	if (!fgets(line, sizeof(line), fp)) {
		fclose(fp);
		return 0;
	}

	while (fgets(line, sizeof(line), fp)) {
		char *field[9];
		char *p = line;
		char *colon;
		int n = 0;

		while (n < 9 && *p) {
			while (*p == ' ' || *p == '\t')
				p++;
			if (!*p || *p == '\n')
				break;
			field[n++] = p;
			while (*p && *p != ' ' && *p != '\t' && *p != '\n')
				p++;
			if (*p)
				*p++ = '\0';
		}
		if (n < 8)
			continue;

		/* field[1] is LOCAL_ADDRESS, i.e. HEXADDR:PORT */
		colon = strrchr(field[1], ':');
		if (!colon)
			continue;
		if (strtoul(colon + 1, NULL, 16) != port)
			continue;

		*uid = (unsigned int)strtoul(field[7], NULL, 10);
		found = 1;
		break;
	}
	fclose(fp);
	return found;
}

static unsigned int uid_for_flow(struct openconnect_info *vpninfo, int proto,
				 unsigned short port,
				 const unsigned char *src, int src_len,
				 const unsigned char *dst, int dst_len, int dport)
{
	static const char *udp_files[] = { "/proc/net/udp", "/proc/net/udp6" };
	static const char *tcp_files[] = { "/proc/net/tcp", "/proc/net/tcp6" };
	const char **files;
	struct uid_cache_ent *ent;
	unsigned int uid;
	time_t now;
	int slot;
	int i;

	slot = (int)(((unsigned)proto * 31u) + port) % UID_CACHE_SIZE;
	ent = &uid_cache[slot];
	now = time(NULL);

	if (ent->proto == proto && ent->port == port && now - ent->stamp < DNS_MAX_TTL)
		return ent->uid;

	uid = DNS_ATTRIB_UID_UNKNOWN;

	/* The client knows the owner natively (on Android, via
	 * ConnectivityManager); ask it first. */
	if (vpninfo && vpninfo->uid_lookup) {
		int u = vpninfo->uid_lookup(vpninfo->cbdata, proto, src, src_len, port,
					    dst, dst_len, dport);
		if (u >= 0)
			uid = (unsigned int)u;
	}

	/* Fall back to the socket tables where they are readable. */
	if (uid == DNS_ATTRIB_UID_UNKNOWN) {
		files = (proto == IPPROTO_TCP) ? tcp_files : udp_files;
		for (i = 0; i < 2; i++) {
			if (read_proc_uid(files[i], port, &uid))
				break;
		}
	}

	ent->proto = proto;
	ent->port = port;
	ent->uid = uid;
	ent->stamp = now;

	return uid;
}

/* ------------------------------------------------------------------ */
/* Checksums                                                           */

static unsigned int csum_partial(const unsigned char *data, int len, unsigned int sum)
{
	int i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (unsigned)((data[i] << 8) | data[i + 1]);
	if (i < len)
		sum += (unsigned)(data[i] << 8);
	return sum;
}

static unsigned short csum_finish(unsigned int sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (unsigned short)~sum;
}

static void fix_ipv4_header_csum(unsigned char *pkt, int ihl)
{
	pkt[10] = pkt[11] = 0;
	{
		unsigned short c = csum_finish(csum_partial(pkt, ihl, 0));
		pkt[10] = (c >> 8) & 0xff;
		pkt[11] = c & 0xff;
	}
}

/* Recompute the L4 checksum over pseudo header + payload. */
static void fix_l4_csum(unsigned char *pkt, int family, int l4off, int l4len, int total_len)
{
	unsigned int sum = 0;
	int l4total = total_len - l4off;

	if (l4len > 0) {
		/* zero the field; UDP uses 6, TCP 16 */
		if (l4len == 8)
			pkt[l4off + 6] = pkt[l4off + 7] = 0;
		else
			pkt[l4off + 16] = pkt[l4off + 17] = 0;
	}

	if (family == 4) {
		sum = csum_partial(pkt + 12, 8, sum);		/* src + dst */
		sum += (unsigned)pkt[9];			/* protocol */
		sum += (unsigned)l4total;
	} else {
		sum = csum_partial(pkt + 8, 32, sum);		/* src + dst */
		sum += (unsigned)((l4total >> 16) & 0xffff);
		sum += (unsigned)(l4total & 0xffff);
		sum += (unsigned)pkt[6];			/* next header */
	}

	sum = csum_partial(pkt + l4off, l4total, sum);
	{
		unsigned short c = csum_finish(sum);
		if (l4len == 8) {
			/* UDP: a computed zero means "no checksum", which is illegal
			 * in IPv6 and unhelpful in IPv4; 0xffff is the substitute. */
			if (c == 0)
				c = 0xffff;
			pkt[l4off + 6] = (c >> 8) & 0xff;
			pkt[l4off + 7] = c & 0xff;
		} else {
			pkt[l4off + 16] = (c >> 8) & 0xff;
			pkt[l4off + 17] = c & 0xff;
		}
	}
}

/* ------------------------------------------------------------------ */
/* Minimal DNS parsing                                                 */

/* Skip a (possibly compressed) domain name; returns the offset past it. */
static int skip_name(const unsigned char *msg, int len, int off)
{
	int guard = 0;

	while (off < len) {
		unsigned int l = msg[off];

		if (l == 0)
			return off + 1;
		if ((l & 0xc0) == 0xc0) {
			if (off + 1 >= len)
				return -1;
			return off + 2;
		}
		if (l > 63)
			return -1;
		off += (int)l + 1;
		if (++guard > 128)
			return -1;
	}
	return -1;
}

/*
 * Find an OPT record in the additional section. Returns the offset of the
 * beginning of the record (its root name) and sets *rdlen_off to the offset
 * of its RDLENGTH field, or -1 when there is none.
 */
static int find_opt(const unsigned char *msg, int len, int *rdlen_off)
{
	int qd = (msg[4] << 8) | msg[5];
	int an = (msg[6] << 8) | msg[7];
	int ns = (msg[8] << 8) | msg[9];
	int ar = (msg[10] << 8) | msg[11];
	int off = DNS_HEADER_LEN;
	int i;

	for (i = 0; i < qd; i++) {
		off = skip_name(msg, len, off);
		if (off < 0 || off + 4 > len)
			return -1;
		off += 4;
	}

	for (i = 0; i < an + ns + ar; i++) {
		int start = off;
		int rdlen;

		off = skip_name(msg, len, off);
		if (off < 0 || off + 10 > len)
			return -1;

		rdlen = (msg[off + 8] << 8) | msg[off + 9];
		if (i >= an + ns && ((msg[off] << 8) | msg[off + 1]) == DNS_TYPE_OPT) {
			if (off + 10 + rdlen > len)
				return -1;
			*rdlen_off = off + 8;
			return start;
		}
		off += 10 + rdlen;
		if (off > len)
			return -1;
	}
	return -1;
}

/* ------------------------------------------------------------------ */
/* Tagging                                                             */

#define ATTR_UID		1
#define ATTR_PROTO	2
#define ATTR_SPORT	3
#define ATTR_APPNAME	4

#define ATTR_BUF	160	/* room for future sub-TLVs */

/* Append one sub-TLV; returns the new offset. */
static int tlv_add(unsigned char *out, int n, int max, int type,
		   const unsigned char *val, int vlen)
{
	if (vlen < 0 || vlen > 255 || n + 2 + vlen > max)
		return n;
	out[n++] = (unsigned char)type;
	out[n++] = (unsigned char)vlen;
	if (vlen)
		memcpy(out + n, val, (size_t)vlen);
	return n + vlen;
}

/* Encode option 65001 into out; returns its total length in bytes. */
static int build_option(unsigned char *out, int max, int proto, unsigned short port, int uid)
{
	unsigned char v[4];
	int n = 0;

	out[n++] = (DNS_OPT_ATTRIB >> 8) & 0xff;
	out[n++] = DNS_OPT_ATTRIB & 0xff;
	out[n++] = 0;			/* option length, filled in at the end */
	out[n++] = 0;
	out[n++] = DNS_ATTRIB_VERSION;
	out[n++] = 0;			/* flags */

	v[0] = (uid >> 24) & 0xff;
	v[1] = (uid >> 16) & 0xff;
	v[2] = (uid >> 8) & 0xff;
	v[3] = uid & 0xff;
	n = tlv_add(out, n, max, ATTR_UID, v, 4);

	v[0] = (unsigned char)(proto & 0xff);
	n = tlv_add(out, n, max, ATTR_PROTO, v, 1);

	v[0] = (port >> 8) & 0xff;
	v[1] = port & 0xff;
	n = tlv_add(out, n, max, ATTR_SPORT, v, 2);

	/* nothing to add yet for ATTR_APPNAME; see the file header */

	{
		int payload = n - 4;
		out[2] = (payload >> 8) & 0xff;
		out[3] = payload & 0xff;
	}
	return n;
}

/*
 * Add the attribution option to one DNS message in place. Returns the new
 * message length, or the original length when nothing changed.
 */
static int tag_message(struct openconnect_info *vpninfo, unsigned char *msg, int len, int alloc,
		       int proto, unsigned short port,
		       const unsigned char *src, int src_len,
		       const unsigned char *dst, int dst_len, int dport)
{
	unsigned char opt[ATTR_BUF];
	int optlen, rec, rdlen_off, newsize, i;

	if (len < DNS_HEADER_LEN)
		return len;
	if (msg[2] & 0x80)		/* not a query */
		return len;

	optlen = build_option(opt, sizeof(opt), proto, port,
			      (int)uid_for_flow(vpninfo, proto, port, src, src_len,
						dst, dst_len, dport));

	rec = find_opt(msg, len, &rdlen_off);
	if (rec >= 0) {
		int rdlen = (msg[rdlen_off] << 8) | msg[rdlen_off + 1];
		int rdstart = rdlen_off + 2;

		for (i = 0; i + 1 < rdlen; i++) {	/* already tagged? */
			if (((msg[rdstart + i] << 8) | msg[rdstart + i + 1]) == DNS_OPT_ATTRIB)
				return len;
		}

		newsize = len + optlen;
		if (newsize > alloc)
			return len;

		memmove(msg + rdstart + rdlen + optlen, msg + rdstart + rdlen,
			(len - (rdstart + rdlen)));
		memcpy(msg + rdstart + rdlen, opt, optlen);
		rdlen += optlen;
		msg[rdlen_off] = (rdlen >> 8) & 0xff;
		msg[rdlen_off + 1] = rdlen & 0xff;
		return newsize;
	}

	/* No OPT record: append one carrying our option. */
	newsize = len + 11 + optlen;
	if (newsize > alloc)
		return len;

	msg[len + 0] = 0;			/* root name */
	msg[len + 1] = (DNS_TYPE_OPT >> 8) & 0xff;
	msg[len + 2] = DNS_TYPE_OPT & 0xff;
	msg[len + 3] = (DNS_CLASS_EDNS >> 8) & 0xff;
	msg[len + 4] = DNS_CLASS_EDNS & 0xff;
	msg[len + 5] = 0;			/* extended rcode */
	msg[len + 6] = 0;			/* version */
	msg[len + 7] = 0;			/* flags: DO clear */
	msg[len + 8] = 0;
	msg[len + 9] = (optlen >> 8) & 0xff;
	msg[len + 10] = optlen & 0xff;
	memcpy(msg + len + 11, opt, optlen);

	{
		int ar = ((msg[10] << 8) | msg[11]) + 1;
		msg[10] = (ar >> 8) & 0xff;
		msg[11] = ar & 0xff;
	}

	return newsize;
}

/*
 * Entry point: rewrite one packet read from the tun device. Returns the new
 * packet length, unchanged if the packet is not an egress DNS query.
 */
int oc_dns_attrib_rewrite(struct openconnect_info *vpninfo, unsigned char *pkt, int len, int alloc)
{
	int family, proto, off, l4len, ihl = 0;

	if (!dns_attrib_enabled())
		return len;
	if (len < 20)
		return len;

	family = pkt[0] >> 4;

	if (family == 4) {
		ihl = (pkt[0] & 0x0f) * 4;
		if (ihl < 20 || len < ihl + 8)
			return len;
		/* only the first fragment carries the L4 header */
		if ((pkt[6] & 0x1f) || pkt[7])
			return len;
		proto = pkt[9];
		off = ihl;
	} else if (family == 6) {
		int next, guard = 0;

		/* next header may be followed by extension headers */
		if (len < 48)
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
		if (off + 8 > len)
			return len;
	} else {
		return len;
	}

	if (proto == IPPROTO_UDP)
		l4len = 8;
	else if (proto == IPPROTO_TCP)
		l4len = ((pkt[off + 12] >> 4) & 0x0f) * 4;
	else
		return len;

	if (l4len < 8 || off + l4len > len)
		return len;

	{
		unsigned short sport = (unsigned short)((pkt[off] << 8) | pkt[off + 1]);
		unsigned short dport = (unsigned short)((pkt[off + 2] << 8) | pkt[off + 3]);
		unsigned char *payload = pkt + off + l4len;
		int paylen = len - off - l4len;

		if (dport != DNS_PORT || paylen < DNS_HEADER_LEN)
			return len;

		if (proto == IPPROTO_UDP) {
			int newlen = tag_message(vpninfo, payload, paylen, alloc - (off + l4len),
						 proto, sport,
						 (family == 4) ? pkt + 12 : pkt + 8,
						 (family == 4) ? 4 : 16,
						 (family == 4) ? pkt + 16 : pkt + 24,
						 (family == 4) ? 4 : 16, dport);
			int delta = newlen - paylen;

			if (!delta)
				return len;

			len += delta;
			if (family == 4) {
				pkt[2] = (len >> 8) & 0xff;
				pkt[3] = len & 0xff;
				fix_ipv4_header_csum(pkt, ihl);
			} else {
				int plen = len - 40;
				pkt[4] = (plen >> 8) & 0xff;
				pkt[5] = plen & 0xff;
			}
			pkt[off + 4] = ((8 + newlen) >> 8) & 0xff;
			pkt[off + 5] = (8 + newlen) & 0xff;
			fix_l4_csum(pkt, family, off, 8, len);
			return len;
		} else {
			int msglen = (payload[0] << 8) | payload[1];
			int newlen;

			if (msglen + 2 > paylen)
				return len;	/* segmented query; leave it alone */

			newlen = tag_message(vpninfo, payload + 2, msglen,
					     alloc - (off + l4len) - 2, proto, sport,
					     (family == 4) ? pkt + 12 : pkt + 8,
					     (family == 4) ? 4 : 16,
					     (family == 4) ? pkt + 16 : pkt + 24,
					     (family == 4) ? 4 : 16, dport);
			if (newlen == msglen)
				return len;

			payload[0] = (newlen >> 8) & 0xff;
			payload[1] = newlen & 0xff;
			len += newlen - msglen;
			if (family == 4) {
				pkt[2] = (len >> 8) & 0xff;
				pkt[3] = len & 0xff;
				fix_ipv4_header_csum(pkt, ihl);
			} else {
				int plen = len - 40;
				pkt[4] = (plen >> 8) & 0xff;
				pkt[5] = plen & 0xff;
			}
			fix_l4_csum(pkt, family, off, l4len, len);
			return len;
		}
	}
}
