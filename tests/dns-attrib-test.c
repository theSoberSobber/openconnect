/*
 * Host-side tests for dns-attrib.c.
 *
 *   cc -I tests/stub -o /tmp/dns-attrib-test tests/dns-attrib-test.c
 *   /tmp/dns-attrib-test
 *
 * Builds real IPv4/IPv6 + UDP/TCP DNS packets, runs them through
 * oc_dns_attrib_rewrite() and inspects the result: packet and UDP/TCP
 * length fields, IPv4 header and L4 checksums, the added EDNS0 OPT record
 * and the sub-TLV payload.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "dns-attrib.c"

static int failures;
static int checks;

#define CHECK(cond, msg) do {						\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg);	\
		}							\
	} while (0)

static unsigned int sum16(const unsigned char *d, int len, unsigned int sum)
{
	int i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (unsigned)((d[i] << 8) | d[i + 1]);
	if (i < len)
		sum += (unsigned)(d[i] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

static int verify_l4(const unsigned char *pkt, int family, int l4off, int total, int l4len)
{
	unsigned int sum = 0;
	unsigned char tmp[2048];
	int l4total = total - l4off;

	(void)l4len;
	memcpy(tmp, pkt, (size_t)total);
	if (family == 4) {
		sum = sum16(tmp + 12, 8, 0);
		sum += tmp[9];
		sum += (unsigned)l4total;
	} else {
		sum = sum16(tmp + 8, 32, 0);
		sum += (unsigned)((l4total >> 16) & 0xffff);
		sum += (unsigned)(l4total & 0xffff);
		sum += tmp[6];
	}
	sum = sum16(tmp + l4off, l4total, sum);
	return ((sum & 0xffff) == 0xffff);
}

static int verify_ipv4_hdr(const unsigned char *pkt, int ihl)
{
	return ((sum16(pkt, ihl, 0) & 0xffff) == 0xffff);
}

/* Build a query for "example.test" A IN, optionally with an OPT already present. */
static int build_query(unsigned char *dns, int with_opt)
{
	int n = 0;
	static const char *labels[] = { "example", "test" };

	memset(dns, 0, 64);
	dns[n++] = 0xab; dns[n++] = 0xcd;	/* id */
	dns[n++] = 0x01; dns[n++] = 0x00;	/* flags: RD */
	dns[n++] = 0x00; dns[n++] = 0x01;	/* qdcount */
	dns[n++] = 0; dns[n++] = 0;		/* ancount */
	dns[n++] = 0; dns[n++] = 0;		/* nscount */
	dns[n++] = 0; dns[n++] = with_opt ? 1 : 0;	/* arcount */

	{
		int i;
		for (i = 0; i < 2; i++) {
			int l = (int)strlen(labels[i]);
			dns[n++] = (unsigned char)l;
			memcpy(dns + n, labels[i], (size_t)l);
			n += l;
		}
	}
	dns[n++] = 0;
	dns[n++] = 0x00; dns[n++] = 0x01;	/* type A */
	dns[n++] = 0x00; dns[n++] = 0x01;	/* class IN */

	if (with_opt) {
		dns[n++] = 0;			/* root */
		dns[n++] = 0x00; dns[n++] = 0x29;
		dns[n++] = 0x04; dns[n++] = 0xd0;
		dns[n++] = 0; dns[n++] = 0; dns[n++] = 0; dns[n++] = 0;
		dns[n++] = 0x00; dns[n++] = 0x0a;	/* rdlen 10: one client cookie */
		dns[n++] = 0x00; dns[n++] = 0x0a;	/* cookie option */
		dns[n++] = 0x00; dns[n++] = 0x06;
		dns[n++] = 1; dns[n++] = 2; dns[n++] = 3; dns[n++] = 4;
		dns[n++] = 5; dns[n++] = 6;
	}
	return n;
}

/* Walk the OPT record's options and decode our sub-TLVs. */
static int read_attrib(const unsigned char *msg, int len, int *proto, int *sport,
		       unsigned int *uid)
{
	int rdlen_off, rec;
	int rdlen, remain;
	const unsigned char *p;

	rec = find_opt(msg, len, &rdlen_off);
	if (rec < 0)
		return 0;

	rdlen = (msg[rdlen_off] << 8) | msg[rdlen_off + 1];
	remain = rdlen;
	p = msg + rdlen_off + 2;

	while (remain >= 4) {
		int code = (p[0] << 8) | p[1];
		int olen = (p[2] << 8) | p[3];

		if (olen + 4 > remain)
			return 0;
		if (code == DNS_OPT_ATTRIB) {
			const unsigned char *t = p + 6;
			int tlen = olen - 2;

			if (olen < 2 || p[4] != DNS_ATTRIB_VERSION)
				return 0;
			while (tlen >= 2) {
				int type = t[0];
				int l = t[1];

				if (l + 2 > tlen)
					return 0;
				switch (type) {
				case ATTR_UID:
					*uid = ((unsigned)t[2] << 24) | ((unsigned)t[3] << 16) |
					       ((unsigned)t[4] << 8) | t[5];
					break;
				case ATTR_PROTO:
					*proto = t[2];
					break;
				case ATTR_SPORT:
					*sport = (t[2] << 8) | t[3];
					break;
				}
				t += l + 2;
				tlen -= l + 2;
			}
			return 1;
		}
		p += 4 + olen;
		remain -= 4 + olen;
	}
	return 0;
}

static int build_udp4(unsigned char *pkt, unsigned short sport, int with_opt, int *dns_off)
{
	int dnslen = build_query(pkt + 28, with_opt);
	int total = 28 + dnslen;

	memset(pkt, 0, 28);
	pkt[0] = 0x45;
	pkt[2] = (total >> 8) & 0xff;
	pkt[3] = total & 0xff;
	pkt[8] = 64;
	pkt[9] = IPPROTO_UDP;
	pkt[12] = 10; pkt[13] = 8; pkt[14] = 0; pkt[15] = 2;	/* src 10.8.0.2 */
	pkt[16] = 10; pkt[17] = 8; pkt[18] = 0; pkt[19] = 1;	/* dst 10.8.0.1 */
	pkt[20] = (sport >> 8) & 0xff; pkt[21] = sport & 0xff;
	pkt[22] = 0x00; pkt[23] = 53;
	pkt[24] = ((8 + dnslen) >> 8) & 0xff;
	pkt[25] = (8 + dnslen) & 0xff;
	/* zero checksum is legal in IPv4; we verify what the rewriter writes */
	pkt[26] = pkt[27] = 0;

	{
		unsigned char tmp[512];
		unsigned int sum;
		unsigned short c;
		memcpy(tmp, pkt, (size_t)total);
		tmp[26] = tmp[27] = 0;
		sum = sum16(tmp + 12, 8, 0);
		sum += 17;
		sum += (unsigned)(total - 20);
		sum = sum16(tmp + 20, total - 20, sum);
		while (sum >> 16)
			sum = (sum & 0xffff) + (sum >> 16);
		c = (unsigned short)~sum;
		if (c == 0)
			c = 0xffff;
		pkt[26] = (c >> 8) & 0xff;
		pkt[27] = c & 0xff;
	}

	*dns_off = 28;
	return total;
}

static void test_udp4_fresh_opt(void)
{
	unsigned char pkt[1500];
	int dns_off, total, newlen, proto = 0, sport = 0;
	unsigned int uid = 0;
	int want_uid = (int)getuid();

	total = build_udp4(pkt, 40001, 0, &dns_off);
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));

	CHECK(newlen > total, "query grows when no OPT is present");
	CHECK(((pkt[2] << 8) | pkt[3]) == newlen, "IPv4 total length updated");
	CHECK(verify_ipv4_hdr(pkt, 20), "IPv4 header checksum valid");
	CHECK(verify_l4(pkt, 4, 20, newlen, 8), "UDP checksum valid");
	CHECK(((pkt[24] << 8) | pkt[25]) == newlen - 20, "UDP length field updated");
	CHECK(((pkt[dns_off + 10] << 8) | pkt[dns_off + 11]) == 1, "ARCOUNT incremented");
	CHECK(read_attrib(pkt + dns_off, newlen - dns_off, &proto, &sport, &uid),
	      "option 65001 present and version 1");
	CHECK(proto == IPPROTO_UDP, "protocol sub-TLV is UDP");
	CHECK(sport == 40001, "source port sub-TLV preserved");
	CHECK(uid == (unsigned)want_uid || uid == 0xffffffffu,
	      "uid sub-TLV is ours or explicitly unknown");
	printf("  fresh OPT: %d -> %d bytes, uid=%u\n", total, newlen, uid);
}

static void test_udp4_existing_opt(void)
{
	unsigned char pkt[1500];
	int dns_off, total, newlen, proto = 0, sport = 0;
	unsigned int uid = 0;

	total = build_udp4(pkt, 40002, 1, &dns_off);
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));

	CHECK(newlen > total, "option appended to an existing OPT");
	CHECK(((pkt[dns_off + 10] << 8) | pkt[dns_off + 11]) == 1,
	      "ARCOUNT unchanged when OPT exists");
	CHECK(verify_ipv4_hdr(pkt, 20), "IPv4 header checksum valid (existing OPT)");
	CHECK(verify_l4(pkt, 4, 20, newlen, 8), "UDP checksum valid (existing OPT)");
	CHECK(read_attrib(pkt + dns_off, newlen - dns_off, &proto, &sport, &uid),
	      "attribution readable alongside a cookie");

	/* A second pass must not tag twice. */
	{
		int again = oc_dns_attrib_rewrite(NULL, pkt, newlen, (int)sizeof(pkt));
		CHECK(again == newlen, "re-tagging the same packet is a no-op");
	}

	/* The cookie must still be there. */
	{
		int rdlen_off, rec = find_opt(pkt + dns_off, newlen - dns_off, &rdlen_off);
		CHECK(rec >= 0, "OPT record still present");
		CHECK(((pkt[dns_off + rdlen_off + 2] << 8) | pkt[dns_off + rdlen_off + 3]) == 0x000a,
		      "client cookie is the first option");
	}
}

static void test_no_touch(void)
{
	unsigned char pkt[1500];
	int dns_off, total, newlen;

	total = build_udp4(pkt, 40003, 0, &dns_off);
	pkt[22] = 0x01; pkt[23] = 0xbb;		/* port 443 */
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen == total, "non-DNS UDP traffic untouched");

	pkt[22] = 0x00; pkt[23] = 53;
	pkt[dns_off + 2] |= 0x80;		/* QR: this is a response */
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen == total, "DNS responses untouched");

	pkt[dns_off + 2] &= 0x7f;
	pkt[0] = 0x70;
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen == total, "unknown IP version untouched");
	pkt[0] = 0x45;
}

static void test_ipv6(void)
{
	unsigned char pkt[1500];
	int total, newlen, proto = 0, sport = 0;
	unsigned int uid = 0;
	int dnslen, dns_off = 48;

	dnslen = build_query(pkt + dns_off, 0);
	memset(pkt, 0, (size_t)dns_off);
	pkt[0] = 0x60;
	pkt[4] = ((8 + dnslen) >> 8) & 0xff;
	pkt[5] = (8 + dnslen) & 0xff;
	pkt[6] = IPPROTO_UDP;
	pkt[7] = 64;
	pkt[8] = 0xfd; pkt[23] = 0x02;		/* src fd00::2 */
	pkt[24] = 0xfd; pkt[39] = 0x01;		/* dst fd00::1 */
	pkt[40] = (40004 >> 8) & 0xff; pkt[41] = 40004 & 0xff;
	pkt[42] = 0; pkt[43] = 53;
	pkt[44] = ((8 + dnslen) >> 8) & 0xff;
	pkt[45] = (8 + dnslen) & 0xff;
	total = dns_off + dnslen;

	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen > total, "IPv6 query grows");
	CHECK(((pkt[4] << 8) | pkt[5]) == newlen - 40, "IPv6 payload length updated");
	CHECK(verify_l4(pkt, 6, 40, newlen, 8), "IPv6 UDP checksum valid");
	CHECK(read_attrib(pkt + dns_off, newlen - dns_off, &proto, &sport, &uid),
	      "IPv6 query carries the option");
	CHECK(sport == 40004, "IPv6 source port preserved");
}

static void test_tcp(void)
{
	unsigned char pkt[1500];
	int dnslen, total, newlen, proto = 0, sport = 0;
	unsigned int uid = 0;
	const int tcphdr = 20;
	const int dns_off = 20 + tcphdr + 2;	/* IP + TCP + 2-byte length prefix */

	dnslen = build_query(pkt + dns_off, 0);
	memset(pkt, 0, (size_t)(20 + tcphdr + 2));
	total = dns_off + dnslen;

	pkt[0] = 0x45;
	pkt[2] = (total >> 8) & 0xff; pkt[3] = total & 0xff;
	pkt[8] = 64;
	pkt[9] = IPPROTO_TCP;
	pkt[12] = 10; pkt[15] = 2;
	pkt[16] = 10; pkt[19] = 1;
	pkt[20] = (40005 >> 8) & 0xff; pkt[21] = 40005 & 0xff;
	pkt[22] = 0; pkt[23] = 53;
	pkt[32] = 0x50;				/* data offset 5 */
	pkt[40] = (dnslen >> 8) & 0xff;
	pkt[41] = dnslen & 0xff;

	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen > total, "TCP DNS query grows");
	CHECK(((pkt[2] << 8) | pkt[3]) == newlen, "IPv4 length updated for TCP");
	CHECK(verify_l4(pkt, 4, 20, newlen, 32), "TCP checksum valid after rewrite");
	CHECK(((pkt[40] << 8) | pkt[41]) == newlen - dns_off,
	      "TCP DNS 2-byte length updated");
	CHECK(read_attrib(pkt + dns_off, newlen - dns_off, &proto, &sport, &uid),
	      "TCP query carries the option");
	CHECK(proto == IPPROTO_TCP, "protocol sub-TLV is TCP");
	CHECK(sport == 40005, "TCP source port preserved");
}

/* A query from a real socket must be attributed to this process's UID. */
static void test_real_socket_uid(void)
{
	struct sockaddr_in sa;
	socklen_t slen = sizeof(sa);
	unsigned char pkt[1500];
	int fd, dns_off, total, newlen, proto = 0, sport = 0;
	unsigned int uid = 0;

	{
		FILE *probe = fopen("/proc/net/udp", "re");
		if (!probe) {
			printf("  (skipping socket test: /proc/net/udp not readable here)\n");
			return;
		}
		fclose(probe);
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		printf("  (skipping socket test: %s)\n", strerror(errno));
		return;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(0x7f000001);
	sa.sin_port = 0;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
	    getsockname(fd, (struct sockaddr *)&sa, &slen) < 0) {
		printf("  (skipping socket test: %s)\n", strerror(errno));
		close(fd);
		return;
	}

	total = build_udp4(pkt, ntohs(sa.sin_port), 0, &dns_off);
	newlen = oc_dns_attrib_rewrite(NULL, pkt, total, (int)sizeof(pkt));
	CHECK(newlen > total, "real-socket query grows");
	CHECK(read_attrib(pkt + dns_off, newlen - dns_off, &proto, &sport, &uid),
	      "real-socket query carries the option");
	CHECK(sport == ntohs(sa.sin_port), "real-socket port preserved");
	CHECK(uid == (unsigned)getuid(), "uid resolved from /proc/net/udp");
	printf("  real socket: port %d -> uid %u (expected %u)\n",
	       ntohs(sa.sin_port), uid, (unsigned)getuid());
	close(fd);
}

int main(void)
{
	test_udp4_fresh_opt();
	test_udp4_existing_opt();
	test_no_touch();
	test_ipv6();
	test_tcp();
	test_real_socket_uid();

	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
