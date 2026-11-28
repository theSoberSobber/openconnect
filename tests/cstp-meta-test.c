/*
 * Host tests for cstp-meta.c.
 *
 *   mkdir -p /tmp/cm && cp cstp-meta.c cstp-meta.h tests/cstp-meta-test.c /tmp/cm/
 *   echo > /tmp/cm/config.h && cd /tmp/cm && cc -I. -o t cstp-meta-test.c && ./t
 */

#include <stdio.h>
#include <string.h>

#include "cstp-meta.h"

static int failures;
static int checks;

#define CHECK(cond, msg) do {						\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg);	\
		}							\
	} while (0)

struct seen {
	int uid;
	int proto;
	int sport;
	int unknown;
	int count;
};

static int collect(void *priv, int type, const unsigned char *val, int vlen)
{
	struct seen *s = priv;

	s->count++;
	switch (type) {
	case CSTP_ATTR_UID:
		if (vlen != 4)
			return -1;
		s->uid = (val[0] << 24) | (val[1] << 16) | (val[2] << 8) | val[3];
		break;
	case CSTP_ATTR_PROTO:
		if (vlen != 1)
			return -1;
		s->proto = val[0];
		break;
	case CSTP_ATTR_SPORT:
		if (vlen != 2)
			return -1;
		s->sport = (val[0] << 8) | val[1];
		break;
	default:
		s->unknown++;
		break;
	}
	return 0;
}

static void test_roundtrip(void)
{
	unsigned char buf[256];
	struct cstp_meta m;
	struct seen s;
	int metalen, total;

	memset(&s, 0, sizeof(s));
	cstp_meta_init(&m, buf, (int)sizeof(buf));
	CHECK(cstp_meta_add_u32(&m, CSTP_ATTR_UID, 10390) == 0, "add uid");
	CHECK(cstp_meta_add_u8(&m, CSTP_ATTR_PROTO, 17) == 0, "add proto");
	CHECK(cstp_meta_add_u16(&m, CSTP_ATTR_SPORT, 51234) == 0, "add sport");
	metalen = cstp_meta_finish(&m);

	CHECK(metalen == 4 + 6 + 3 + 4, "container length is 4 + TLVs");
	CHECK(buf[0] == 'M' && buf[1] == 1, "magic and version");
	CHECK(((buf[2] << 8) | buf[3]) == metalen, "length field matches");

	total = metalen + 20;		/* pretend IP packet follows */
	CHECK(cstp_meta_len(buf, total) == metalen, "parse finds the container");
	CHECK(cstp_meta_walk(buf, metalen, collect, &s) == 0, "walk succeeds");
	CHECK(s.uid == 10390, "uid decoded");
	CHECK(s.proto == 17, "protocol decoded");
	CHECK(s.sport == 51234, "source port decoded");
	CHECK(s.count == 3, "three attributes");
}

static void test_unknown_and_rejects(void)
{
	unsigned char buf[128];
	struct cstp_meta m;
	struct seen s;
	int metalen;

	memset(&s, 0, sizeof(s));
	cstp_meta_init(&m, buf, (int)sizeof(buf));
	cstp_meta_add_u32(&m, CSTP_ATTR_UID, 1000);
	cstp_meta_add(&m, 99, "xyz", 3);	/* unknown type must be skipped */
	metalen = cstp_meta_finish(&m);
	CHECK(cstp_meta_walk(buf, metalen, collect, &s) == 0, "unknown type skipped");
	CHECK(s.uid == 1000 && s.unknown == 1, "known attribute still decoded");

	CHECK(cstp_meta_len(buf, 0) == 0, "empty buffer is not a container");

	buf[1] = 2;				/* bad version */
	CHECK(cstp_meta_len(buf, metalen) == -1, "bad version rejected");

	metalen = cstp_meta_finish(&m);
	buf[3] = (unsigned char)(metalen - 1);	/* truncated TLV block */
	CHECK(cstp_meta_len(buf, metalen) == -1, "truncated TLV rejected");

	metalen = cstp_meta_finish(&m);
	CHECK(cstp_meta_len(buf, metalen + 5) == metalen, "trailing packet ignored");

	{
		unsigned char plain[20];
		memset(plain, 0x45, sizeof(plain));
		CHECK(cstp_meta_len(plain, (int)sizeof(plain)) == 0,
		      "a plain IP packet carries no container");
	}
}

static void test_limits(void)
{
	unsigned char small[40];
	struct cstp_meta m;

	cstp_meta_init(&m, small, (int)sizeof(small));
	CHECK(cstp_meta_add(&m, CSTP_ATTR_APPNAME, "abcdefghijklmnop", 16) != 0,
	      "container refuses to leave no room for an IP header");
}

int main(void)
{
	test_roundtrip();
	test_unknown_and_rejects();
	test_limits();

	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
