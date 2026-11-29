#ifndef CSTP_META_H
#define CSTP_META_H

#define CSTP_META_MAGIC		0x4d
#define CSTP_META_VERSION	1

/* attribute types, shared with the EDNS0 carrier */
#define CSTP_ATTR_UID		1
#define CSTP_ATTR_PROTO		2
#define CSTP_ATTR_SPORT		3
#define CSTP_ATTR_APPNAME	4

#define CSTP_UID_UNKNOWN	0xffffffffu

/* generous upper bound for one container: header plus a handful of TLVs */
#define CSTP_META_MAX		64

struct cstp_meta {
	unsigned char *buf;
	int max;
	int len;
};

void cstp_meta_init(struct cstp_meta *m, unsigned char *buf, int max);
int cstp_meta_add(struct cstp_meta *m, int type, const void *val, int vlen);
int cstp_meta_add_u32(struct cstp_meta *m, int type, unsigned int val);
int cstp_meta_add_u16(struct cstp_meta *m, int type, unsigned int val);
int cstp_meta_add_u8(struct cstp_meta *m, int type, unsigned int val);
int cstp_meta_finish(struct cstp_meta *m);

int cstp_meta_len(const unsigned char *buf, int len);
int cstp_meta_walk(const unsigned char *buf, int metalen,
		   int (*cb)(void *priv, int type, const unsigned char *val, int vlen),
		   void *priv);

#endif
