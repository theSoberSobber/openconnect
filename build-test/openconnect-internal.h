/* Minimal stand-in for the library header so dns-attrib.c can be tested
 * on the host without pulling in the whole of libopenconnect. */
#ifndef STUB_OPENCONNECT_INTERNAL_H
#define STUB_OPENCONNECT_INTERNAL_H

struct openconnect_info {
	int (*uid_lookup)(void *privdata, int proto, const unsigned char *src, int src_len,
			  int sport, const unsigned char *dst, int dst_len, int dport);
	void *cbdata;
};

#endif
