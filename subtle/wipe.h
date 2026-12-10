#ifndef VPQC_SUBTLE_WIPE_H
#define VPQC_SUBTLE_WIPE_H

#include <stddef.h>
#include <stdint.h>

/* Volatile byte-wise zeroization with compiler memory barrier to prevent dead-store elimination. */
static inline void vpqc_explicit_zeroize(void* ptr, size_t len) {
	if (ptr == NULL || len == 0) {
		return;
	}
	volatile uint8_t* p = (volatile uint8_t*)ptr;
	for (size_t i = 0; i < len; i++) {
		p[i] = 0;
	}
#if defined(__GNUC__) || defined(__clang__)
	__asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

#endif
