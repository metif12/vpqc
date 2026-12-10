module subtle

fn test_zeroize_clears_buffer() {
	mut secret := [u8(0xde), 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78]
	zeroize(mut secret)
	for b in secret {
		assert b == 0
	}
	assert constant_time_is_zero(secret) == 1
}

fn test_zeroize_empty_and_i16() {
	mut empty := []u8{}
	zeroize(mut empty)
	assert empty.len == 0

	mut coeffs := [i16(3328), -1234, 42, 17, -1]
	zeroize_i16(mut coeffs)
	for c in coeffs {
		assert c == 0
	}
}

fn test_zeroize_fixed_arrays() {
	mut buf32 := [32]u8{init: 0xa5}
	zeroize_fixed32(mut buf32)
	for b in buf32 {
		assert b == 0
	}

	mut buf64 := [64]u8{init: 0x5a}
	zeroize_fixed64(mut buf64)
	for b in buf64 {
		assert b == 0
	}
}

fn test_constant_time_helpers() {
	a := [u8(1), 2, 3, 4]
	b := [u8(1), 2, 3, 4]
	c := [u8(1), 2, 9, 4]
	d := [u8(1), 2, 3]

	assert constant_time_compare(a, b) == 1
	assert constant_time_compare(a, c) == 0
	assert constant_time_compare(a, d) == 0

	assert constant_time_byte_eq(0x42, 0x42) == 1
	assert constant_time_byte_eq(0x42, 0x43) == 0
	assert constant_time_eq(12345, 12345) == 1
	assert constant_time_eq(12345, 12346) == 0

	assert constant_time_select(1, 100, 200) == 100
	assert constant_time_select(0, 100, 200) == 200
	assert constant_time_select_u8(1, 0xaa, 0x55) == 0xaa
	assert constant_time_select_u8(0, 0xaa, 0x55) == 0x55

	assert constant_time_less_or_eq(5, 5) == 1
	assert constant_time_less_or_eq(4, 5) == 1
	assert constant_time_less_or_eq(6, 5) == 0

	assert constant_time_is_zero([u8(0), 0, 0, 0]) == 1
	assert constant_time_is_zero([u8(0), 0, 1, 0]) == 0

	mut dst := [u8(10), 20, 30, 40]
	src := [u8(99), 88, 77, 66]
	constant_time_copy(0, mut dst, src)
	assert dst == [u8(10), 20, 30, 40]
	constant_time_copy(1, mut dst, src)
	assert dst == src
}
