module mlkem

import crypto.sha3
import vpqc.subtle

// kpke_keygen implements FIPS 203 Algorithm 13 (K-PKE.KeyGen).
@[direct_array_access]
fn kpke_keygen(d []u8, p Params) ([]u8, []u8) {
	mut d_dom := []u8{len: 33}
	copy(mut d_dom, d[..32])
	d_dom[32] = u8(p.k)
	mut g_out := sha3.sum512(d_dom)
	subtle.zeroize(mut d_dom)

	rho := g_out[..32].clone()
	mut sigma := g_out[32..64].clone()
	subtle.zeroize(mut g_out)

	mut n_ctr := u8(0)
	mut a_hat := [][]Poly{len: p.k, init: []Poly{len: p.k}}
	for i in 0 .. p.k {
		for j in 0 .. p.k {
			a_hat[i][j] = sample_ntt(rho, u8(j), u8(i))
		}
	}

	mut s := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut prf_out := prf(p.eta1, sigma, n_ctr)
		s[i] = sample_poly_cbd(p.eta1, prf_out)
		subtle.zeroize(mut prf_out)
		n_ctr++
	}

	mut e := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut prf_out := prf(p.eta1, sigma, n_ctr)
		e[i] = sample_poly_cbd(p.eta1, prf_out)
		subtle.zeroize(mut prf_out)
		n_ctr++
	}
	subtle.zeroize(mut sigma)

	mut s_hat := []Poly{len: p.k}
	mut e_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		s_hat[i] = ntt(s[i])
		e_hat[i] = ntt(e[i])
		subtle.zeroize_i16(mut s[i][..])
		subtle.zeroize_i16(mut e[i][..])
	}

	mut t_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut acc := Poly{}
		for j in 0 .. p.k {
			prod := poly_basemul_mont(a_hat[i][j], s_hat[j])
			acc = poly_add(acc, prod)
		}
		acc = poly_tomont(acc)
		t_hat[i] = poly_add(acc, e_hat[i])
	}

	mut ek_pke := []u8{cap: 384 * p.k + 32}
	mut dk_pke := []u8{cap: 384 * p.k}
	for i in 0 .. p.k {
		ek_pke << byte_encode_12(t_hat[i])
		dk_pke << byte_encode_12(s_hat[i])
		subtle.zeroize_i16(mut s_hat[i][..])
		subtle.zeroize_i16(mut e_hat[i][..])
	}
	ek_pke << rho

	return ek_pke, dk_pke
}

// kpke_encrypt implements FIPS 203 Algorithm 14 (K-PKE.Encrypt).
@[direct_array_access]
fn kpke_encrypt(ek_pke []u8, m []u8, r []u8, p Params) ![]u8 {
	mut t_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		t_hat[i] = byte_decode_12_checked(ek_pke[384 * i..384 * (i + 1)])!
	}
	rho := ek_pke[384 * p.k..384 * p.k + 32]

	mut n_ctr := u8(0)
	mut a_hat := [][]Poly{len: p.k, init: []Poly{len: p.k}}
	for i in 0 .. p.k {
		for j in 0 .. p.k {
			a_hat[i][j] = sample_ntt(rho, u8(j), u8(i))
		}
	}

	mut y := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut prf_out := prf(p.eta1, r, n_ctr)
		y[i] = sample_poly_cbd(p.eta1, prf_out)
		subtle.zeroize(mut prf_out)
		n_ctr++
	}

	mut e1 := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut prf_out := prf(p.eta2, r, n_ctr)
		e1[i] = sample_poly_cbd(p.eta2, prf_out)
		subtle.zeroize(mut prf_out)
		n_ctr++
	}

	mut prf_e2 := prf(p.eta2, r, n_ctr)
	mut e2 := sample_poly_cbd(p.eta2, prf_e2)
	subtle.zeroize(mut prf_e2)

	mut y_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		y_hat[i] = ntt(y[i])
		subtle.zeroize_i16(mut y[i][..])
	}

	mut u := []Poly{len: p.k}
	for i in 0 .. p.k {
		mut acc := Poly{}
		for j in 0 .. p.k {
			// A^T * y: entry (j, i)
			prod := poly_basemul_mont(a_hat[j][i], y_hat[j])
			acc = poly_add(acc, prod)
		}
		u[i] = poly_add(inv_ntt(acc), e1[i])
		subtle.zeroize_i16(mut e1[i][..])
	}

	mut mu := poly_decode_decompress(1, m)
	mut v_acc := Poly{}
	for i in 0 .. p.k {
		prod := poly_basemul_mont(t_hat[i], y_hat[i])
		v_acc = poly_add(v_acc, prod)
		subtle.zeroize_i16(mut y_hat[i][..])
	}
	v := poly_add(poly_add(inv_ntt(v_acc), e2), mu)
	subtle.zeroize_i16(mut e2[..])
	subtle.zeroize_i16(mut mu[..])

	mut c := []u8{cap: 32 * (p.du * p.k + p.dv)}
	for i in 0 .. p.k {
		c << poly_compress_encode(p.du, u[i])
	}
	c << poly_compress_encode(p.dv, v)
	return c
}

// kpke_decrypt implements FIPS 203 Algorithm 15 (K-PKE.Decrypt).
@[direct_array_access]
fn kpke_decrypt(dk_pke []u8, c []u8, p Params) []u8 {
	u_stride := 32 * p.du
	u_total := u_stride * p.k

	mut u := []Poly{len: p.k}
	for i in 0 .. p.k {
		u[i] = poly_decode_decompress(p.du, c[i * u_stride..(i + 1) * u_stride])
	}
	v := poly_decode_decompress(p.dv, c[u_total..])

	mut s_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		s_hat[i] = byte_decode_12(dk_pke[384 * i..384 * (i + 1)])
	}

	mut acc := Poly{}
	defer {
		for i in 0 .. p.k {
			subtle.zeroize_i16(mut s_hat[i][..])
		}
		subtle.zeroize_i16(mut acc[..])
	}
	for i in 0 .. p.k {
		u_hat := ntt(u[i])
		prod := poly_basemul_mont(s_hat[i], u_hat)
		acc = poly_add(acc, prod)
	}
	mut w := poly_sub(v, inv_ntt(acc))
	defer {
		subtle.zeroize_i16(mut w[..])
	}
	m := poly_compress_encode(1, w)
	return m
}
