// BoringSSL cryptographic differential oracle for SPARKTLSCrypto.
// Exposes flat C entry points for RSA (PKCS#1 v1.5 & PSS), ECDSA (P-256 &
// P-384), ECDHE (P-256, P-384, X25519), Ed25519, AEAD (AES-128/256-GCM &
// ChaCha20-Poly1305), SHA-1/256/384/512, HMAC, HKDF, Poly1305, and Base64.

#include <cstdint>
#include <cstring>
#include <vector>

#include <openssl/aead.h>
#include <openssl/base64.h>
#include <openssl/bn.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/nid.h>
#include <openssl/poly1305.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

extern "C" {

static const EVP_MD *md_from_id(int alg) {
  switch (alg) {
    case 0: return EVP_sha256();
    case 1: return EVP_sha384();
    case 2: return EVP_sha512();
    default: return nullptr;
  }
}

static int nid_from_id(int alg) {
  switch (alg) {
    case 0: return NID_sha256;
    case 1: return NID_sha384;
    case 2: return NID_sha512;
    default: return NID_undef;
  }
}

static bssl::UniquePtr<RSA> make_rsa_pub(const uint8_t *n_buf, size_t n_len,
                                         uint32_t e_val) {
  bssl::UniquePtr<RSA> rsa(RSA_new());
  bssl::UniquePtr<BIGNUM> n(BN_bin2bn(n_buf, n_len, nullptr));
  bssl::UniquePtr<BIGNUM> e(BN_new());
  if (!rsa || !n || !e || !BN_set_word(e.get(), e_val)) {
    return nullptr;
  }
  if (!RSA_set0_key(rsa.get(), n.release(), e.release(), nullptr)) {
    return nullptr;
  }
  return rsa;
}

// Generate an RSA keypair with balanced primes (each n_len/2 bytes) and
// exponent e = 65537. Returns 1 on success, 0 on failure.
int bssl_rsa_keygen(int bits,
                    uint8_t *n_out, uint8_t *d_out,
                    uint8_t *p_out, uint8_t *q_out,
                    uint8_t *dp_out, uint8_t *dq_out, uint8_t *qi_out) {
  size_t mod_len = (size_t)((bits + 7) / 8);
  size_t prime_len = mod_len / 2;
  bssl::UniquePtr<RSA> rsa(RSA_new());
  bssl::UniquePtr<BIGNUM> e(BN_new());
  if (!rsa || !e || !BN_set_word(e.get(), 65537)) return 0;
  if (!RSA_generate_key_ex(rsa.get(), bits, e.get(), nullptr)) return 0;

  const BIGNUM *n = nullptr, *pub_e = nullptr, *d = nullptr;
  const BIGNUM *p = nullptr, *q = nullptr;
  const BIGNUM *dmp1 = nullptr, *dmq1 = nullptr, *iqmp = nullptr;
  RSA_get0_key(rsa.get(), &n, &pub_e, &d);
  RSA_get0_factors(rsa.get(), &p, &q);
  RSA_get0_crt_params(rsa.get(), &dmp1, &dmq1, &iqmp);
  if (!n || !d || !p || !q || !dmp1 || !dmq1 || !iqmp) return 0;
  if (!BN_bn2bin_padded(n_out, mod_len, n)) return 0;
  if (!BN_bn2bin_padded(d_out, mod_len, d)) return 0;
  if (!BN_bn2bin_padded(p_out, prime_len, p)) return 0;
  if (!BN_bn2bin_padded(q_out, prime_len, q)) return 0;
  if (!BN_bn2bin_padded(dp_out, prime_len, dmp1)) return 0;
  if (!BN_bn2bin_padded(dq_out, prime_len, dmq1)) return 0;
  if (!BN_bn2bin_padded(qi_out, prime_len, iqmp)) return 0;
  return 1;
}

// Verify RSA-PSS (MGF1 = hash, salt_len = hash_len). Returns 1 valid, 0 invalid.
int bssl_rsa_verify_pss(const uint8_t *hash, size_t hash_len, int hash_alg,
                        const uint8_t *n_buf, size_t n_len, uint32_t e_val,
                        const uint8_t *sig, size_t sig_len) {
  const EVP_MD *md = md_from_id(hash_alg);
  if (!md || hash_len != EVP_MD_size(md)) return 0;
  if (e_val < 3 || (e_val & 1) == 0) return 0;
  auto rsa = make_rsa_pub(n_buf, n_len, e_val);
  if (!rsa) return 0;
  if (sig_len != RSA_size(rsa.get())) return 0;
  return RSA_verify_pss_mgf1(rsa.get(), hash, hash_len, md, md,
                             (int)hash_len, sig, sig_len) == 1 ? 1 : 0;
}

// Verify RSA PKCS#1 v1.5. Returns 1 valid, 0 invalid.
int bssl_rsa_verify_pkcs1(const uint8_t *hash, size_t hash_len, int hash_alg,
                          const uint8_t *n_buf, size_t n_len, uint32_t e_val,
                          const uint8_t *sig, size_t sig_len) {
  int nid = nid_from_id(hash_alg);
  if (nid == NID_undef) return 0;
  if (e_val < 3 || (e_val & 1) == 0) return 0;
  auto rsa = make_rsa_pub(n_buf, n_len, e_val);
  if (!rsa) return 0;
  if (sig_len != RSA_size(rsa.get())) return 0;
  return RSA_verify(nid, hash, hash_len, sig, sig_len, rsa.get()) == 1 ? 1 : 0;
}

// Sign RSA-PSS with BoringSSL using full key (n, e, d, p, q, dp, dq, qi).
int bssl_rsa_sign_pss(const uint8_t *hash, size_t hash_len, int hash_alg,
                      const uint8_t *n_buf, size_t n_len, uint32_t e_val,
                      const uint8_t *d_buf,
                      const uint8_t *p_buf, const uint8_t *q_buf,
                      const uint8_t *dp_buf, const uint8_t *dq_buf,
                      const uint8_t *qi_buf,
                      uint8_t *sig_out, size_t *sig_len_out) {
  const EVP_MD *md = md_from_id(hash_alg);
  if (!md) return 0;
  size_t plen = n_len / 2;
  bssl::UniquePtr<RSA> rsa(RSA_new());
  bssl::UniquePtr<BIGNUM> n(BN_bin2bn(n_buf, n_len, nullptr));
  bssl::UniquePtr<BIGNUM> e(BN_new());
  bssl::UniquePtr<BIGNUM> d(BN_bin2bn(d_buf, n_len, nullptr));
  bssl::UniquePtr<BIGNUM> p(BN_bin2bn(p_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> q(BN_bin2bn(q_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> dp(BN_bin2bn(dp_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> dq(BN_bin2bn(dq_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> qi(BN_bin2bn(qi_buf, plen, nullptr));
  if (!rsa || !n || !e || !d || !p || !q || !dp || !dq || !qi ||
      !BN_set_word(e.get(), e_val)) return 0;
  if (!RSA_set0_key(rsa.get(), n.release(), e.release(), d.release())) return 0;
  if (!RSA_set0_factors(rsa.get(), p.release(), q.release())) return 0;
  if (!RSA_set0_crt_params(rsa.get(), dp.release(), dq.release(), qi.release())) return 0;
  size_t out_len = 0;
  if (!RSA_sign_pss_mgf1(rsa.get(), &out_len, sig_out, n_len,
                         hash, hash_len, md, md, (int)hash_len)) {
    return 0;
  }
  *sig_len_out = out_len;
  return 1;
}

// Sign RSA PKCS#1 v1.5 with BoringSSL.
int bssl_rsa_sign_pkcs1(const uint8_t *hash, size_t hash_len, int hash_alg,
                        const uint8_t *n_buf, size_t n_len, uint32_t e_val,
                        const uint8_t *d_buf,
                        const uint8_t *p_buf, const uint8_t *q_buf,
                        const uint8_t *dp_buf, const uint8_t *dq_buf,
                        const uint8_t *qi_buf,
                        uint8_t *sig_out, size_t *sig_len_out) {
  int nid = nid_from_id(hash_alg);
  if (nid == NID_undef) return 0;
  size_t plen = n_len / 2;
  bssl::UniquePtr<RSA> rsa(RSA_new());
  bssl::UniquePtr<BIGNUM> n(BN_bin2bn(n_buf, n_len, nullptr));
  bssl::UniquePtr<BIGNUM> e(BN_new());
  bssl::UniquePtr<BIGNUM> d(BN_bin2bn(d_buf, n_len, nullptr));
  bssl::UniquePtr<BIGNUM> p(BN_bin2bn(p_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> q(BN_bin2bn(q_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> dp(BN_bin2bn(dp_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> dq(BN_bin2bn(dq_buf, plen, nullptr));
  bssl::UniquePtr<BIGNUM> qi(BN_bin2bn(qi_buf, plen, nullptr));
  if (!rsa || !n || !e || !d || !p || !q || !dp || !dq || !qi ||
      !BN_set_word(e.get(), e_val)) return 0;
  if (!RSA_set0_key(rsa.get(), n.release(), e.release(), d.release())) return 0;
  if (!RSA_set0_factors(rsa.get(), p.release(), q.release())) return 0;
  if (!RSA_set0_crt_params(rsa.get(), dp.release(), dq.release(), qi.release())) return 0;
  unsigned int out_len = 0;
  if (!RSA_sign(nid, hash, (unsigned int)hash_len, sig_out, &out_len, rsa.get())) {
    return 0;
  }
  *sig_len_out = out_len;
  return 1;
}

// ECDSA verify for P-256 (coord_len=32) or P-384 (coord_len=48).
// Returns 1 valid, 0 invalid.
int bssl_ecdsa_verify(int curve_bits,
                      const uint8_t *hash, size_t hash_len,
                      const uint8_t *qx, const uint8_t *qy,
                      const uint8_t *r_buf, const uint8_t *s_buf) {
  int nid = (curve_bits == 256) ? NID_X9_62_prime256v1 : NID_secp384r1;
  size_t clen = (curve_bits == 256) ? 32 : 48;
  bssl::UniquePtr<EC_KEY> eckey(EC_KEY_new_by_curve_name(nid));
  if (!eckey) return 0;
  const EC_GROUP *grp = EC_KEY_get0_group(eckey.get());
  std::vector<uint8_t> unc(1 + 2 * clen);
  unc[0] = 0x04;
  memcpy(unc.data() + 1, qx, clen);
  memcpy(unc.data() + 1 + clen, qy, clen);
  bssl::UniquePtr<EC_POINT> pt(EC_POINT_new(grp));
  if (!pt || !EC_POINT_oct2point(grp, pt.get(), unc.data(), unc.size(), nullptr)) {
    return 0;
  }
  if (!EC_KEY_set_public_key(eckey.get(), pt.get())) return 0;
  if (!EC_KEY_check_key(eckey.get())) return 0;

  bssl::UniquePtr<ECDSA_SIG> sig(ECDSA_SIG_new());
  bssl::UniquePtr<BIGNUM> r(BN_bin2bn(r_buf, clen, nullptr));
  bssl::UniquePtr<BIGNUM> s(BN_bin2bn(s_buf, clen, nullptr));
  if (!sig || !r || !s) return 0;
  if (!ECDSA_SIG_set0(sig.get(), r.release(), s.release())) return 0;
  return ECDSA_do_verify(hash, hash_len, sig.get(), eckey.get()) == 1 ? 1 : 0;
}

// ECDSA sign with BoringSSL (outputs raw r, s padded to clen).
int bssl_ecdsa_sign(int curve_bits,
                    const uint8_t *hash, size_t hash_len,
                    const uint8_t *d_buf,
                    uint8_t *r_out, uint8_t *s_out) {
  int nid = (curve_bits == 256) ? NID_X9_62_prime256v1 : NID_secp384r1;
  size_t clen = (curve_bits == 256) ? 32 : 48;
  bssl::UniquePtr<EC_KEY> eckey(EC_KEY_new_by_curve_name(nid));
  bssl::UniquePtr<BIGNUM> d(BN_bin2bn(d_buf, clen, nullptr));
  if (!eckey || !d || !EC_KEY_set_private_key(eckey.get(), d.get())) return 0;
  bssl::UniquePtr<ECDSA_SIG> sig(ECDSA_do_sign(hash, hash_len, eckey.get()));
  if (!sig) return 0;
  const BIGNUM *r = nullptr, *s = nullptr;
  ECDSA_SIG_get0(sig.get(), &r, &s);
  if (!BN_bn2bin_padded(r_out, clen, r) || !BN_bn2bin_padded(s_out, clen, s)) {
    return 0;
  }
  return 1;
}

// ECDH for P-256 (clen=32) or P-384 (clen=48).
// peer_pub is 1 + 2*clen bytes (04 || x || y). Returns 1 on success, 0 on reject.
int bssl_ecdh(int curve_bits,
              const uint8_t *sk, const uint8_t *peer_pub, size_t peer_len,
              uint8_t *ss_out) {
  int nid = (curve_bits == 256) ? NID_X9_62_prime256v1 : NID_secp384r1;
  size_t clen = (curve_bits == 256) ? 32 : 48;
  bssl::UniquePtr<EC_KEY> eckey(EC_KEY_new_by_curve_name(nid));
  bssl::UniquePtr<BIGNUM> d(BN_bin2bn(sk, clen, nullptr));
  if (!eckey || !d || !EC_KEY_set_private_key(eckey.get(), d.get())) return 0;
  const EC_GROUP *grp = EC_KEY_get0_group(eckey.get());
  bssl::UniquePtr<EC_POINT> pt(EC_POINT_new(grp));
  if (!pt || !EC_POINT_oct2point(grp, pt.get(), peer_pub, peer_len, nullptr)) {
    return 0;
  }
  // Reject point at infinity
  if (EC_POINT_is_at_infinity(grp, pt.get())) return 0;
  int n = ECDH_compute_key(ss_out, clen, pt.get(), eckey.get(), nullptr);
  return (n == (int)clen) ? 1 : 0;
}

// X25519: returns 1 if non-zero output (BoringSSL X25519 returns 0 on all-zero).
int bssl_x25519(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32]) {
  return X25519(out, sk, pk) == 1 ? 1 : 0;
}

// Ed25519 keypair from 32-byte seed, sign, verify.
void bssl_ed25519_keypair(const uint8_t seed[32], uint8_t pk[32], uint8_t sk[64]) {
  ED25519_keypair_from_seed(pk, sk, seed);
}

int bssl_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                      const uint8_t sk[64]) {
  return ED25519_sign(sig, msg, msg_len, sk) == 1 ? 1 : 0;
}

int bssl_ed25519_verify(const uint8_t *msg, size_t msg_len,
                        const uint8_t sig[64], const uint8_t pk[32]) {
  return ED25519_verify(msg, msg_len, sig, pk) == 1 ? 1 : 0;
}

// AEAD seal: alg 0=AES-128-GCM, 1=AES-256-GCM, 2=ChaCha20-Poly1305.
// Outputs ciphertext (in_len bytes) into ct_out and 16-byte tag into tag_out.
int bssl_aead_seal(int alg,
                   const uint8_t *key, size_t key_len,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len,
                   uint8_t *ct_out, uint8_t tag_out[16]) {
  const EVP_AEAD *aead = nullptr;
  if (alg == 0) aead = EVP_aead_aes_128_gcm();
  else if (alg == 1) aead = EVP_aead_aes_256_gcm();
  else if (alg == 2) aead = EVP_aead_chacha20_poly1305();
  else return 0;

  EVP_AEAD_CTX ctx;
  EVP_AEAD_CTX_zero(&ctx);
  if (!EVP_AEAD_CTX_init(&ctx, aead, key, key_len, 16, nullptr)) return 0;
  size_t tag_len = 0;
  int ok = EVP_AEAD_CTX_seal_scatter(
      &ctx, ct_out, tag_out, &tag_len, 16,
      nonce, nonce_len, pt, pt_len, nullptr, 0, aad, aad_len);
  EVP_AEAD_CTX_cleanup(&ctx);
  return (ok == 1 && tag_len == 16) ? 1 : 0;
}

// AEAD open: returns 1 valid, 0 invalid.
int bssl_aead_open(int alg,
                   const uint8_t *key, size_t key_len,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t tag[16],
                   uint8_t *pt_out) {
  const EVP_AEAD *aead = nullptr;
  if (alg == 0) aead = EVP_aead_aes_128_gcm();
  else if (alg == 1) aead = EVP_aead_aes_256_gcm();
  else if (alg == 2) aead = EVP_aead_chacha20_poly1305();
  else return 0;

  EVP_AEAD_CTX ctx;
  EVP_AEAD_CTX_zero(&ctx);
  if (!EVP_AEAD_CTX_init(&ctx, aead, key, key_len, 16, nullptr)) return 0;
  int ok = EVP_AEAD_CTX_open_gather(
      &ctx, pt_out, nonce, nonce_len, ct, ct_len, tag, 16, aad, aad_len);
  EVP_AEAD_CTX_cleanup(&ctx);
  return ok == 1 ? 1 : 0;
}

// Hashes
void bssl_sha1(const uint8_t *m, size_t len, uint8_t out[20]) {
  SHA1(m, len, out);
}
void bssl_sha256(const uint8_t *m, size_t len, uint8_t out[32]) {
  SHA256(m, len, out);
}
void bssl_sha384(const uint8_t *m, size_t len, uint8_t out[48]) {
  SHA384(m, len, out);
}
void bssl_sha512(const uint8_t *m, size_t len, uint8_t out[64]) {
  SHA512(m, len, out);
}

// HMAC
int bssl_hmac(int alg, const uint8_t *key, size_t key_len,
              const uint8_t *m, size_t m_len, uint8_t *out) {
  const EVP_MD *md = md_from_id(alg);
  if (!md) return 0;
  unsigned int out_len = 0;
  return HMAC(md, key, key_len, m, m_len, out, &out_len) != nullptr ? 1 : 0;
}

// HKDF (Extract + Expand)
int bssl_hkdf(int alg,
              const uint8_t *ikm, size_t ikm_len,
              const uint8_t *salt, size_t salt_len,
              const uint8_t *info, size_t info_len,
              uint8_t *okm, size_t okm_len) {
  const EVP_MD *md = md_from_id(alg);
  if (!md) return 0;
  return HKDF(okm, okm_len, md, ikm, ikm_len, salt, salt_len, info, info_len) == 1 ? 1 : 0;
}

// Poly1305
void bssl_poly1305(const uint8_t key[32], const uint8_t *m, size_t len,
                   uint8_t tag[16]) {
  poly1305_state st;
  CRYPTO_poly1305_init(&st, key);
  CRYPTO_poly1305_update(&st, m, len);
  CRYPTO_poly1305_finish(&st, tag);
}

// Base64 strict decode (BoringSSL EVP_DecodeBase64 rejects non-zero pad bits)
int bssl_base64_decode(const uint8_t *in, size_t in_len,
                       uint8_t *out, size_t max_out, size_t *out_len) {
  return EVP_DecodeBase64(out, out_len, max_out, in, in_len) == 1 ? 1 : 0;
}

size_t bssl_base64_encode(const uint8_t *in, size_t in_len, uint8_t *out) {
  return EVP_EncodeBlock(out, in, in_len);
}

// Raw RSA private operation: out = em^d mod n (for crafting near-valid
// malformed PKCS#1 v1.5 and PSS EM blocks to fuzz padding verifiers directly).
int bssl_rsa_raw_priv(const uint8_t *em, size_t len,
                      const uint8_t *n_buf, const uint8_t *d_buf,
                      uint8_t *sig_out) {
  bssl::UniquePtr<BIGNUM> m(BN_bin2bn(em, len, nullptr));
  bssl::UniquePtr<BIGNUM> n(BN_bin2bn(n_buf, len, nullptr));
  bssl::UniquePtr<BIGNUM> d(BN_bin2bn(d_buf, len, nullptr));
  bssl::UniquePtr<BIGNUM> r(BN_new());
  bssl::UniquePtr<BN_CTX> ctx(BN_CTX_new());
  if (!m || !n || !d || !r || !ctx) return 0;
  if (BN_cmp(m.get(), n.get()) >= 0) return 0;
  if (!BN_mod_exp(r.get(), m.get(), d.get(), n.get(), ctx.get())) return 0;
  return BN_bn2bin_padded(sig_out, len, r.get()) == 1 ? 1 : 0;
}

}  // extern "C"
