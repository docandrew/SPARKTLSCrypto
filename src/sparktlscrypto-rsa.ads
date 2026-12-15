--  SPARKTLS RSA Signature Verification
--  Ported from BearSSL i32 implementation (Thomas Pornin, MIT license)
--
--  Verification:
--    - RSA-PSS (RFC 8017 §9.1, EMSA-PSS)
--    - RSA PKCS#1 v1.5 (RFC 8017 §9.2, EMSA-PKCS1-v1_5)
--  Signing: PSS only.
--  Supports RSA keys up to 4096 bits.
--  Supports SHA-256, SHA-384, and SHA-512 hash variants.

with SPARKNaCl; use SPARKNaCl;
with SPARKTLSCrypto.BigNat64;

package SPARKTLSCrypto.RSA with
   SPARK_Mode => On
is
   --  Maximum RSA key size in bits and words
   Max_RSA_Bits  : constant := 8192;
   Max_RSA_Words : constant := Max_RSA_Bits / 32;  --  256
   Max_RSA_Bytes : constant := Max_RSA_Bits / 8;   --  1024

   --  Big integer: element 0 = bit length, elements 1..N = value words
   --  (little-endian word order, each word is full 32 bits)
   subtype Big_Int_Index is Natural range 0 .. Max_RSA_Words;
   type Big_Int is array (Big_Int_Index) of Unsigned_32;

   --  Hash algorithm selector for RSA-PSS
   type PSS_Hash is (PSS_SHA256, PSS_SHA384, PSS_SHA512);

   function PSS_Hash_Length (Alg : PSS_Hash) return N32 is
     (case Alg is
         when PSS_SHA256 => 32,
         when PSS_SHA384 => 48,
         when PSS_SHA512 => 64);

   --  Verify an RSA-PSS-RSAE signature.
   --
   --  M_Hash     : the hash of the signed message (up to 64 bytes)
   --  Hash_Len   : length of hash in bytes (32, 48, or 64)
   --  Hash_Alg   : which hash was used (determines MGF1 + salt_len)
   --  Modulus    : RSA modulus (big-endian bytes)
   --  Mod_Len    : length of modulus in bytes
   --  Exponent   : RSA public exponent (typically 65537)
   --  Signature  : RSA signature (big-endian bytes, same length as modulus)
   --  Sig_Len    : length of signature in bytes
   --
   --  Returns True if the signature is valid.
   function Verify_PSS
     (M_Hash    : in Byte_Seq;
      Hash_Len  : in N32;
      Hash_Alg  : in PSS_Hash;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Hash_Len = PSS_Hash_Length (Hash_Alg)
               and then M_Hash'First = 0
               and then M_Hash'Last >= N32 (Hash_Len) - 1
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   --  Convenience wrappers

   function Verify_PSS_SHA256
     (Hash      : in Bytes_32;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   function Verify_PSS_SHA384
     (Hash      : in Bytes_48;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   function Verify_PSS_SHA512
     (Hash      : in Bytes_64;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   --  Verify an RSA PKCS#1 v1.5 signature (EMSA-PKCS1-v1_5, RFC 8017 §9.2).
   --
   --  Hash_Len uniquely selects the DigestInfo prefix used during
   --  verification (32 = SHA-256, 48 = SHA-384, 64 = SHA-512).
   --  Returns True if the signature is valid.
   function Verify_PKCS1_v1_5
     (M_Hash    : in Byte_Seq;
      Hash_Len  : in N32;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Hash_Len in 32 | 48 | 64
               and then M_Hash'First = 0
               and then M_Hash'Last >= N32 (Hash_Len) - 1
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   --  Convenience wrappers

   function Verify_PKCS1_v1_5_SHA256
     (Hash      : in Bytes_32;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   function Verify_PKCS1_v1_5_SHA384
     (Hash      : in Bytes_48;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   function Verify_PKCS1_v1_5_SHA512
     (Hash      : in Bytes_64;
      Modulus   : in Byte_Seq;
      Mod_Len   : in N32;
      Exponent  : in Unsigned_32;
      Signature : in Byte_Seq;
      Sig_Len   : in N32) return Boolean
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Sig_Len = Mod_Len
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Sig_Len) - 1
               and then Signature'Last < N32'Last;

   --  CRT form of the private key (RFC 8017 §3.2 (ii)). Each component
   --  is big-endian, right-aligned in a Prime_Len-byte field:
   --    P, Q       the primes (Prime_Len bytes each, n = p * q)
   --    DP, DQ     d mod (p - 1), d mod (q - 1)
   --    QInv       q^-1 mod p
   --  Signing with a Valid CRT_Params runs two half-size exponentiations
   --  (about 4x faster than the plain d exponent) and checks the result
   --  against the public key before releasing it (Boneh-DeMillo-Lipton
   --  fault defence). Any shape problem with the parameters, or a failed
   --  check, falls back to the plain exponent.
   Max_RSA_Prime_Bytes : constant := Max_RSA_Bytes / 2;
   subtype Prime_Bytes is Byte_Seq (0 .. Max_RSA_Prime_Bytes - 1);

   type CRT_Params is record
      Valid     : Boolean := False;
      Prime_Len : N32 range 0 .. Max_RSA_Prime_Bytes := 0;
      P         : Prime_Bytes := (others => 0);
      Q         : Prime_Bytes := (others => 0);
      DP        : Prime_Bytes := (others => 0);
      DQ        : Prime_Bytes := (others => 0);
      QInv      : Prime_Bytes := (others => 0);
   end record;

   No_CRT : constant CRT_Params := (others => <>);

   --  The public operation X := X^e mod n. Public so that the tests can
   --  check the CRT primitive below independently of the signers.
   procedure RSA_Public
     (X       : in out Byte_Seq;
      X_Len   : in     Natural;
      Modulus : in     Byte_Seq;
      Mod_Len : in     Natural;
      Exp     : in     Unsigned_32;
      --  OK: every check passed, INCLUDING 0 <= s < n (the CRT signer's
      --  verify-after-sign consumes this one bit). Structural_OK: the
      --  public checks alone (lengths, odd modulus, exponent), so a
      --  verifier can branch on it without branching on the signature.
      --  Reduced_Mask: all-ones iff 0 <= s < n, computed without a branch,
      --  for the verifiers to fold into their accept/reject accumulator.
      OK            :    out Boolean;
      Structural_OK :    out Boolean;
      Reduced_Mask  :    out SPARKTLSCrypto.BigNat64.Word)
   with Always_Terminates,
        Pre => X'First = 0 and X'Last < N32'Last
               and Modulus'First = 0 and Modulus'Last < N32'Last
               and Mod_Len <= Max_RSA_Bytes
               and (Mod_Len = 0 or else N32 (Mod_Len) - 1 <= Modulus'Last)
               and (X_Len = 0 or else N32 (X_Len) - 1 <= X'Last);

   --  The CRT half of the private operation on its own: X := X^d mod n
   --  computed as m1 = X^dP mod p, m2 = X^dQ mod q, Garner recombination,
   --  with the exponents blinded by Blind (dP + k1 (p - 1), dQ + k2
   --  (q - 1)). OK = False on a shape mismatch (unbalanced primes, CRT
   --  exponents of the wrong size), in which case X is unchanged. The
   --  signing entries below call this first and re-encrypt the result
   --  with the public exponent before emitting it; this entry is public
   --  so that the tests can prove that the blinded CRT path, and not the
   --  plain fallback, produced a signature.
   procedure RSA_Private_CRT
     (X       : in out Byte_Seq;
      X_Len   : in     Natural;
      Modulus : in     Byte_Seq;
      Mod_Len : in     Natural;
      CRT     : in     CRT_Params;
      Blind   : in     Bytes_16;
      OK      :    out Boolean)
   with Pre => X'First = 0 and X'Last < N32'Last
               and Modulus'First = 0 and Modulus'Last < N32'Last
               and Mod_Len > 0 and Mod_Len <= Max_RSA_Bytes
               and X_Len = Mod_Len
               and N32 (Mod_Len) - 1 <= Modulus'Last
               and N32 (X_Len) - 1 <= X'Last
               and CRT.Prime_Len > 0
               and 2 * Natural (CRT.Prime_Len) = Mod_Len;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (RSA_Private_CRT, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Sign a message hash using RSA-PSS-RSAE.
   --
   --  M_Hash    : the hash of the content to sign
   --  Hash_Len  : length of hash (32, 48, or 64)
   --  Hash_Alg  : which hash algorithm
   --  Modulus   : RSA modulus n (big-endian)
   --  Mod_Len   : length of modulus in bytes
   --  Priv_Exp  : RSA private exponent d (big-endian, same length as modulus)
   --  Salt      : random salt (hash_len bytes)
   --  Signature : output buffer (at least Mod_Len bytes)
   --  OK        : True if signing succeeded
   --  Pub_Exp   : public exponent e; with CRT, enables the verify-after-
   --              sign check (0 = plain path)
   --  CRT       : optional CRT private key (see CRT_Params)
   --  Blind (both signing entries): 16 fresh random bytes from the
   --  caller's CSPRNG (SR-61). With CRT parameters the two private
   --  exponents are used as dP + k1 (p - 1) and dQ + k2 (q - 1), k1 and
   --  k2 being the two 64-bit halves of Blind, so the exponent bits walked
   --  differ on every signature while the result is unchanged. Without
   --  CRT parameters (no p, q) the plain exponent cannot be blinded and
   --  Blind is unused. The result never depends on Blind.
   procedure Sign_PSS
     (M_Hash    : in     Byte_Seq;
      Hash_Len  : in     N32;
      Hash_Alg  : in     PSS_Hash;
      Modulus   : in     Byte_Seq;
      Mod_Len   : in     N32;
      Priv_Exp  : in     Byte_Seq;
      Salt      : in     Byte_Seq;
      Signature :    out Byte_Seq;
      Sig_Len   :    out N32;
      OK        :    out Boolean;
      Blind     : in     Bytes_16;
      Pub_Exp   : in     Unsigned_32 := 0;
      CRT       : in     CRT_Params  := No_CRT)
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Hash_Len = PSS_Hash_Length (Hash_Alg)
               and then M_Hash'First = 0
               and then M_Hash'Last >= N32 (Hash_Len) - 1
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Priv_Exp'First = 0
               and then Priv_Exp'Last >= N32 (Mod_Len) - 1
               and then Priv_Exp'Last < N32'Last
               and then Salt'First = 0
               and then Salt'Last >= N32 (Hash_Len) - 1
               and then Signature'First = 0
               and then Signature'Last >= N32 (Mod_Len) - 1
               and then Signature'Last < N32'Last,
        Post => Sig_Len <= Mod_Len               --  signature <= modulus size
                and Sig_Len <= Max_RSA_Bytes     --  absolute bound
                and (if not OK then
                       Sig_Len = 0
                       and then (for all I in Signature'Range => Signature (I) = 0));
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Sign_PSS, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  RSA PKCS#1 v1.5 sign (RFC 8017 §8.2.1, §9.2 EMSA-PKCS1-v1_5).
   --  Hash_Len picks the DigestInfo prefix: 32=SHA256, 48=SHA384,
   --  64=SHA512.
   --  M_Hash    : message digest (Hash_Len bytes)
   --  Modulus   : RSA modulus n (Mod_Len bytes, big-endian)
   --  Priv_Exp  : RSA private exponent d (Mod_Len bytes, big-endian)
   --  Signature : output buffer (at least Mod_Len bytes)
   procedure Sign_PKCS1_v1_5
     (M_Hash    : in     Byte_Seq;
      Hash_Len  : in     N32;
      Modulus   : in     Byte_Seq;
      Mod_Len   : in     N32;
      Priv_Exp  : in     Byte_Seq;
      Signature :    out Byte_Seq;
      Sig_Len   :    out N32;
      OK        :    out Boolean;
      Blind     : in     Bytes_16;
      Pub_Exp   : in     Unsigned_32 := 0;
      CRT       : in     CRT_Params  := No_CRT)
   with Pre => Mod_Len >= 64 and then Mod_Len <= Max_RSA_Bytes
               and then Hash_Len in 32 | 48 | 64
               and then M_Hash'First = 0
               and then M_Hash'Last >= N32 (Hash_Len) - 1
               and then Modulus'First = 0
               and then Modulus'Last >= N32 (Mod_Len) - 1
               and then Modulus'Last < N32'Last
               and then Priv_Exp'First = 0
               and then Priv_Exp'Last >= N32 (Mod_Len) - 1
               and then Priv_Exp'Last < N32'Last
               and then Signature'First = 0
               and then Signature'Last >= N32 (Mod_Len) - 1
               and then Signature'Last < N32'Last,
        Post => Sig_Len <= Mod_Len
                and Sig_Len <= Max_RSA_Bytes
                and (if not OK then
                       Sig_Len = 0
                       and then (for all I in Signature'Range => Signature (I) = 0));
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Sign_PKCS1_v1_5, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

end SPARKTLSCrypto.RSA;
