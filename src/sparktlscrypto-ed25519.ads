--  SPARKTLS Ed25519 — EdDSA signatures over Curve25519
--
--  Drop-in replacement for SPARKNaCl.Sign using Fiat Crypto
--  field arithmetic (5×51-bit limbs) for ~10x speedup.
--
--  Implements RFC 8032 Ed25519.

with SPARKNaCl; use SPARKNaCl;

package SPARKTLSCrypto.Ed25519 with
   SPARK_Mode => On
is
   --  Sign a message. SM receives the 64-byte signature followed by M.
   --
   --  The nonce is deterministic (RFC 8032, FIPS 186-5 7.6): the same key
   --  and message always give the same nonce. A caller that signs a
   --  message an attacker can make it sign twice, with one run faulted
   --  (Rowhammer, glitching), gives up the private key from the two
   --  signatures. Include fresh randomness of your own in every signed
   --  message; TLS does, through its handshake randoms.
   procedure Sign
     (SM : out Byte_Seq;
      M  : in  Byte_Seq;
      SK : in  Bytes_64)
   with Pre => SM'First = 0
               and SM'Length = M'Length + 64
               and SM'Last < N32'Last - 256
               and M'First = 0;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Sign, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Verify a signed message. If valid, M(0..Msg_Len-1) holds the message.
   --  Acceptance policy (FIPS 186-5 7.7): S < L, a canonical R, and a public
   --  key A that decodes under 7.3 -- its y-coordinate below p, and not
   --  x = 0 with the sign bit set. The check is cofactorless,
   --  [S]B = R + [k]A, which 7.7 step 3 allows.
   procedure Open
     (M       :    out Byte_Seq;
      Valid   :    out Boolean;
      Msg_Len :    out I32;
      SM      : in     Byte_Seq;
      PK      : in     Bytes_32)
   with Pre => SM'First = 0
               and SM'Length >= 64
               and SM'Last < N32'Last - 256
               and M'First = 0
               and M'Length = SM'Length;

   --  Derive keypair from 32-byte seed.
   --  PK = public key (32 bytes), SK = secret key (64 bytes = seed || PK)
   procedure Keypair
     (Seed : in     Bytes_32;
      PK   :    out Bytes_32;
      SK   :    out Bytes_64);
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Keypair, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Compute clamp(N) * basepoint in Edwards, output as Montgomery u-coord.
   --  Used by X25519 keypair generation for fixed-base speedup.
   procedure Scalar_Mult_Base_To_Montgomery
     (U : out Bytes_32;
      N : in  Bytes_32);
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Scalar_Mult_Base_To_Montgomery, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Test helpers: expose private ASR operations for unit testing
   function Test_ASR_8 (X : I64) return I64;
   function Test_ASR_4 (X : I64) return I64;

end SPARKTLSCrypto.Ed25519;
