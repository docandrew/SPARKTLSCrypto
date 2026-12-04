--  SPARKTLSCrypto Fiat P-384 — Formally verified field arithmetic
--
--  Faithful SPARK Ada port of fiat-crypto's p384_64.c
--  (MIT PLV, Coq-proven, word-by-word Montgomery, 6x64-bit limbs)
--  p = 2^384 - 2^128 - 2^96 + 2^32 - 1

with Interfaces; use Interfaces;
with SPARKNaCl;  use SPARKNaCl;

package SPARKTLSCrypto.Fiat_P384 with
   SPARK_Mode => On
is
   type FE is array (0 .. 5) of Unsigned_64;

   --  1 in Montgomery domain: 2^384 mod p384
   FE_One : constant FE :=
     (16#FFFF_FFFF_0000_0001#,
      16#0000_0000_FFFF_FFFF#,
      16#0000_0000_0000_0001#,
      16#0000_0000_0000_0000#,
      16#0000_0000_0000_0000#,
      16#0000_0000_0000_0000#);

   FE_Zero : constant FE := (others => 0);

   P384_Prime : constant FE :=
     (16#0000_0000_FFFF_FFFF#,
      16#FFFF_FFFF_0000_0000#,
      16#FFFF_FFFF_FFFF_FFFE#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#);

   ----------------------------------------------------------------
   --  Field arithmetic (all in Montgomery domain, pure SPARK)
   ----------------------------------------------------------------

   function Mul (Arg1, Arg2 : FE) return FE with Inline;
   function Sqr (Arg1 : FE) return FE with Inline;
   function Add (Arg1, Arg2 : FE) return FE with Inline;
   function Sub (Arg1, Arg2 : FE) return FE with Inline;
   function Opp (Arg1 : FE) return FE with Inline;
   function From_Montgomery (Arg1 : FE) return FE with Inline;
   function To_Montgomery (Arg1 : FE) return FE with Inline;
   function Selectznz (Cond : Unsigned_64; Arg2, Arg3 : FE) return FE
   with Inline;
   function From_Bytes (Arg1 : Byte_Seq) return FE
   with Pre => Arg1'Length = 48;

   procedure To_Bytes (Out1 : out Byte_Seq; Arg1 : FE)
   with Pre => Out1'Length = 48;

   --  Returns nonzero if Arg1 /= 0, else 0
   procedure Nonzero (Out1 : out Unsigned_64; Arg1 : FE);

end SPARKTLSCrypto.Fiat_P384;
