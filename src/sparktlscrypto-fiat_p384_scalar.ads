--  SPARKTLSCrypto Fiat P-384 Scalar — Formally verified group-order arithmetic
--
--  Faithful SPARK Ada port of fiat-crypto's p384_scalar_64.c
--  (MIT PLV, Coq-proven, word-by-word Montgomery, 6x64-bit limbs)
--  n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

with Interfaces; use Interfaces;
with SPARKNaCl;  use SPARKNaCl;

package SPARKTLSCrypto.Fiat_P384_Scalar with
   SPARK_Mode => On
is
   type FE is array (0 .. 5) of Unsigned_64;

   --  1 in Montgomery domain: 2^384 mod n384
   FE_One : constant FE :=
     (16#1313_E695_333A_D68D#,
      16#A7E5_F24D_B74F_5885#,
      16#389C_B27E_0BC8_D220#,
      16#0000_0000_0000_0000#,
      16#0000_0000_0000_0000#,
      16#0000_0000_0000_0000#);

   FE_Zero : constant FE := (others => 0);

   P384_Order : constant FE :=
     (16#ECEC_196A_CCC5_2973#,
      16#581A_0DB2_48B0_A77A#,
      16#C763_4D81_F437_2DDF#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#);

   ----------------------------------------------------------------
   --  Scalar field arithmetic mod n (Montgomery domain, pure SPARK)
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

end SPARKTLSCrypto.Fiat_P384_Scalar;
