--  SPARKTLS P-384 Field & Point Primitives (internal)
--
--  Field elements use Fiat Crypto's 6x64-bit Montgomery representation
--  (Coq-verified, mechanically generated from fiat-crypto p384_64.c).
--  Shared by P384.Point and P384.ECDSA.

with Interfaces; use Interfaces;
with SPARKNaCl;  use SPARKNaCl;
with SPARKTLSCrypto.Fiat_P384;

package SPARKTLSCrypto.P384.Field with
   SPARK_Mode => On
is
   W384 : constant := 6;

   subtype P384_FE is SPARKTLSCrypto.Fiat_P384.FE;

   FE_Zero : constant P384_FE := SPARKTLSCrypto.Fiat_P384.FE_Zero;
   FE_One  : constant P384_FE := SPARKTLSCrypto.Fiat_P384.FE_One;

   --  P-384 constants (big-endian byte arrays)
   P384_P : constant Byte_Seq (0 .. 47) :=
     (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FE#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#, 16#FF#, 16#FF#, 16#FF#, 16#FF#);

   P384_N : constant Byte_Seq (0 .. 47) :=
     (16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
      16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
      16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
      16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#73#);

   P384_GX : constant Byte_Seq (0 .. 47) :=
     (16#AA#, 16#87#, 16#CA#, 16#22#, 16#BE#, 16#8B#, 16#05#, 16#37#,
      16#8E#, 16#B1#, 16#C7#, 16#1E#, 16#F3#, 16#20#, 16#AD#, 16#74#,
      16#6E#, 16#1D#, 16#3B#, 16#62#, 16#8B#, 16#A7#, 16#9B#, 16#98#,
      16#59#, 16#F7#, 16#41#, 16#E0#, 16#82#, 16#54#, 16#2A#, 16#38#,
      16#55#, 16#02#, 16#F2#, 16#5D#, 16#BF#, 16#55#, 16#29#, 16#6C#,
      16#3A#, 16#54#, 16#5E#, 16#38#, 16#72#, 16#76#, 16#0A#, 16#B7#);

   P384_GY : constant Byte_Seq (0 .. 47) :=
     (16#36#, 16#17#, 16#DE#, 16#4A#, 16#96#, 16#26#, 16#2C#, 16#6F#,
      16#5D#, 16#9E#, 16#98#, 16#BF#, 16#92#, 16#92#, 16#DC#, 16#29#,
      16#F8#, 16#F4#, 16#1D#, 16#BD#, 16#28#, 16#9A#, 16#14#, 16#7C#,
      16#E9#, 16#DA#, 16#31#, 16#13#, 16#B5#, 16#F0#, 16#B8#, 16#C0#,
      16#0A#, 16#60#, 16#B1#, 16#CE#, 16#1D#, 16#7E#, 16#81#, 16#9D#,
      16#7A#, 16#43#, 16#1D#, 16#7C#, 16#90#, 16#EA#, 16#0E#, 16#5F#);

   --  Curve parameter b in Fiat_P384 Montgomery representation (b * 2^384 mod p)
   P384_B_Mont : constant P384_FE :=
     (16#0811_8871_9D41_2DCC#,
      16#F729_ADD8_7A4C_32EC#,
      16#77F2_209B_1920_022E#,
      16#E337_4BEE_9493_8AE2#,
      16#B62B_21F4_1F02_2094#,
      16#CD08_114B_604F_BFF9#);

   --  Jacobian coordinates: affine (X, Y) = (x / z^2, y / z^3).
   --  Point at infinity has Z = 0.
   type Jacobian is record
      X : P384_FE := FE_Zero;
      Y : P384_FE := FE_Zero;
      Z : P384_FE := FE_Zero;
   end record;

   P384_Identity : constant Jacobian :=
     (X => FE_Zero, Y => FE_One, Z => FE_Zero);

   function Initialized return Boolean is (True)
     with Ghost;

   ---------------------------------------------------------------
   --  Constant-time helpers
   ---------------------------------------------------------------

   function CT_NEQ (A, B : U32) return U32 with Inline;
   function CT_EQ  (A, B : U32) return U32 with Inline;

   procedure CT_Copy
     (Ctl : in     U32;
      Dst : in out P384_FE;
      Src : in     P384_FE) with Inline;

   procedure CT_Copy_Point
     (Ctl : in     U32;
      Dst : in out Jacobian;
      Src : in     Jacobian) with Inline;

   procedure Sanitize_FE (X : out P384_FE)
   with Global => null, No_Inline;

   procedure Sanitize_Jacobian (Q : out Jacobian)
   with Global => null, No_Inline;

   ---------------------------------------------------------------
   --  Field arithmetic mod p (Montgomery form, Fiat_P384)
   ---------------------------------------------------------------

   function Add_F384    (A, B : P384_FE) return P384_FE with Inline;
   function Sub_F384    (A, B : P384_FE) return P384_FE with Inline;
   function Mul_F384    (A, B : P384_FE) return P384_FE with Inline;
   function Square_F384 (A    : P384_FE) return P384_FE with Inline;
   function Opp_F384    (A    : P384_FE) return P384_FE with Inline;

   --  Modular inversion in GF(p): D := A^(p-2) mod p (Montgomery domain)
   procedure FE_Inv (D : out P384_FE; A : in P384_FE);

   function FE_Is_Zero   (A : P384_FE) return Boolean;
   function FE_Zero_Mask (A : P384_FE) return Unsigned_64;

   --  Big-endian 48 bytes <-> Montgomery FE
   procedure Bytes_To_FE
     (Dst : out P384_FE;
      Src : in  Byte_Seq)
   with Pre => Src'Length = 48;

   procedure FE_To_Bytes
     (Dst : out Byte_Seq;
      Src : in  P384_FE)
   with Pre  => Dst'Length = 48,
        Relaxed_Initialization => Dst,
        Post => Dst'Initialized;

   --  All-ones when the 48-byte big-endian value is < p, all-zeros otherwise
   --  (SEC 1 3.2.2.1 range check). Branchless borrow chain.
   function Coord_Below_P_Mask (Bytes : Byte_Seq) return Unsigned_64
   with Pre => Bytes'Length = 48;

   ---------------------------------------------------------------
   --  Jacobian point primitives (matching P256.Point)
   ---------------------------------------------------------------

   --  Point doubling (EFD dbl-2001-b for a = -3: 3M + 5S)
   procedure Point_Double (Q : in out Jacobian);

   --  Full Jacobian addition (11M + 5S). Ret = 1 if r /= 0, else 0.
   procedure Point_Add
     (P1  : in out Jacobian;
      P2  : in     Jacobian;
      Ret :    out U32);

   --  Mixed Jacobian + affine addition (P2.Z = 1, 8M + 3S).
   procedure Point_Add_Mixed
     (P1  : in out Jacobian;
      P2  : in     Jacobian;
      Ret :    out U32);

   --  Convert Jacobian point to affine (Z := 1, or all zeros if Z = 0)
   procedure To_Affine (Pt : in out Jacobian);

   --  Build generator point in Montgomery/Jacobian form
   procedure Make_Generator (G : out Jacobian);

   --  Build an affine Jacobian point (Z = 1) from 48-byte big-endian X, Y
   procedure Make_Point (Pt : out Jacobian; Qx, Qy : Byte_Seq)
   with Pre => Qx'Length = 48 and Qy'Length = 48;

end SPARKTLSCrypto.P384.Field;
