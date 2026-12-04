--  SPARKTLS P-384 Field & Point Primitives (body)
--
--  All field arithmetic delegates to SPARKTLSCrypto.Fiat_P384 (Coq-verified
--  6x64-bit Montgomery). Point doubling, addition, mixed addition, and
--  inversion mirror SPARKTLSCrypto.P256.Point in pure SPARK.

with SPARKTLSCrypto.P384.Fixed_Base;

package body SPARKTLSCrypto.P384.Field with
   SPARK_Mode => On
is
   ---------------------------------------------------------------
   --  Constant-time helpers
   ---------------------------------------------------------------

   function CT_NEQ (A, B : U32) return U32 is
      Q : constant U32 := A xor B;
   begin
      return Shift_Right ((Q or (0 - Q)), 31);
   end CT_NEQ;

   function CT_EQ (A, B : U32) return U32 is
   begin
      return 1 - CT_NEQ (A, B);
   end CT_EQ;

   procedure CT_Copy
     (Ctl : in     U32;
      Dst : in out P384_FE;
      Src : in     P384_FE)
   is
      M : constant Unsigned_64 := -(Unsigned_64 (Ctl) and 1);
   begin
      for I in 0 .. 5 loop
         Dst (I) := Dst (I) xor (M and (Dst (I) xor Src (I)));
      end loop;
   end CT_Copy;

   procedure CT_Copy_Point
     (Ctl : in     U32;
      Dst : in out Jacobian;
      Src : in     Jacobian)
   is
   begin
      CT_Copy (Ctl, Dst.X, Src.X);
      CT_Copy (Ctl, Dst.Y, Src.Y);
      CT_Copy (Ctl, Dst.Z, Src.Z);
   end CT_Copy_Point;

   procedure Sanitize_FE (X : out P384_FE) is
   begin
      X := (others => 0);
      pragma Inspection_Point (X);
   end Sanitize_FE;

   procedure Sanitize_Jacobian (Q : out Jacobian) is
   begin
      Sanitize_FE (Q.X);
      Sanitize_FE (Q.Y);
      Sanitize_FE (Q.Z);
   end Sanitize_Jacobian;

   ---------------------------------------------------------------
   --  Field arithmetic (delegated to Fiat_P384)
   ---------------------------------------------------------------

   function Add_F384 (A, B : P384_FE) return P384_FE is
     (SPARKTLSCrypto.Fiat_P384.Add (A, B));

   function Sub_F384 (A, B : P384_FE) return P384_FE is
     (SPARKTLSCrypto.Fiat_P384.Sub (A, B));

   function Mul_F384 (A, B : P384_FE) return P384_FE is
     (SPARKTLSCrypto.Fiat_P384.Mul (A, B));

   function Square_F384 (A : P384_FE) return P384_FE is
     (SPARKTLSCrypto.Fiat_P384.Sqr (A));

   function Opp_F384 (A : P384_FE) return P384_FE is
     (SPARKTLSCrypto.Fiat_P384.Opp (A));

   function FE_Is_Zero (A : P384_FE) return Boolean is
      T : Unsigned_64;
   begin
      SPARKTLSCrypto.Fiat_P384.Nonzero (T, A);
      return T = 0;
   end FE_Is_Zero;

   function FE_Zero_Mask (A : P384_FE) return Unsigned_64 is
      T : Unsigned_64;
   begin
      SPARKTLSCrypto.Fiat_P384.Nonzero (T, A);
      --  Fold T /= 0 into bit 63 of (T or -T), shift to 0/1, then negate:
      --  T = 0 -> NZ = 0 -> Mask = 16#FFFF_FFFF_FFFF_FFFF#
      --  T /= 0 -> NZ = 1 -> Mask = 0
      declare
         NZ : constant Unsigned_64 := Shift_Right (T or (0 - T), 63);
      begin
         return 0 - (1 - NZ);
      end;
   end FE_Zero_Mask;

   ---------------------------------------------------------------
   --  Byte conversion: big-endian 48 bytes <-> Montgomery FE
   ---------------------------------------------------------------

   procedure Bytes_To_FE
     (Dst : out P384_FE;
      Src : in  Byte_Seq)
   is
      LE        : Byte_Seq (0 .. 47);
      Raw       : P384_FE;
      Diff      : P384_FE;
      B         : Unsigned_64 := 0;
      Mask      : Unsigned_64;
   begin
      for I in I32 range 0 .. 47 loop
         LE (I) := Src (Src'First + 47 - I);
      end loop;
      Raw := SPARKTLSCrypto.Fiat_P384.From_Bytes (LE);

      --  Branchless single-subtraction mod p (2^384 < 2p) so Fiat_P384's
      --  strict < p precondition holds for every 48-byte input.
      for I in 0 .. 5 loop
         declare
            D1 : constant Unsigned_64 := Raw (I) - SPARKTLSCrypto.Fiat_P384.P384_Prime (I);
            B1 : constant Unsigned_64 := Boolean'Pos (Raw (I) < SPARKTLSCrypto.Fiat_P384.P384_Prime (I));
            D2 : constant Unsigned_64 := D1 - B;
            B2 : constant Unsigned_64 := Boolean'Pos (D1 < B);
         begin
            Diff (I) := D2;
            B := B1 + B2;
         end;
      end loop;
      Mask := 0 - (1 - B);
      for I in 0 .. 5 loop
         Raw (I) := (Mask and Diff (I)) or ((not Mask) and Raw (I));
      end loop;

      Dst := SPARKTLSCrypto.Fiat_P384.To_Montgomery (Raw);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (LE);
      Sanitize_FE (Raw);
      Sanitize_FE (Diff);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Bytes_To_FE;

   procedure FE_To_Bytes
     (Dst : out Byte_Seq;
      Src : in  P384_FE)
   is
      Non_Monty : P384_FE;
      LE        : Byte_Seq (0 .. 47);
   begin
      Non_Monty := SPARKTLSCrypto.Fiat_P384.From_Montgomery (Src);
      SPARKTLSCrypto.Fiat_P384.To_Bytes (LE, Non_Monty);
      for I in I32 range 0 .. 47 loop
         pragma Loop_Invariant
           (for all K in I32 range 0 .. I - 1 =>
              Dst (Dst'First + K)'Initialized);
         Dst (Dst'First + I) := LE (47 - I);
      end loop;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize_FE (Non_Monty);
      SPARKNaCl.Sanitize (LE);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end FE_To_Bytes;

   function Coord_Below_P_Mask (Bytes : Byte_Seq) return Unsigned_64 is
      Borrow : U32 := 0;
      D      : U32;
   begin
      for I in reverse I32 range 0 .. 47 loop
         D := U32 (Bytes (Bytes'First + I)) - U32 (P384_P (I)) - Borrow;
         Borrow := Shift_Right (D, 31);
      end loop;
      return 0 - Unsigned_64 (Borrow);
   end Coord_Below_P_Mask;

   ---------------------------------------------------------------
   --  Modular inversion: D := A^(p384 - 2) mod p384
   --
   --  p384 - 2 = 2^384 - 2^128 - 2^96 + 2^32 - 3
   --           = (1^255) 0 (1^32) (0^64) (1^30) 0 1
   --  Optimal addition chain: 384 squarings + 16 multiplies.
   ---------------------------------------------------------------

   procedure Square_N (X : in out P384_FE; Count : Positive) is
   begin
      for I in 1 .. Count loop
         X := Square_F384 (X);
      end loop;
   end Square_N;

   procedure FE_Inv (D : out P384_FE; A : in P384_FE) is
      X2, X3, X6, X12, X15, X30, X31, X32 : P384_FE;
      X62, X63, X126, X127, X254, X255, T : P384_FE;
   begin
      X2 := Square_F384 (A);
      X2 := Mul_F384 (X2, A);                 --  2^2 - 1

      X3 := Square_F384 (X2);
      X3 := Mul_F384 (X3, A);                 --  2^3 - 1

      X6 := X3;
      Square_N (X6, 3);
      X6 := Mul_F384 (X6, X3);                --  2^6 - 1

      X12 := X6;
      Square_N (X12, 6);
      X12 := Mul_F384 (X12, X6);              --  2^12 - 1

      X15 := X12;
      Square_N (X15, 3);
      X15 := Mul_F384 (X15, X3);              --  2^15 - 1

      X30 := X15;
      Square_N (X30, 15);
      X30 := Mul_F384 (X30, X15);             --  2^30 - 1

      X31 := Square_F384 (X30);
      X31 := Mul_F384 (X31, A);               --  2^31 - 1

      X32 := Square_F384 (X31);
      X32 := Mul_F384 (X32, A);               --  2^32 - 1

      X62 := X31;
      Square_N (X62, 31);
      X62 := Mul_F384 (X62, X31);             --  2^62 - 1

      X63 := Square_F384 (X62);
      X63 := Mul_F384 (X63, A);               --  2^63 - 1

      X126 := X63;
      Square_N (X126, 63);
      X126 := Mul_F384 (X126, X63);           --  2^126 - 1

      X127 := Square_F384 (X126);
      X127 := Mul_F384 (X127, A);             --  2^127 - 1

      X254 := X127;
      Square_N (X254, 127);
      X254 := Mul_F384 (X254, X127);          --  2^254 - 1

      X255 := Square_F384 (X254);
      X255 := Mul_F384 (X255, A);             --  2^255 - 1

      T := X255;
      Square_N (T, 33);
      T := Mul_F384 (T, X32);                 --  1^255 0 1^32

      Square_N (T, 94);
      T := Mul_F384 (T, X30);                 --  ... 0^64 1^30

      Square_N (T, 2);
      D := Mul_F384 (T, A);                   --  ... 0 1 = p384 - 2

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize_FE (X2);
      Sanitize_FE (X3);
      Sanitize_FE (X6);
      Sanitize_FE (X12);
      Sanitize_FE (X15);
      Sanitize_FE (X30);
      Sanitize_FE (X31);
      Sanitize_FE (X32);
      Sanitize_FE (X62);
      Sanitize_FE (X63);
      Sanitize_FE (X126);
      Sanitize_FE (X127);
      Sanitize_FE (X254);
      Sanitize_FE (X255);
      Sanitize_FE (T);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end FE_Inv;

   ---------------------------------------------------------------
   --  Point doubling: EFD dbl-2001-b for a = -3 (3M + 5S)
   ---------------------------------------------------------------

   procedure Point_Double (Q : in out Jacobian) is
      Dlt, Gamma, Beta, Alpha : P384_FE;
      T1, T2                  : P384_FE;
   begin
      Dlt   := Square_F384 (Q.Z);                     --  1S
      Gamma := Square_F384 (Q.Y);                     --  2S
      Beta  := Mul_F384 (Q.X, Gamma);                 --  1M

      T1    := Sub_F384 (Q.X, Dlt);
      T2    := Add_F384 (Q.X, Dlt);
      Alpha := Mul_F384 (T1, T2);                     --  2M
      T1    := Add_F384 (Alpha, Alpha);
      Alpha := Add_F384 (Alpha, T1);                  --  3*(X^2 - Z^4)

      T1    := Add_F384 (Beta, Beta);                 --  2*beta
      T1    := Add_F384 (T1, T1);                     --  4*beta
      T2    := Add_F384 (T1, T1);                     --  8*beta
      Q.X   := Square_F384 (Alpha);                   --  3S
      Q.X   := Sub_F384 (Q.X, T2);                    --  X' = alpha^2 - 8*beta

      T2    := Add_F384 (Q.Y, Q.Z);
      Q.Z   := Square_F384 (T2);                      --  4S
      Q.Z   := Sub_F384 (Q.Z, Gamma);
      Q.Z   := Sub_F384 (Q.Z, Dlt);                   --  Z' = (Y+Z)^2 - gamma - delta

      T1    := Sub_F384 (T1, Q.X);                    --  4*beta - X'
      Q.Y   := Mul_F384 (Alpha, T1);                  --  3M
      T2    := Square_F384 (Gamma);                   --  5S
      T2    := Add_F384 (T2, T2);
      T2    := Add_F384 (T2, T2);
      T2    := Add_F384 (T2, T2);                     --  8*gamma^2
      Q.Y   := Sub_F384 (Q.Y, T2);
   end Point_Double;

   ---------------------------------------------------------------
   --  Point addition (full Jacobian, 11M + 5S)
   ---------------------------------------------------------------

   procedure Point_Add
     (P1  : in out Jacobian;
      P2  : in     Jacobian;
      Ret :    out U32)
   is
      T1, T2, T3, T4, T5, T6, T7 : P384_FE;
      R64 : Unsigned_64;
   begin
      --  u1 = x1*z2^2 (T1), s1 = y1*z2^3 (T3)
      T3 := Square_F384 (P2.Z);
      T1 := Mul_F384 (P1.X, T3);
      T4 := Mul_F384 (P2.Z, T3);
      T3 := Mul_F384 (P1.Y, T4);

      --  u2 = x2*z1^2 (T2), s2 = y2*z1^3 (T4)
      T4 := Square_F384 (P1.Z);
      T2 := Mul_F384 (P2.X, T4);
      T5 := Mul_F384 (P1.Z, T4);
      T4 := Mul_F384 (P2.Y, T5);

      --  h = u2 - u1 (T2), r = s2 - s1 (T4)
      T2 := Sub_F384 (T2, T1);
      T4 := Sub_F384 (T4, T3);

      --  Check if r (T4) is nonzero
      R64 := T4 (0) or T4 (1) or T4 (2) or T4 (3) or T4 (4) or T4 (5);
      Ret := U32 (R64 and 16#FFFF_FFFF#) or U32 (Shift_Right (R64, 32));
      Ret := Shift_Right ((Ret or (0 - Ret)), 31);

      --  u1*h^2 (T6), h^3 (T5)
      T7 := Square_F384 (T2);
      T6 := Mul_F384 (T1, T7);
      T5 := Mul_F384 (T7, T2);

      --  x3 = r^2 - h^3 - 2*u1*h^2
      P1.X := Square_F384 (T4);
      P1.X := Sub_F384 (P1.X, T5);
      P1.X := Sub_F384 (P1.X, T6);
      P1.X := Sub_F384 (P1.X, T6);

      --  y3 = r*(u1*h^2 - x3) - s1*h^3
      T6 := Sub_F384 (T6, P1.X);
      P1.Y := Mul_F384 (T4, T6);
      T1 := Mul_F384 (T5, T3);
      P1.Y := Sub_F384 (P1.Y, T1);

      --  z3 = h*z1*z2
      T1 := Mul_F384 (P1.Z, P2.Z);
      P1.Z := Mul_F384 (T1, T2);
   end Point_Add;

   ---------------------------------------------------------------
   --  Point addition, mixed (P2 is affine: z2 = 1, 8M + 3S)
   ---------------------------------------------------------------

   procedure Point_Add_Mixed
     (P1  : in out Jacobian;
      P2  : in     Jacobian;
      Ret :    out U32)
   is
      T1, T2, T3, T4, T5, T6, T7 : P384_FE;
      R64 : Unsigned_64;
   begin
      T1 := P1.X;
      T3 := P1.Y;

      --  u2 = x2*z1^2 (T2), s2 = y2*z1^3 (T4)
      T4 := Square_F384 (P1.Z);
      T2 := Mul_F384 (P2.X, T4);
      T5 := Mul_F384 (P1.Z, T4);
      T4 := Mul_F384 (P2.Y, T5);

      --  h = u2 - u1 (T2), r = s2 - s1 (T4)
      T2 := Sub_F384 (T2, T1);
      T4 := Sub_F384 (T4, T3);

      R64 := T4 (0) or T4 (1) or T4 (2) or T4 (3) or T4 (4) or T4 (5);
      Ret := U32 (R64 and 16#FFFF_FFFF#) or U32 (Shift_Right (R64, 32));
      Ret := Shift_Right ((Ret or (0 - Ret)), 31);

      --  u1*h^2 (T6), h^3 (T5)
      T7 := Square_F384 (T2);
      T6 := Mul_F384 (T1, T7);
      T5 := Mul_F384 (T7, T2);

      --  x3 = r^2 - h^3 - 2*u1*h^2
      P1.X := Square_F384 (T4);
      P1.X := Sub_F384 (P1.X, T5);
      P1.X := Sub_F384 (P1.X, T6);
      P1.X := Sub_F384 (P1.X, T6);

      --  y3 = r*(u1*h^2 - x3) - s1*h^3
      T6 := Sub_F384 (T6, P1.X);
      P1.Y := Mul_F384 (T4, T6);
      T1 := Mul_F384 (T5, T3);
      P1.Y := Sub_F384 (P1.Y, T1);

      --  z3 = h*z1
      P1.Z := Mul_F384 (P1.Z, T2);
   end Point_Add_Mixed;

   procedure To_Affine (Pt : in out Jacobian) is
      ZI, T1 : P384_FE;
   begin
      FE_Inv (ZI, Pt.Z);
      T1   := Square_F384 (ZI);
      Pt.X := Mul_F384 (T1, Pt.X);
      T1   := Mul_F384 (T1, ZI);
      Pt.Y := Mul_F384 (T1, Pt.Y);
      Pt.Z := Mul_F384 (Pt.Z, ZI);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize_FE (ZI);
      Sanitize_FE (T1);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end To_Affine;

   procedure Make_Generator (G : out Jacobian) is
      use SPARKTLSCrypto.P384.Fixed_Base;
   begin
      G.X := Fixed_G (0) (0).X;
      G.Y := Fixed_G (0) (0).Y;
      G.Z := FE_One;
   end Make_Generator;

   procedure Make_Point (Pt : out Jacobian; Qx, Qy : Byte_Seq) is
   begin
      Bytes_To_FE (Pt.X, Qx);
      Bytes_To_FE (Pt.Y, Qy);
      Pt.Z := FE_One;
   end Make_Point;

end SPARKTLSCrypto.P384.Field;
