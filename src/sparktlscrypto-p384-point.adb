--  SPARKTLS P-384 Point Arithmetic for ECDHE & ECDSA (body)
--
--  Pure-SPARK Fiat_P384 implementation matching SPARKTLSCrypto.P256.Point.

with Interfaces;                  use Interfaces;
with SPARKTLSCrypto.Fiat_P384;
with SPARKTLSCrypto.P384.Fixed_Base; use SPARKTLSCrypto.P384.Fixed_Base;

package body SPARKTLSCrypto.P384.Point with
   SPARK_Mode => On
is
   use SPARKTLSCrypto.P384.Field;
   ---------------------------------------------------------------
   --  Curve validation (SEC 1 3.2.2.1): x, y < p and y^2 = x^3 - 3x + b
   ---------------------------------------------------------------

   function P384_On_Curve_Mask (Q : Jacobian) return Unsigned_64 is
      X2, X3, Y2, T1, T2, T3, T4, T : P384_FE;
   begin
      X2 := Square_F384 (Q.X);
      X3 := Mul_F384 (X2, Q.X);
      Y2 := Square_F384 (Q.Y);

      --  secp384r1 has a = -3: check x^3 - 3x + b - y^2 = 0.
      T1 := Sub_F384 (X3, Q.X);
      T2 := Sub_F384 (T1, Q.X);
      T3 := Sub_F384 (T2, Q.X);
      T4 := Add_F384 (T3, P384_B_Mont);
      T  := Sub_F384 (T4, Y2);
      return FE_Zero_Mask (T);
   end P384_On_Curve_Mask;

   function P384_Public_Key_Valid_Mask
     (Qx, Qy : Byte_Seq) return SPARKTLSCrypto.BigNat64.Word
   is
      Below_X : constant Unsigned_64 := Coord_Below_P_Mask (Qx);
      Below_Y : constant Unsigned_64 := Coord_Below_P_Mask (Qy);
      Below   : constant Unsigned_64 := Below_X and Below_Y;
      LE_X    : Byte_Seq (0 .. 47);
      LE_Y    : Byte_Seq (0 .. 47);
      Raw_X, Raw_Y : P384_FE;
      Q       : Jacobian;
   begin
      for I in I32 range 0 .. 47 loop
         LE_X (I) := Qx (Qx'First + 47 - I);
         LE_Y (I) := Qy (Qy'First + 47 - I);
      end loop;
      Raw_X := SPARKTLSCrypto.Fiat_P384.From_Bytes (LE_X);
      Raw_Y := SPARKTLSCrypto.Fiat_P384.From_Bytes (LE_Y);
      --  Keep Fiat_P384 inputs strictly below p even for malformed public keys
      for I in 0 .. 5 loop
         Raw_X (I) := Raw_X (I) and Below_X;
         Raw_Y (I) := Raw_Y (I) and Below_Y;
      end loop;
      Q.X := SPARKTLSCrypto.Fiat_P384.To_Montgomery (Raw_X);
      Q.Y := SPARKTLSCrypto.Fiat_P384.To_Montgomery (Raw_Y);
      return Below and P384_On_Curve_Mask (Q);
   end P384_Public_Key_Valid_Mask;

   ---------------------------------------------------------------
   --  Variable-base scalar multiplication, fixed 4-bit windows (CT)
   --
   --  T (w) = [w]P for w in 1 .. 15 is built once (7 doublings + 7 adds),
   --  then every nibble costs 4 doublings, one CT 15-entry scan, and one
   --  Jacobian addition. Matches SPARKTLSCrypto.P256.Point.P256_Mul.
   ---------------------------------------------------------------

   procedure P384_Mul
     (P    : in out Jacobian;
      X    : in     Byte_Seq;
      Xlen : in     N32)
   with Pre => X'First = 0 and then X'Length <= 56 and then Xlen <= X'Length
   is
      subtype Window is Natural range 0 .. 15;
      type Point_Table is array (Window) of Jacobian;

      T         : Point_Table;
      Q, U, Sel : Jacobian;
      QZ, BNZ   : U32;
      Dummy     : U32;
   begin
      T (0) := P;
      T (1) := P;
      for W in 2 .. 15 loop
         if W mod 2 = 0 then
            T (W) := T (W / 2);
            Point_Double (T (W));
         else
            T (W) := T (W - 1);
            Point_Add (T (W), P, Dummy);
         end if;
      end loop;

      Q  := (X => FE_Zero, Y => FE_Zero, Z => FE_Zero);
      QZ := 1;

      for J in 0 .. Xlen - 1 loop
         declare
            Bx : constant U32 := U32 (X (J));
         begin
            for Half in reverse 0 .. 1 loop
               declare
                  W : constant U32 := Shift_Right (Bx, Half * 4) and 15;
               begin
                  Point_Double (Q);
                  Point_Double (Q);
                  Point_Double (Q);
                  Point_Double (Q);

                  Sel := T (0);
                  for K in 1 .. 15 loop
                     CT_Copy_Point (CT_EQ (U32 (K), W), Sel, T (K));
                  end loop;

                  BNZ := CT_NEQ (W, 0);
                  U := Q;
                  Point_Add (U, Sel, Dummy);
                  CT_Copy_Point (BNZ and QZ, Q, Sel);
                  CT_Copy_Point (BNZ and (not QZ), Q, U);
                  QZ := QZ and (not BNZ);
               end;
            end loop;
         end;
      end loop;
      P := Q;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      for W in Window loop
         Sanitize_Jacobian (T (W));
      end loop;
      Sanitize_Jacobian (Q);
      Sanitize_Jacobian (U);
      Sanitize_Jacobian (Sel);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end P384_Mul;

   ---------------------------------------------------------------
   --  Generator multiplication: Booth-recoded 6-bit fixed-base table
   --  (SPARKTLSCrypto.P384.Fixed_Base), constant-time 32-entry scan.
   --
   --  65 windows (0 .. 64) cover 390 bits (>= 384 + 1) for unblinded
   --  48-byte scalars; 75 windows (0 .. 74) cover 450 bits (>= 448 + 1)
   --  for 56-byte blinded scalars k + r * n.
   ---------------------------------------------------------------

   procedure Lookup_Fixed
     (Sel : out Affine_Mont;
      Win : in  Window_Index;
      Mag : in  U32)
   with Pre => Mag <= 32
   is
      M : U32;
   begin
      Sel := (X => FE_Zero, Y => FE_Zero);
      for K in Entry_Index loop
         M := 0 - CT_EQ (Mag, U32 (K + 1));
         CT_Copy (M, Sel.X, Fixed_G (Win) (K).X);
         CT_Copy (M, Sel.Y, Fixed_G (Win) (K).Y);
      end loop;
   end Lookup_Fixed;

   function Load_BE64 (X : Byte_Seq; Off : N32) return Unsigned_64
     with Inline,
          Global => null,
          Pre  => X'First = 0 and then X'Last >= 7
                  and then Off <= X'Last - 7,
          Post => (Load_BE64'Result and 16#FF#) = Unsigned_64 (X (Off + 7))
   is
   begin
      return Shift_Left (Unsigned_64 (X (Off)),     56)
          or Shift_Left (Unsigned_64 (X (Off + 1)), 48)
          or Shift_Left (Unsigned_64 (X (Off + 2)), 40)
          or Shift_Left (Unsigned_64 (X (Off + 3)), 32)
          or Shift_Left (Unsigned_64 (X (Off + 4)), 24)
          or Shift_Left (Unsigned_64 (X (Off + 5)), 16)
          or Shift_Left (Unsigned_64 (X (Off + 6)),  8)
          or Unsigned_64 (X (Off + 7));
   end Load_BE64;

   procedure Store_BE64
     (V   : in     Unsigned_64;
      Dst : in out Byte_Seq;
      Off : in     N32)
     with Inline,
          Global => null,
          Pre  => Dst'First = 0 and then Dst'Last >= 7
                  and then Off <= Dst'Last - 7,
          Post => Dst (Off + 7) = Byte (V and 16#FF#)
   is
   begin
      Dst (Off)     := Byte (Shift_Right (V, 56) and 16#FF#);
      Dst (Off + 1) := Byte (Shift_Right (V, 48) and 16#FF#);
      Dst (Off + 2) := Byte (Shift_Right (V, 40) and 16#FF#);
      Dst (Off + 3) := Byte (Shift_Right (V, 32) and 16#FF#);
      Dst (Off + 4) := Byte (Shift_Right (V, 24) and 16#FF#);
      Dst (Off + 5) := Byte (Shift_Right (V, 16) and 16#FF#);
      Dst (Off + 6) := Byte (Shift_Right (V,  8) and 16#FF#);
      Dst (Off + 7) := Byte (V and 16#FF#);
   end Store_BE64;

   procedure Mulgen_Core
     (P    : out Jacobian;
      X    : in  Byte_Seq;
      Xlen : in  N32;
      Lam  : in  P384_FE)
   with Pre => X'First = 0 and then X'Length <= 56 and then Xlen <= X'Length
   is
      S : Byte_Seq (0 .. 55) := (others => 0);
      --  Little-endian 64-bit words of S; W (7) = 0 keeps top window in bounds
      W : array (0 .. 7) of Unsigned_64 := (others => 0);

      Max_Win    : constant Window_Index :=
        (if Xlen <= 48 then 64 else 74);
      Q, T, U    : Jacobian;
      Sel        : Affine_Mont;
      Neg_Y      : P384_FE;
      Lam2, Lam3 : P384_FE;
      QZ, BNZ    : U32;
      Sgn, Mag   : U32;
      In7, D     : Unsigned_64;
      Dummy      : U32;
   begin
      for I in 0 .. Xlen - 1 loop
         S (56 - Xlen + I) := X (I);
      end loop;
      for I in 0 .. 6 loop
         W (I) := Load_BE64 (S, N32 (48 - 8 * I));
      end loop;

      Lam2 := Square_F384 (Lam);
      Lam3 := Mul_F384 (Lam2, Lam);

      Q  := (X => FE_Zero, Y => FE_Zero, Z => FE_Zero);
      QZ := 1;

      for Win in Window_Index range 0 .. Max_Win loop
         --  Seven bits starting at bit 6 * Win - 1 (public index)
         if Win = 0 then
            In7 := Shift_Left (W (0), 1) and 16#7F#;
         else
            declare
               Bit : constant Natural := 6 * Win - 1;
               Qw  : constant Natural := Bit / 64;
               Rb  : constant Natural := Bit mod 64;
            begin
               In7 := Shift_Right (W (Qw), Rb);
               if Rb > 57 then
                  In7 := In7 or Shift_Left (W (Qw + 1), 64 - Rb);
               end if;
               In7 := In7 and 16#7F#;
            end;
         end if;

         --  Booth recoding: sign from bit 6, magnitude in 0 .. 32
         Sgn := U32 (Shift_Right (In7, 6));
         D   := (In7 xor (0 - Unsigned_64 (Sgn))) and 16#7F#;
         Mag := U32 (Shift_Right (D, 1) + (D and 1));

         Lookup_Fixed (Sel, Win, Mag);
         T.X   := Sel.X;
         T.Y   := Sel.Y;
         Neg_Y := Opp_F384 (T.Y);
         CT_Copy (0 - Sgn, T.Y, Neg_Y);
         T.Z   := FE_One;

         BNZ := CT_NEQ (Mag, 0);
         U := Q;
         Point_Add_Mixed (U, T, Dummy);
         CT_Copy_Point (BNZ and QZ, Q, T);
         CT_Copy_Point (BNZ and (not QZ), Q, U);
         QZ := QZ and (not BNZ);

         --  Re-randomise running projective coordinates after every window
         Q.X := Mul_F384 (Q.X, Lam2);
         Q.Y := Mul_F384 (Q.Y, Lam3);
         Q.Z := Mul_F384 (Q.Z, Lam);
      end loop;

      P := Q;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "unused assignment");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (S);
      W := (others => 0);
      pragma Inspection_Point (W);
      Sanitize_FE (Lam2);
      Sanitize_FE (Lam3);
      Sanitize_FE (Neg_Y);
      Sanitize_FE (Sel.X);
      Sanitize_FE (Sel.Y);
      Sanitize_Jacobian (Q);
      Sanitize_Jacobian (T);
      Sanitize_Jacobian (U);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Mulgen_Core;

   ---------------------------------------------------------------
   --  Blinding inputs: KB := k + r * n (56 BE bytes) and Lam in GF(p)*
   ---------------------------------------------------------------

   N_Limbs : constant array (0 .. 5) of Unsigned_64 :=
     (16#ECEC_196A_CCC5_2973#,
      16#581A_0DB2_48B0_A77A#,
      16#C763_4D81_F437_2DDF#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#,
      16#FFFF_FFFF_FFFF_FFFF#);

   procedure Blinding_Inputs
     (K     : in  Byte_Seq;
      Blind : in  Byte_Seq;
      KB    : out Byte_Seq;
      Lam   : out P384_FE)
   with Pre => K'First = 0 and K'Length = 48
               and Blind'First = 0 and Blind'Length = Blind_Len
               and KB'First = 0 and KB'Length = Blind_Len
   is
      KL      : array (0 .. 5) of Unsigned_64 := (others => 0);
      Res     : array (0 .. 6) of Unsigned_64 := (others => 0);
      R64     : Unsigned_64;
      Carry   : Unsigned_64 := 0;
      Prod    : Unsigned_128;
      LB      : constant Byte_Seq (0 .. 47) := Blind (8 .. 55);
      LE      : Byte_Seq (0 .. 47);
      Lam_Raw : P384_FE;
      One_Raw : constant P384_FE := (1, 0, 0, 0, 0, 0);
      Bad     : Unsigned_64;
   begin
      KB := (others => 0);

      for I in 0 .. 5 loop
         KL (I) := Load_BE64 (K, N32 (40 - 8 * I));
      end loop;

      R64 := Load_BE64 (Blind, 0);

      --  Res := K + R64 * N (7 limbs = 56 bytes, < 2^448)
      for I in 0 .. 5 loop
         Prod := Unsigned_128 (N_Limbs (I)) * Unsigned_128 (R64)
                 + Unsigned_128 (KL (I)) + Unsigned_128 (Carry);
         Res (I) := Unsigned_64 (Prod and 16#FFFF_FFFF_FFFF_FFFF#);
         Carry   := Unsigned_64 (Shift_Right (Prod, 64));
      end loop;
      Res (6) := Carry;

      for I in 0 .. 6 loop
         Store_BE64 (Res (I), KB, N32 (48 - 8 * I));
      end loop;

      --  Lam := lambda in Montgomery form, or 1 if LB = 0 or LB >= p
      for I in I32 range 0 .. 47 loop
         LE (I) := LB (47 - I);
      end loop;
      Lam_Raw := SPARKTLSCrypto.Fiat_P384.From_Bytes (LE);
      Bad := (not Coord_Below_P_Mask (LB)) or FE_Zero_Mask (Lam_Raw);
      for I in 0 .. 5 loop
         Lam_Raw (I) := (One_Raw (I) and Bad) or (Lam_Raw (I) and not Bad);
      end loop;
      Lam := SPARKTLSCrypto.Fiat_P384.To_Montgomery (Lam_Raw);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "unused assignment");
      pragma Warnings (GNATprove, Off, "*is set by*");
      KL := (others => 0);
      Res := (others => 0);
      R64 := 0;
      Carry := 0;
      Prod := 0;
      SPARKNaCl.Sanitize (LE);
      Sanitize_FE (Lam_Raw);
      pragma Inspection_Point (KL, Res, R64, Carry, Prod);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Blinding_Inputs;

   ---------------------------------------------------------------
   --  Public unblinded & blinded ECDHE / Mulgen entries
   ---------------------------------------------------------------

   procedure P384_Mulgen
     (PK_Out : out Byte_Seq;
      SK     : in  Byte_Seq)
   is
      G : Jacobian;
   begin
      PK_Out := (others => 0);
      Mulgen_Core (G, SK, 48, FE_One);
      To_Affine (G);
      PK_Out (0) := 16#04#;
      FE_To_Bytes (PK_Out (1 .. 48), G.X);
      FE_To_Bytes (PK_Out (49 .. 96), G.Y);
   end P384_Mulgen;

   procedure P384_ECDHE
     (Secret  :    out Bytes_48;
      OK      :    out Boolean;
      SK      : in     Byte_Seq;
      Peer_PK : in     Byte_Seq)
   is
      Q      : Jacobian;
      Coords : Byte_Seq (0 .. 47);
   begin
      Secret := (others => 0);
      OK := False;

      if Peer_PK (0) /= 16#04# then
         return;
      end if;

      if P384_Public_Key_Valid_Mask (Peer_PK (1 .. 48), Peer_PK (49 .. 96)) = 0 then
         return;
      end if;
      Make_Point (Q, Peer_PK (1 .. 48), Peer_PK (49 .. 96));

      P384_Mul (Q, SK, 48);

      if FE_Is_Zero (Q.Z) then
         pragma Warnings (GNATprove, Off, "statement has no effect");
         pragma Warnings (GNATprove, Off, "*is set by*");
         Sanitize_Jacobian (Q);
         pragma Warnings (GNATprove, On, "*is set by*");
         pragma Warnings (GNATprove, On, "statement has no effect");
         return;
      end if;

      To_Affine (Q);
      FE_To_Bytes (Coords, Q.X);
      Secret := Bytes_48 (Coords);
      OK := True;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize_Jacobian (Q);
      SPARKNaCl.Sanitize (Coords);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end P384_ECDHE;

   procedure Scalar_Mul_Blinded
     (P_Pt  : in out Field.Jacobian;
      K     : in     Byte_Seq;
      Blind : in     Byte_Seq)
   is
      KB        : Byte_Seq (0 .. Blind_Len - 1);
      Lam, Lam2 : P384_FE;
   begin
      Blinding_Inputs (K, Blind, KB, Lam);
      Lam2   := Square_F384 (Lam);
      P_Pt.X := Mul_F384 (P_Pt.X, Lam2);
      P_Pt.Y := Mul_F384 (P_Pt.Y, Mul_F384 (Lam2, Lam));
      P_Pt.Z := Mul_F384 (P_Pt.Z, Lam);
      P384_Mul (P_Pt, KB, Blind_Len);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (KB);
      Sanitize_FE (Lam);
      Sanitize_FE (Lam2);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Scalar_Mul_Blinded;

   procedure P384_Mulgen_Blinded
     (PK_Out : out Byte_Seq;
      SK     : in  Byte_Seq;
      Blind  : in  Byte_Seq)
   is
      KB  : Byte_Seq (0 .. Blind_Len - 1);
      Lam : P384_FE;
      G   : Jacobian;
   begin
      PK_Out := (others => 0);
      Blinding_Inputs (SK, Blind, KB, Lam);
      Mulgen_Core (G, KB, Blind_Len, Lam);
      To_Affine (G);
      PK_Out (0) := 16#04#;
      FE_To_Bytes (PK_Out (1 .. 48), G.X);
      FE_To_Bytes (PK_Out (49 .. 96), G.Y);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (KB);
      Sanitize_FE (Lam);
      Sanitize_Jacobian (G);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end P384_Mulgen_Blinded;

   procedure P384_ECDHE_Blinded
     (Secret  :    out Bytes_48;
      OK      :    out Boolean;
      SK      : in     Byte_Seq;
      Peer_PK : in     Byte_Seq;
      Blind   : in     Byte_Seq)
   is
      Q      : Jacobian;
      Coords : Byte_Seq (0 .. 47);
   begin
      Secret := (others => 0);
      OK := False;
      if Peer_PK (0) /= 16#04# then
         return;
      end if;
      if P384_Public_Key_Valid_Mask (Peer_PK (1 .. 48), Peer_PK (49 .. 96)) = 0 then
         return;
      end if;
      Make_Point (Q, Peer_PK (1 .. 48), Peer_PK (49 .. 96));
      Scalar_Mul_Blinded (Q, SK, Blind);
      if FE_Is_Zero (Q.Z) then
         pragma Warnings (GNATprove, Off, "statement has no effect");
         pragma Warnings (GNATprove, Off, "*is set by*");
         Sanitize_Jacobian (Q);
         pragma Warnings (GNATprove, On, "*is set by*");
         pragma Warnings (GNATprove, On, "statement has no effect");
         return;
      end if;
      To_Affine (Q);
      FE_To_Bytes (Coords, Q.X);
      Secret := Bytes_48 (Coords);
      OK := True;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      Sanitize_Jacobian (Q);
      SPARKNaCl.Sanitize (Coords);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end P384_ECDHE_Blinded;

   ---------------------------------------------------------------
   --  Public-input scalar multiplication (for ECDSA verification ONLY)
   --
   --  All verification inputs (signature, hash, public key) are public.
   --  Matches SPARKTLSCrypto.P256.Point's WNAF5 + direct-indexed Fixed_G.
   ---------------------------------------------------------------

   subtype NAF_Digit is Integer range -15 .. 15;
   type NAF_Array is array (0 .. 385) of NAF_Digit;

   procedure WNAF5
     (X   : in  Byte_Seq;
      D   : out NAF_Array;
      Top : out Integer)
   with Pre  => X'First = 0 and X'Length = 48,
        Post => Top >= -1 and then Top <= 385
                and then (if Top >= 0 then D (Top) /= 0)
   is
      K : array (0 .. 6) of Unsigned_64 := (others => 0);
      V : Integer;
   begin
      for I in 0 .. 5 loop
         K (I) := Load_BE64 (X, N32 (40 - 8 * I));
      end loop;

      D   := (others => 0);
      Top := -1;
      for I in D'Range loop
         pragma Loop_Invariant (Top >= -1 and then Top < I);
         pragma Loop_Invariant (if Top >= 0 then D (Top) /= 0);
         if (K (0) and 1) = 1 then
            V := Integer (K (0) and 31);
            if V >= 16 then
               V := V - 32;
            end if;
            D (I) := V;
            Top := I;
            if V > 0 then
               declare
                  Sub    : constant Unsigned_64 := Unsigned_64 (V);
                  Borrow : Boolean := K (0) < Sub;
               begin
                  K (0) := K (0) - Sub;
                  for J in 1 .. 6 loop
                     exit when not Borrow;
                     Borrow := K (J) = 0;
                     K (J) := K (J) - 1;
                  end loop;
               end;
            else
               declare
                  Add   : constant Unsigned_64 := Unsigned_64 (-V);
                  Carry : Boolean;
               begin
                  Carry := K (0) > Unsigned_64'Last - Add;
                  K (0) := K (0) + Add;
                  for J in 1 .. 6 loop
                     exit when not Carry;
                     Carry := K (J) = Unsigned_64'Last;
                     K (J) := K (J) + 1;
                  end loop;
               end;
            end if;
         end if;
         for J in 0 .. 5 loop
            K (J) := Shift_Right (K (J), 1) or Shift_Left (K (J + 1), 63);
         end loop;
         K (6) := Shift_Right (K (6), 1);
      end loop;
   end WNAF5;

   procedure P384_Mul_Public
     (P : in out Jacobian;
      X : in     Byte_Seq)
   with Pre => X'First = 0 and X'Length = 48
   is
      subtype Odd_Index is Natural range 0 .. 7;
      type Odd_Table is array (Odd_Index) of Jacobian;
      T       : Odd_Table;
      P2, Q   : Jacobian;
      Sel     : Jacobian;
      D       : NAF_Array;
      Top     : Integer;
      Dummy   : U32;
   begin
      WNAF5 (X, D, Top);
      if Top < 0 then
         P := (X => FE_Zero, Y => FE_Zero, Z => FE_Zero);
         return;
      end if;

      T (0) := P;
      P2 := P;
      Point_Double (P2);
      for J in 1 .. 7 loop
         T (J) := T (J - 1);
         Point_Add (T (J), P2, Dummy);
      end loop;

      Q := T ((abs D (Top) - 1) / 2);
      if D (Top) < 0 then
         Q.Y := Opp_F384 (Q.Y);
      end if;
      for I in reverse 0 .. Top - 1 loop
         Point_Double (Q);
         if D (I) /= 0 then
            Sel := T ((abs D (I) - 1) / 2);
            if D (I) < 0 then
               Sel.Y := Opp_F384 (Sel.Y);
            end if;
            Point_Add (Q, Sel, Dummy);
         end if;
      end loop;
      P := Q;
   end P384_Mul_Public;

   procedure P384_Mulgen_Public
     (P : out Jacobian;
      X : in  Byte_Seq)
   with Pre => X'First = 0 and X'Length = 48
   is
      W        : array (0 .. 6) of Unsigned_64 := (others => 0);
      Q, T     : Jacobian;
      Started  : Boolean := False;
      Sgn, Mag : U32;
      In7, Dg  : Unsigned_64;
      Dummy    : U32;
   begin
      for I in 0 .. 5 loop
         W (I) := Load_BE64 (X, N32 (40 - 8 * I));
      end loop;

      Q := (X => FE_Zero, Y => FE_Zero, Z => FE_Zero);
      for Win in Window_Index range 0 .. 64 loop
         if Win = 0 then
            In7 := Shift_Left (W (0), 1) and 16#7F#;
         else
            declare
               Bit : constant Natural := 6 * Win - 1;
               Qw  : constant Natural := Bit / 64;
               Rb  : constant Natural := Bit mod 64;
            begin
               In7 := Shift_Right (W (Qw), Rb);
               if Rb > 57 then
                  In7 := In7 or Shift_Left (W (Qw + 1), 64 - Rb);
               end if;
               In7 := In7 and 16#7F#;
            end;
         end if;
         Sgn := U32 (Shift_Right (In7, 6));
         Dg  := (In7 xor (0 - Unsigned_64 (Sgn))) and 16#7F#;
         Mag := U32 (Shift_Right (Dg, 1) + (Dg and 1));

         if Mag /= 0 then
            T.X := Fixed_G (Win) (Entry_Index (Mag - 1)).X;
            T.Y := Fixed_G (Win) (Entry_Index (Mag - 1)).Y;
            T.Z := FE_One;
            if Sgn = 1 then
               T.Y := Opp_F384 (T.Y);
            end if;
            if Started then
               Point_Add_Mixed (Q, T, Dummy);
            else
               Q := T;
               Started := True;
            end if;
         end if;
      end loop;
      P := Q;
   end P384_Mulgen_Public;

   procedure P384_Muladd_Verify
     (Out_X      : out Byte_Seq;
      Valid_Mask : out SPARKTLSCrypto.BigNat64.Word;
      Qx         : in  Byte_Seq;
      Qy         : in  Byte_Seq;
      U1         : in  Byte_Seq;
      U2         : in  Byte_Seq)
   is
      Valid_PK                 : constant Unsigned_64 := P384_Public_Key_Valid_Mask (Qx, Qy);
      PP, QQ, Sum, Dbl         : Jacobian;
      PP_Zero, QQ_Zero, Z_Zero : U32;
      T                        : U32;
   begin
      --  Keep every step branchless with respect to (Qx, Qy) so an invalid
      --  or off-curve public key follows the exact same control flow as a
      --  valid one (verified by ct_p384_ecdsa_verify under Valgrind).
      Make_Point (PP, Qx, Qy);
      P384_Mul_Public (PP, U2);
      P384_Mulgen_Public (QQ, U1);

      Sum := PP;
      Point_Add (Sum, QQ, T);
      Z_Zero  := U32 (FE_Zero_Mask (Sum.Z) and 1);
      PP_Zero := U32 (FE_Zero_Mask (PP.Z) and 1);
      QQ_Zero := U32 (FE_Zero_Mask (QQ.Z) and 1);

      --  Special cases applied branchlessly via CT_Copy_Point:
      --    1. Sum.Z = 0 and T = 0 -> PP = QQ -> use 2*QQ
      --    2. PP = O -> use QQ
      --    3. QQ = O -> use PP
      Dbl := QQ;
      Point_Double (Dbl);
      CT_Copy_Point (Z_Zero and (not T), Sum, Dbl);
      CT_Copy_Point (PP_Zero, Sum, QQ);
      CT_Copy_Point (QQ_Zero, Sum, PP);

      Valid_Mask := Valid_PK and (not FE_Zero_Mask (Sum.Z));
      To_Affine (Sum);
      FE_To_Bytes (Out_X, Sum.X);
   end P384_Muladd_Verify;

end SPARKTLSCrypto.P384.Point;
