--  SPARKTLS Fiat Curve25519 — GF(2^255-19) field arithmetic (body)
--
--  Every function is a line-by-line translation of fiat-crypto's
--  curve25519_64.c. The SSA form is preserved for performance.

with SPARKTLSCrypto.U128; use SPARKTLSCrypto.U128;

package body SPARKTLSCrypto.Fiat_25519 with
   SPARK_Mode => On
is
   function Mul_Safe (X, Y : Unsigned_64) return Uint128
   with Inline,
        Pre  => X <= 16#20_0000_0000_0000#
                and then Y <= 16#20_0000_0000_0000#,
        Post => Mul_Safe'Result <= Make (16#0000_0400_0000_0000#, 0)
   is
      X_Max : constant Unsigned_64 := 16#20_0000_0000_0000# with Ghost;
   begin
      pragma Assert (To_U128 (X) <= To_U128 (X_Max));
      pragma Assert (To_U128 (Y) <= To_U128 (X_Max));
      return To_U128 (X) * To_U128 (Y);
   end Mul_Safe;

   function Mul19_Safe (X, B_Limb : Unsigned_64) return Uint128
   with Inline,
        Pre  => X <= 16#20_0000_0000_0000#
                and then B_Limb <= 16#20_0000_0000_0000#,
        Post => Mul19_Safe'Result <= Make (16#0000_4C00_0000_0000#, 0)
   is
      X_Max : constant Unsigned_64 := 16#20_0000_0000_0000# with Ghost;
      Y_Max : constant Unsigned_64 := 19 * 16#20_0000_0000_0000# with Ghost;
      Y     : constant Unsigned_64 := B_Limb * 19;
   begin
      pragma Assert (Y <= Y_Max);
      pragma Assert (To_U128 (X) <= To_U128 (X_Max));
      pragma Assert (To_U128 (Y) <= To_U128 (Y_Max));
      return To_U128 (X) * To_U128 (Y);
   end Mul19_Safe;

   procedure Lemma_Reduced_Is_Mul_Safe (F : FE) is
   begin
      for I in 0 .. 4 loop
         pragma Assert (F (I) <= Tight51);
         pragma Loop_Invariant
           (for all J in 0 .. I => F (J) <= 16#20_0000_0000_0000#);
      end loop;
   end Lemma_Reduced_Is_Mul_Safe;

   ----------------------------------------------------------------------------
   --  carry_mul (lines 133-243 of curve25519_64.c)
   ----------------------------------------------------------------------------

   function Mul (A, B : FE) return FE is
      R : FE;
      x1, x2, x3, x4, x5     : Uint128;
      x6, x7, x8, x9, x10    : Uint128;
      x11, x12, x13, x14, x15 : Uint128;
      x16, x17, x18, x19, x20 : Uint128;
      x21, x22, x23, x24, x25 : Uint128;
      x26                      : Uint128;
      x27                      : Unsigned_64;
      x28                      : Unsigned_64;
      x29, x30, x31, x32, x33 : Uint128;
      x34                      : Unsigned_64;
      x35                      : Unsigned_64;
      x36                      : Uint128;
      x37                      : Unsigned_64;
      x38                      : Unsigned_64;
      x39                      : Uint128;
      x40                      : Unsigned_64;
      x41                      : Unsigned_64;
      x42                      : Uint128;
      x43                      : Unsigned_64;
      x44                      : Unsigned_64;
      x45, x46, x47            : Unsigned_64;
      x48                      : Unsigned_64;
      x50, x49                 : Unsigned_64;
      x51                      : Unsigned_64;
      x52                      : Unsigned_64;
      Product_Bound            : constant Uint128 :=
        Make (16#0000_0400_0000_0000#, 0) with Ghost;
      Product19_Bound          : constant Uint128 :=
        Make (16#0000_4C00_0000_0000#, 0) with Ghost;
      Four_Product_Plus_19     : constant Uint128 :=
        Make (16#0000_5C00_0000_0000#, 0) with Ghost;
   begin
      x1  := Mul19_Safe (A (4), B (4));
      x2  := Mul19_Safe (A (4), B (3));
      x3  := Mul19_Safe (A (4), B (2));
      x4  := Mul19_Safe (A (4), B (1));
      x5  := Mul19_Safe (A (3), B (4));
      x6  := Mul19_Safe (A (3), B (3));
      x7  := Mul19_Safe (A (3), B (2));
      x8  := Mul19_Safe (A (2), B (4));
      x9  := Mul19_Safe (A (2), B (3));
      x10 := Mul19_Safe (A (1), B (4));
      x11 := Mul_Safe (A (4), B (0));
      x12 := Mul_Safe (A (3), B (1));
      x13 := Mul_Safe (A (3), B (0));
      x14 := Mul_Safe (A (2), B (2));
      x15 := Mul_Safe (A (2), B (1));
      x16 := Mul_Safe (A (2), B (0));
      x17 := Mul_Safe (A (1), B (3));
      x18 := Mul_Safe (A (1), B (2));
      x19 := Mul_Safe (A (1), B (1));
      x20 := Mul_Safe (A (1), B (0));
      x21 := Mul_Safe (A (0), B (4));
      x22 := Mul_Safe (A (0), B (3));
      x23 := Mul_Safe (A (0), B (2));
      x24 := Mul_Safe (A (0), B (1));
      x25 := Mul_Safe (A (0), B (0));
      x26 := x25 + (x10 + (x9 + (x7 + x4)));
      pragma Assert (x26 <= Make (16#0001_3400_0000_0000#, 0));
      Lemma_Shift_Right_Bound (x26, 16#0001_3400_0000_0000#, 0, 51);
      pragma Assert (Shift_Right (x26, 51) <= To_U128 (Unsigned_64'Last));
      x27 := To_U64 (Shift_Right (x26, 51));
      pragma Assert (x27 <= 2_774_217_370_460_225_536);
      x28 := To_U64 (x26) and Mask51;
      x29 := x21 + (x17 + (x14 + (x12 + x11)));
      x30 := x22 + (x18 + (x15 + (x13 + x1)));
      x31 := x23 + (x19 + (x16 + (x5 + x2)));
      x32 := x24 + (x20 + (x8 + (x6 + x3)));
      pragma Assert (x1 <= Product19_Bound);
      pragma Assert (x13 <= Product_Bound);
      pragma Assert (x15 <= Product_Bound);
      pragma Assert (x18 <= Product_Bound);
      pragma Assert (x22 <= Product_Bound);
      pragma Assert (x30 <= Four_Product_Plus_19);
      pragma Assert (x2 <= Product19_Bound);
      pragma Assert (x3 <= Product19_Bound);
      pragma Assert (x5 <= Product19_Bound);
      pragma Assert (x6 <= Product19_Bound);
      pragma Assert (x8 <= Product19_Bound);
      pragma Assert (x16 <= Product_Bound);
      pragma Assert (x19 <= Product_Bound);
      pragma Assert (x20 <= Product_Bound);
      pragma Assert (x23 <= Product_Bound);
      pragma Assert (x24 <= Product_Bound);
      pragma Assert (x21 + (x17 + (x14 + (x12 + x11))) <=
                       Make (16#0000_6400_0000_0000#, 0));
      pragma Assert (x23 + (x19 + (x16 + (x5 + x2))) <=
                       Make (16#0001_7C00_0000_0000#, 0));
      pragma Assert (x24 + (x20 + (x8 + (x6 + x3))) <=
                       Make (16#0001_7C00_0000_0000#, 0));
      pragma Assert (x29 <= Make (16#0000_6400_0000_0000#, 0));
      pragma Assert (x31 <= Make (16#0001_7C00_0000_0000#, 0));
      pragma Assert (x32 <= Make (16#0001_7C00_0000_0000#, 0));
      x33 := To_U128 (x27) + x32;
      pragma Assert
        (x33 <= Make (16#0001_7C00_0000_0000#, 16#2680_0000_0000_0000#));
      Lemma_Shift_Right_Bound
        (x33, 16#0001_7C00_0000_0000#, 16#2680_0000_0000_0000#, 51);
      pragma Assert (Shift_Right (x33, 51) <= To_U128 (Unsigned_64'Last));
      x34 := To_U64 (Shift_Right (x33, 51));
      pragma Assert (x34 <= 3_422_735_716_801_578_192);
      x35 := To_U64 (x33) and Mask51;
      x36 := To_U128 (x34) + x31;
      pragma Assert
        (x36 <= Make (16#0001_7C00_0000_0000#, 16#2F80_0000_0000_04D0#));
      Lemma_Shift_Right_Bound
        (x36, 16#0001_7C00_0000_0000#, 16#2F80_0000_0000_04D0#, 51);
      pragma Assert (Shift_Right (x36, 51) <= To_U128 (Unsigned_64'Last));
      x37 := To_U64 (Shift_Right (x36, 51));
      pragma Assert (x37 <= 3_422_735_716_801_578_480);
      x38 := To_U64 (x36) and Mask51;
      x39 := To_U128 (x37) + x30;
      pragma Assert
        (x39 <= Make (16#0000_5C00_0000_0000#, 16#2F80_0000_0000_05F0#));
      Lemma_Shift_Right_Bound
        (x39, 16#0000_5C00_0000_0000#, 16#2F80_0000_0000_05F0#, 51);
      pragma Assert (Shift_Right (x39, 51) <= To_U128 (Unsigned_64'Last));
      x40 := To_U64 (Shift_Right (x39, 51));
      pragma Assert (x40 <= 970_762_751_257_677_177);
      x41 := To_U64 (x39) and Mask51;
      x42 := To_U128 (x40) + x29;
      pragma Assert
        (x42 <= Make (16#0000_6400_0000_1FFF#, 16#FFFF_FFFF_FFFF_FFFF#));
      Lemma_Shift_Right_Bound
        (x42, 16#0000_6400_0000_1FFF#, 16#FFFF_FFFF_FFFF_FFFF#, 51);
      pragma Assert (Shift_Right (x42, 51) <= To_U128 (Unsigned_64'Last));
      x43 := To_U64 (Shift_Right (x42, 51));
      pragma Assert (x43 <= 900_719_925_541_208_063);
      x44 := To_U64 (x42) and Mask51;
      pragma Assert (x43 <= 970_762_751_257_677_177);
      --  Carries fit in U64; the field products above still use U128.
      pragma Assert (x43 <= Unsigned_64'Last / 19);
      x45 := x43 * 19;
      pragma Assert (x45 <= Unsigned_64'Last - Mask51);
      pragma Assert (x28 <= Unsigned_64'Last - x45);
      x46 := x28 + x45;
      pragma Assert (x46 <= Unsigned_64'Last);
      x47 := Shift_Right (x46, 51);
      x48 := x46 and Mask51;
      pragma Assert (x47 <= Unsigned_64'Last - x35);
      x49 := x47 + x35;
      x50 := Shift_Right (x49, 51);
      x51 := x49 and Mask51;
      pragma Assert (x50 <= Unsigned_64'Last - x38);
      x52 := x50 + x38;
      --  Carry-chain bound: x47 = u64 >> 51 ≤ 2^13 - 1, x35 ≤ Mask51,
      --  so x49 ≤ Mask51 + 2^13 - 1 < 2^52, hence x50 = x49 >> 51 ≤ 1.
      --  x38 ≤ Mask51 (masked), so x52 = x50 + x38 ≤ 1 + Mask51 = 2^51.
      pragma Assert (x47 <= 2**13 - 1);
      pragma Assert (x35 <= Mask51);
      pragma Assert (x49 <= Mask51 + 2**13 - 1);
      pragma Assert (x50 <= 1);
      pragma Assert (x38 <= Mask51);
      pragma Assert (x48 <= Mask51);
      pragma Assert (x51 <= Mask51);
      pragma Assert (x41 <= Mask51);
      pragma Assert (x44 <= Mask51);
      pragma Assert (x48 <= Tight51);
      pragma Assert (x51 <= Tight51);
      pragma Assert (x52 <= Tight51);
      pragma Assert (Unsigned_64 (x52) <= Tight51);
      pragma Assert (x41 <= Tight51);
      pragma Assert (x44 <= Tight51);
      R := (x48, x51, Unsigned_64 (x52), x41, x44);
      pragma Assert (Is_Reduced (R));
      return R;
   end Mul;

   ----------------------------------------------------------------------------
   --  carry_square (lines 252-358 of curve25519_64.c)
   ----------------------------------------------------------------------------

   function Sqr (A : FE) return FE is
      R : FE;
      x1, x2, x3, x4, x5, x6, x7, x8 : Unsigned_64;
      x9, x10, x11, x12, x13, x14, x15 : Uint128;
      x16, x17, x18, x19, x20           : Uint128;
      x21, x22, x23, x24                : Uint128;
      x25, x26                           : Unsigned_64;
      x27, x28, x29, x30, x31           : Uint128;
      x32, x33                           : Unsigned_64;
      x34                                : Uint128;
      x35, x36                           : Unsigned_64;
      x37                                : Uint128;
      x38, x39                           : Unsigned_64;
      x40                                : Uint128;
      x41, x42, x43, x44, x45           : Unsigned_64;
      x46, x47, x48, x49, x50           : Unsigned_64;
   begin
      x1  := A (4) * 19;
      x2  := x1 * 2;
      x3  := A (4) * 2;
      x4  := A (3) * 19;
      x5  := x4 * 2;
      x6  := A (3) * 2;
      x7  := A (2) * 2;
      x8  := A (1) * 2;
      x9  := To_U128 (A (4)) * To_U128 (x1);
      x10 := To_U128 (A (3)) * To_U128 (x2);
      x11 := To_U128 (A (3)) * To_U128 (x4);
      x12 := To_U128 (A (2)) * To_U128 (x2);
      x13 := To_U128 (A (2)) * To_U128 (x5);
      x14 := To_U128 (A (2)) * To_U128 (A (2));
      x15 := To_U128 (A (1)) * To_U128 (x2);
      x16 := To_U128 (A (1)) * To_U128 (x6);
      x17 := To_U128 (A (1)) * To_U128 (x7);
      x18 := To_U128 (A (1)) * To_U128 (A (1));
      x19 := To_U128 (A (0)) * To_U128 (x3);
      x20 := To_U128 (A (0)) * To_U128 (x6);
      x21 := To_U128 (A (0)) * To_U128 (x7);
      x22 := To_U128 (A (0)) * To_U128 (x8);
      x23 := To_U128 (A (0)) * To_U128 (A (0));
      x24 := x23 + (x15 + x13);
      x25 := To_U64 (Shift_Right (x24, 51));
      x26 := To_U64 (x24) and Mask51;
      x27 := x19 + (x16 + x14);
      x28 := x20 + (x17 + x9);
      x29 := x21 + (x18 + x10);
      x30 := x22 + (x12 + x11);
      x31 := To_U128 (x25) + x30;
      x32 := To_U64 (Shift_Right (x31, 51));
      x33 := To_U64 (x31) and Mask51;
      x34 := To_U128 (x32) + x29;
      x35 := To_U64 (Shift_Right (x34, 51));
      x36 := To_U64 (x34) and Mask51;
      x37 := To_U128 (x35) + x28;
      x38 := To_U64 (Shift_Right (x37, 51));
      x39 := To_U64 (x37) and Mask51;
      x40 := To_U128 (x38) + x27;
      x41 := To_U64 (Shift_Right (x40, 51));
      x42 := To_U64 (x40) and Mask51;
      x43 := x41 * 19;
      x44 := x26 + x43;
      x45 := Shift_Right (x44, 51);
      x46 := x44 and Mask51;
      x47 := x45 + x33;
      x48 := Shift_Right (x47, 51);
      x49 := x47 and Mask51;
      x50 := x48 + x36;
      --  Carry-chain bound: x45 = u64 >> 51 ≤ 2^13 - 1, x33 ≤ Mask51,
      --  so x47 ≤ Mask51 + 2^13 - 1 < 2^52, hence x48 = x47 >> 51 ≤ 1.
      --  x36 ≤ Mask51 (masked), so x50 = x48 + x36 ≤ 1 + Mask51 = 2^51.
      pragma Assert (x45 <= 2**13 - 1);
      pragma Assert (x33 <= Mask51);
      pragma Assert (x47 <= Mask51 + 2**13 - 1);
      pragma Assert (x48 <= 1);
      pragma Assert (x36 <= Mask51);
      pragma Assert (x50 <= Tight51);
      R := (x46, x49, x50, x39, x42);
      return R;
   end Sqr;

   --  Add and Sub are expression functions defined in the spec

   ----------------------------------------------------------------------------
   --  carry (lines 367-397 of curve25519_64.c)
   ----------------------------------------------------------------------------

   procedure Carry_Once (F : in out FE) is
      x1  : constant Unsigned_64 := F (0);
      x2  : constant Unsigned_64 := Shift_Right (x1, 51) + F (1);
      x3  : constant Unsigned_64 := Shift_Right (x2, 51) + F (2);
      x4  : constant Unsigned_64 := Shift_Right (x3, 51) + F (3);
      x5  : constant Unsigned_64 := Shift_Right (x4, 51) + F (4);
      x6  : constant Unsigned_64 := (x1 and Mask51) + (Shift_Right (x5, 51) * 19);
      x7  : constant Unsigned_64 := Shift_Right (x6, 51) + (x2 and Mask51);
      x8  : constant Unsigned_64 := x6 and Mask51;
      x9  : constant Unsigned_64 := x7 and Mask51;
      x10 : constant Unsigned_64 := Shift_Right (x7, 51) + (x3 and Mask51);
      x11 : constant Unsigned_64 := x4 and Mask51;
      x12 : constant Unsigned_64 := x5 and Mask51;
   begin
      F (0) := x8;
      F (1) := x9;
      F (2) := x10;
      F (3) := x11;
      F (4) := x12;
   end Carry_Once;

   procedure Carry (F : in out FE) is
   begin
      Carry_Once (F);
      Carry_Once (F);
   end Carry;

   ----------------------------------------------------------------------------
   --  carry_scmul (lines 912-971, parameterized)
   ----------------------------------------------------------------------------

   function Scmul (A : FE; S : Unsigned_64) return FE is
      x1  : constant Uint128     := To_U128 (S) * To_U128 (A (4));
      x2  : constant Uint128     := To_U128 (S) * To_U128 (A (3));
      x3  : constant Uint128     := To_U128 (S) * To_U128 (A (2));
      x4  : constant Uint128     := To_U128 (S) * To_U128 (A (1));
      x5  : constant Uint128     := To_U128 (S) * To_U128 (A (0));
      x6  : constant Unsigned_64 := To_U64 (Shift_Right (x5, 51));
      x7  : constant Unsigned_64 := To_U64 (x5) and Mask51;
      x8  : constant Uint128     := To_U128 (x6) + x4;
      x9  : constant Unsigned_64 := To_U64 (Shift_Right (x8, 51));
      x10 : constant Unsigned_64 := To_U64 (x8) and Mask51;
      x11 : constant Uint128     := To_U128 (x9) + x3;
      x12 : constant Unsigned_64 := To_U64 (Shift_Right (x11, 51));
      x13 : constant Unsigned_64 := To_U64 (x11) and Mask51;
      x14 : constant Uint128     := To_U128 (x12) + x2;
      x15 : constant Unsigned_64 := To_U64 (Shift_Right (x14, 51));
      x16 : constant Unsigned_64 := To_U64 (x14) and Mask51;
      x17 : constant Uint128     := To_U128 (x15) + x1;
      x18 : constant Unsigned_64 := To_U64 (Shift_Right (x17, 51));
      x19 : constant Unsigned_64 := To_U64 (x17) and Mask51;
      x20 : constant Unsigned_64  := x18 * 19;
      x21 : constant Unsigned_64  := x7 + x20;
      x22 : constant Unsigned_64  := Shift_Right (x21, 51);
      x23 : constant Unsigned_64  := x21 and Mask51;
      x24 : constant Unsigned_64  := x22 + x10;
      x25 : constant Unsigned_64  := Shift_Right (x24, 51);
      x26 : constant Unsigned_64  := x24 and Mask51;
      x27 : constant Unsigned_64  := x25 + x13;
   begin
      return FE'(x23, x26, x27, x16, x19);
   end Scmul;

   ----------------------------------------------------------------------------
   --  Constant-time conditional swap
   ----------------------------------------------------------------------------

   procedure CSwap (A, B : in out FE; Swap : Unsigned_64) is
      Mask : constant Unsigned_64 := -Swap;
      T : Unsigned_64;
   begin
      pragma Assert (Mask = 0 or else Mask = Unsigned_64'Last);
      for I in 0 .. 4 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              A (K) <= Tight51 and B (K) <= Tight51);
         T := Mask and (A (I) xor B (I));
         A (I) := A (I) xor T;
         B (I) := B (I) xor T;
         pragma Assert (A (I) <= Tight51);
         pragma Assert (B (I) <= Tight51);
      end loop;
   end CSwap;

   ----------------------------------------------------------------------------
   --  Field inversion: z^(p-2) mod p via donna addition chain
   ----------------------------------------------------------------------------

   function Inv (Z : FE) return FE is
      T0, T1, T2, T3 : FE;
   begin
      T0 := Sqr (Z);                                         -- z^2
      T1 := Sqr (T0);                                        -- z^4
      T1 := Sqr (T1);                                        -- z^8
      T1 := Mul (Z, T1);                                     -- z^9
      T0 := Mul (T0, T1);                                    -- z^11
      T2 := Sqr (T0);                                        -- z^22
      T1 := Mul (T1, T2);                                    -- z^31
      T2 := Sqr (T1);
      for I in 1 .. 4 loop
         pragma Loop_Invariant (Is_Mul_Safe (T2));
         T2 := Sqr (T2);
      end loop;
      T1 := Mul (T2, T1);                                    -- z^(2^10-1)
      T2 := Sqr (T1);
      for I in 1 .. 9 loop
         pragma Loop_Invariant (Is_Mul_Safe (T2));
         T2 := Sqr (T2);
      end loop;
      T2 := Mul (T2, T1);                                    -- z^(2^20-1)
      T3 := Sqr (T2);
      for I in 1 .. 19 loop
         pragma Loop_Invariant (Is_Mul_Safe (T3));
         T3 := Sqr (T3);
      end loop;
      T2 := Mul (T3, T2);                                    -- z^(2^40-1)
      for I in 1 .. 10 loop
         pragma Loop_Invariant (Is_Mul_Safe (T2));
         T2 := Sqr (T2);
      end loop;
      T1 := Mul (T2, T1);                                    -- z^(2^50-1)
      T2 := Sqr (T1);
      for I in 1 .. 49 loop
         pragma Loop_Invariant (Is_Mul_Safe (T2));
         T2 := Sqr (T2);
      end loop;
      T2 := Mul (T2, T1);                                    -- z^(2^100-1)
      T3 := Sqr (T2);
      for I in 1 .. 99 loop
         pragma Loop_Invariant (Is_Mul_Safe (T3));
         T3 := Sqr (T3);
      end loop;
      T2 := Mul (T3, T2);                                    -- z^(2^200-1)
      for I in 1 .. 50 loop
         pragma Loop_Invariant (Is_Mul_Safe (T2));
         T2 := Sqr (T2);
      end loop;
      T1 := Mul (T2, T1);                                    -- z^(2^250-1)
      for I in 1 .. 5 loop
         pragma Loop_Invariant (Is_Mul_Safe (T1));
         T1 := Sqr (T1);
      end loop;
      return Mul (T1, T0);                                    -- z^(2^255-21)
   end Inv;

end SPARKTLSCrypto.Fiat_25519;
