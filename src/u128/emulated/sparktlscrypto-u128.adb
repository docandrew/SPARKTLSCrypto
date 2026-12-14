package body SPARKTLSCrypto.U128 with
   SPARK_Mode => On
is
   Pow2_32_U64 : constant Unsigned_64 := 16#1_0000_0000# with Ghost;

   function Pow2_32 return Big_Positive is
     (4_294_967_296)
   with Ghost;

   function To_B (V : Unsigned_64) return Big_Natural is
     (Ghost_Math.U64_Conv.To_Big_Integer (V))
   with Ghost,
        Post => To_B'Result < Ghost_Math.Pow2_64
                and then (if V = Unsigned_64'Last then
                             To_B'Result = Ghost_Math.Pow2_64 - 1);

   procedure Lemma_Div_Unique (N, D, Q, R : Big_Natural)
   with Ghost,
        Pre  => D > 0 and then R < D and then N = Q * D + R,
        Post => N / D = Q and then N mod D = R
   is
      Quot : constant Big_Natural := N / D;
      Remd : constant Big_Natural := N mod D;
   begin
      pragma Assert (N = Quot * D + Remd);
      pragma Assert (Remd < D);
      pragma Assert ((Q - Quot) * D = Remd - R);
      if Quot > Q then
         pragma Assert (Quot >= Q + 1);
         pragma Assert (False);
      elsif Quot < Q then
         pragma Assert (Q >= Quot + 1);
         pragma Assert (False);
      end if;
      pragma Assert (Quot = Q);
   end Lemma_Div_Unique;

   procedure Lemma_U64_Add (X, Y : Unsigned_64)
   with Ghost,
        Pre  => X <= Unsigned_64'Last - Y,
        Post => To_B (X + Y) = To_B (X) + To_B (Y)
   is
   begin
      null;
   end Lemma_U64_Add;

   procedure Lemma_U64_Add_Mod (X, Y : Unsigned_64)
   with Ghost,
        Post => To_B (X + Y) = (To_B (X) + To_B (Y)) mod Ghost_Math.Pow2_64
   is
      S : constant Unsigned_64 := X + Y;
   begin
      if X <= Unsigned_64'Last - Y then
         pragma Assert (S = X + Y);
         Lemma_U64_Add (X, Y);
         Lemma_Div_Unique
           (To_B (X) + To_B (Y), Ghost_Math.Pow2_64, 0, To_B (S));
      else
         declare
            Comp : constant Unsigned_64 := Unsigned_64'Last - X;
         begin
            pragma Assert (Comp < Y);
            pragma Assert (X + Comp = Unsigned_64'Last);
            pragma Assert (S = Y - Comp - 1);
            pragma Assert (Y = S + Comp + 1);
            pragma Assert (S + Comp <= Unsigned_64'Last - 1);
            Lemma_U64_Add (X, Comp);
            Lemma_U64_Add (S, Comp);
            Lemma_U64_Add (S + Comp, 1);
            pragma Assert (To_B (X) + To_B (Y) = Ghost_Math.Pow2_64 + To_B (S));
            Lemma_Div_Unique
              (To_B (X) + To_B (Y), Ghost_Math.Pow2_64, 1, To_B (S));
         end;
      end if;
   end Lemma_U64_Add_Mod;

   procedure Lemma_Add_Mod_3 (A, B, C, H1, H : Big_Natural)
   with Ghost,
        Pre  => A < Ghost_Math.Pow2_64
                and then H1 = (A + B) mod Ghost_Math.Pow2_64
                and then H = (H1 + C) mod Ghost_Math.Pow2_64,
        Post => H = (A + B + C) mod Ghost_Math.Pow2_64
   is
      P64 : constant Big_Positive := Ghost_Math.Pow2_64;
      Q1  : constant Big_Natural := (A + B) / P64;
      Q2  : constant Big_Natural := (H1 + C) / P64;
   begin
      pragma Assert (A + B = Q1 * P64 + H1);
      pragma Assert (H1 + C = Q2 * P64 + H);
      pragma Assert (A + B + C = (Q1 + Q2) * P64 + H);
      pragma Assert (H < P64);
      Lemma_Div_Unique (A + B + C, P64, Q1 + Q2, H);
   end Lemma_Add_Mod_3;

   procedure Lemma_U64_Lt (X, Y : Unsigned_64)
   with Ghost,
        Pre  => X < Y,
        Post => To_B (X) < To_B (Y)
   is
   begin
      null;
   end Lemma_U64_Lt;

   procedure Lemma_U64_Mul_Mod (X, Y : Unsigned_64)
   with Ghost,
        Post => To_B (X * Y) = (To_B (X) * To_B (Y)) mod Ghost_Math.Pow2_64
   is
   begin
      null;
   end Lemma_U64_Mul_Mod;

   procedure Lemma_U64_Mul (X, Y : Unsigned_64)
   with Ghost,
        Pre  => To_B (X) * To_B (Y) < Ghost_Math.Pow2_64,
        Post => To_B (X * Y) = To_B (X) * To_B (Y)
   is
   begin
      Lemma_U64_Mul_Mod (X, Y);
   end Lemma_U64_Mul;

   procedure Lemma_U64_Split32 (X : Unsigned_64)
   with Ghost,
        Post =>
          To_B (X) =
            To_B (Interfaces.Shift_Right (X, 32)) * Pow2_32
            + To_B (X and 16#FFFF_FFFF#)
   is
      Hi : constant Unsigned_64 := Interfaces.Shift_Right (X, 32);
      Lo : constant Unsigned_64 := X and 16#FFFF_FFFF#;
      Hi_Scaled : constant Unsigned_64 := Hi * Pow2_32_U64;
   begin
      pragma Assert (Hi < Pow2_32_U64);
      pragma Assert (Lo < Pow2_32_U64);
      Lemma_U64_Lt (Hi, Pow2_32_U64);
      pragma Assert (To_B (Pow2_32_U64) = Pow2_32);
      pragma Assert (Pow2_32 * Pow2_32 = Ghost_Math.Pow2_64);
      pragma Assert (X = Hi_Scaled + Lo);
      pragma Assert (Hi_Scaled <= Unsigned_64'Last - Lo);
      Lemma_U64_Mul (Hi, Pow2_32_U64);
      Lemma_U64_Add (Hi_Scaled, Lo);
   end Lemma_U64_Split32;

   procedure Lemma_Mul64_Words
     (A_Lo, A_Hi, B_Lo, B_Hi : Unsigned_64;
      P00, P01, P10, P11     : Unsigned_64;
      Mid_Lo, Mid_Hi         : Unsigned_64;
      P00_Lo, P00_Hi         : Unsigned_64;
      P01_Lo, P01_Hi         : Unsigned_64;
      P10_Lo, P10_Hi         : Unsigned_64;
      A, B, Hi_Lo, Lo        : Unsigned_64)
   with Ghost,
        Pre  =>
          To_B (A) = To_B (A_Hi) * Pow2_32 + To_B (A_Lo)
          and then To_B (B) = To_B (B_Hi) * Pow2_32 + To_B (B_Lo)
          and then To_B (P00) = To_B (A_Lo) * To_B (B_Lo)
          and then To_B (P01) = To_B (A_Lo) * To_B (B_Hi)
          and then To_B (P10) = To_B (A_Hi) * To_B (B_Lo)
          and then To_B (P11) = To_B (A_Hi) * To_B (B_Hi)
          and then To_B (P00) = To_B (P00_Hi) * Pow2_32 + To_B (P00_Lo)
          and then To_B (P01) = To_B (P01_Hi) * Pow2_32 + To_B (P01_Lo)
          and then To_B (P10) = To_B (P10_Hi) * Pow2_32 + To_B (P10_Lo)
          and then To_B (Mid_Hi) * Pow2_32 + To_B (Mid_Lo) =
                     To_B (P00_Hi) + To_B (P01_Lo) + To_B (P10_Lo)
          and then To_B (Lo) = To_B (Mid_Lo) * Pow2_32 + To_B (P00_Lo)
          and then To_B (Hi_Lo) =
                     To_B (P11) + To_B (P01_Hi) + To_B (P10_Hi)
                     + To_B (Mid_Hi),
        Post =>
          To_B (Hi_Lo) * Ghost_Math.Pow2_64 + To_B (Lo) =
            To_B (A) * To_B (B)
   is
      P32  : constant Big_Positive := Pow2_32;
      P64  : constant Big_Positive := Ghost_Math.Pow2_64;
      Cross : constant Big_Natural :=
        To_B (A_Lo) * To_B (B_Hi) + To_B (A_Hi) * To_B (B_Lo);
   begin
      pragma Assert (P32 * P32 = P64);
      pragma Assert
        (Cross =
           (To_B (P01_Hi) + To_B (P10_Hi)) * P32
           + To_B (P01_Lo) + To_B (P10_Lo));
      pragma Assert
        (To_B (A) * To_B (B) =
           To_B (P11) * P64 + Cross * P32 + To_B (P00));
      pragma Assert
        (To_B (Mid_Hi) * P64 + To_B (Mid_Lo) * P32 + To_B (P00_Lo) =
           (To_B (P01_Lo) + To_B (P10_Lo)) * P32 + To_B (P00));
      pragma Assert
        (To_B (Hi_Lo) * P64 + To_B (Lo) =
           (To_B (P11) + To_B (P01_Hi) + To_B (P10_Hi)) * P64
           + To_B (Mid_Hi) * P64 + To_B (Mid_Lo) * P32 + To_B (P00_Lo));
   end Lemma_Mul64_Words;

   procedure Lemma_Pow2_Concrete (K : Positive)
   with Ghost,
        Pre  => K < 64,
        Post =>
          Ghost_Math.Pow2 (K) =
            To_B (Interfaces.Shift_Left (Unsigned_64'(1), K))
   is
   begin
      null;
   end Lemma_Pow2_Concrete;

   procedure Lemma_Pow2_Split (Amount : Positive)
   with Ghost,
        Pre  => Amount < 64,
        Post =>
          Ghost_Math.U64_Conv.To_Big_Integer
            (Interfaces.Shift_Left (Unsigned_64'(1), Amount))
          * Ghost_Math.U64_Conv.To_Big_Integer
              (Interfaces.Shift_Left (Unsigned_64'(1), 64 - Amount))
          = Ghost_Math.Pow2_64
          and then
            Interfaces.Shift_Right (Unsigned_64'Last, Amount) <
              Interfaces.Shift_Left (Unsigned_64'(1), 64 - Amount)
   is
      P : Unsigned_64 := 1;
      Q : Unsigned_64 := Interfaces.Shift_Left (Unsigned_64'(1), 63);
      M : Unsigned_64 := Unsigned_64'Last;
   begin
      pragma Assert
        (Ghost_Math.U64_Conv.To_Big_Integer (P)
         * Ghost_Math.U64_Conv.To_Big_Integer (Q) * 2 = Ghost_Math.Pow2_64);
      for K in 1 .. Amount loop
         P := Interfaces.Shift_Left (P, 1);
         M := Interfaces.Shift_Right (M, 1);
         if K > 1 then
            Q := Interfaces.Shift_Right (Q, 1);
         end if;
         pragma Loop_Invariant
           (P = Interfaces.Shift_Left (Unsigned_64'(1), K));
         pragma Loop_Invariant
           (Q = Interfaces.Shift_Left (Unsigned_64'(1), 64 - K));
         pragma Loop_Invariant
           (M = Interfaces.Shift_Right (Unsigned_64'Last, K) and then M < Q);
         pragma Loop_Invariant
           (Ghost_Math.U64_Conv.To_Big_Integer (P)
            * Ghost_Math.U64_Conv.To_Big_Integer (Q)
            = Ghost_Math.Pow2_64);
      end loop;
   end Lemma_Pow2_Split;

   procedure Lemma_Euclid (X : Big_Natural; D : Big_Positive)
   with Ghost,
        Post => X = (X / D) * D + (X mod D)
   is
   begin
      null;
   end Lemma_Euclid;

   procedure Lemma_Mul128_Mod
     (A, B, Res                     : Uint128;
      H_Lo, L, C1, C2, H            : Big_Natural)
   with Ghost,
        Pre  =>
          H_Lo < Ghost_Math.Pow2_64
          and then L < Ghost_Math.Pow2_64
          and then C1 < Ghost_Math.Pow2_64
          and then C2 < Ghost_Math.Pow2_64
          and then H < Ghost_Math.Pow2_64
          and then To_Big (Res) = H * Ghost_Math.Pow2_64 + L
          and then H_Lo * Ghost_Math.Pow2_64 + L = To_B (A.Lo) * To_B (B.Lo)
          and then C1 = (To_B (A.Lo) * To_B (B.Hi)) mod Ghost_Math.Pow2_64
          and then C2 = (To_B (A.Hi) * To_B (B.Lo)) mod Ghost_Math.Pow2_64
          and then H = (H_Lo + C1 + C2) mod Ghost_Math.Pow2_64,
        Post =>
          To_Big (Res) =
            (To_Big (A) * To_Big (B)) mod Ghost_Math.Pow2_128
   is
      A_Hi : constant Big_Natural := To_B (A.Hi);
      A_Lo : constant Big_Natural := To_B (A.Lo);
      B_Hi : constant Big_Natural := To_B (B.Hi);
      B_Lo : constant Big_Natural := To_B (B.Lo);
      P64  : constant Big_Positive := Ghost_Math.Pow2_64;
      P128 : constant Big_Positive := Ghost_Math.Pow2_128;
      P1   : constant Big_Natural := A_Lo * B_Hi;
      P2   : constant Big_Natural := A_Hi * B_Lo;
      PS   : constant Big_Natural := H_Lo + C1 + C2;
      Q1   : constant Big_Natural := P1 / P64;
      Q2   : constant Big_Natural := P2 / P64;
      QH   : constant Big_Natural := PS / P64;
      Q    : constant Big_Natural := A_Hi * B_Hi + Q1 + Q2 + QH;
      R    : constant Big_Natural := H * P64 + L;
      N    : constant Big_Natural := (A_Hi * P64 + A_Lo) * (B_Hi * P64 + B_Lo);
   begin
      pragma Assert (P128 = P64 * P64);
      pragma Assert (To_Big (A) = A_Hi * P64 + A_Lo);
      pragma Assert (To_Big (B) = B_Hi * P64 + B_Lo);
      pragma Assert (P1 = To_B (A.Lo) * To_B (B.Hi));
      pragma Assert (P2 = To_B (A.Hi) * To_B (B.Lo));
      pragma Assert (C1 = P1 mod P64);
      pragma Assert (C2 = P2 mod P64);
      pragma Assert (H = PS mod P64);
      Lemma_Euclid (P1, P64);
      Lemma_Euclid (P2, P64);
      Lemma_Euclid (PS, P64);
      pragma Assert (P1 = Q1 * P64 + C1);
      pragma Assert (P2 = Q2 * P64 + C2);
      pragma Assert (PS = QH * P64 + H);
      pragma Assert (R < P128);
      pragma Assert
        (N = A_Hi * B_Hi * P128 + (P1 + P2) * P64 + (H_Lo * P64 + L));
      pragma Assert
        ((P1 + P2) * P64 + H_Lo * P64 = (Q1 + Q2) * P128 + PS * P64);
      pragma Assert (PS * P64 = QH * P128 + H * P64);
      pragma Assert (N = Q * P128 + R);
      Lemma_Div_Unique (N, P128, Q, R);
   end Lemma_Mul128_Mod;

   function Make (Hi, Lo : Unsigned_64) return Uint128 is
   begin
      return (Hi => Hi, Lo => Lo);
   end Make;

   function To_U128 (X : Unsigned_64) return Uint128 is
   begin
      return (Hi => 0, Lo => X);
   end To_U128;

   function To_U64 (X : Uint128) return Unsigned_64 is
   begin
      return X.Lo;
   end To_U64;

   function "+" (A, B : Uint128) return Uint128 is
      S_Lo  : constant Unsigned_64 := A.Lo + B.Lo;
      --  Branchless carry out of bit 63:
      --  carry = (a63 & b63) | ((a63 | b63) & ~s63)
      Carry : constant Unsigned_64 :=
        Interfaces.Shift_Right
          ((A.Lo and B.Lo) or ((A.Lo or B.Lo) and (not S_Lo)), 63);
   begin
      pragma Assert (Carry = (if S_Lo < A.Lo then 1 else 0));
      return (Hi => A.Hi + B.Hi + Carry, Lo => S_Lo);
   end "+";

   function "-" (A, B : Uint128) return Uint128 is
      D_Lo   : constant Unsigned_64 := A.Lo - B.Lo;
      --  Branchless borrow out of bit 63:
      --  borrow = (~a63 & b63) | ((~a63 | b63) & d63)
      Borrow : constant Unsigned_64 :=
        Interfaces.Shift_Right
          (((not A.Lo) and B.Lo) or (((not A.Lo) or B.Lo) and D_Lo), 63);
   begin
      pragma Assert (Borrow = (if A.Lo < B.Lo then 1 else 0));
      return (Hi => A.Hi - B.Hi - Borrow, Lo => D_Lo);
   end "-";

   function "*" (A, B : Uint128) return Uint128 is
      A_Lo : constant Unsigned_64 := A.Lo and 16#FFFF_FFFF#;
      A_Hi : constant Unsigned_64 := Interfaces.Shift_Right (A.Lo, 32);
      B_Lo : constant Unsigned_64 := B.Lo and 16#FFFF_FFFF#;
      B_Hi : constant Unsigned_64 := Interfaces.Shift_Right (B.Lo, 32);

      P00  : constant Unsigned_64 := A_Lo * B_Lo;
      P01  : constant Unsigned_64 := A_Lo * B_Hi;
      P10  : constant Unsigned_64 := A_Hi * B_Lo;
      P11  : constant Unsigned_64 := A_Hi * B_Hi;

      P00_Lo : constant Unsigned_64 := P00 and 16#FFFF_FFFF#;
      P00_Hi : constant Unsigned_64 := Interfaces.Shift_Right (P00, 32);
      P01_Lo : constant Unsigned_64 := P01 and 16#FFFF_FFFF#;
      P01_Hi : constant Unsigned_64 := Interfaces.Shift_Right (P01, 32);
      P10_Lo : constant Unsigned_64 := P10 and 16#FFFF_FFFF#;
      P10_Hi : constant Unsigned_64 := Interfaces.Shift_Right (P10, 32);

      Mid_A : constant Unsigned_64 := P00_Hi + P01_Lo;
      Mid1  : constant Unsigned_64 := Mid_A + P10_Lo;

      Mid_Lo : constant Unsigned_64 := Mid1 and 16#FFFF_FFFF#;
      Mid_Hi : constant Unsigned_64 := Interfaces.Shift_Right (Mid1, 32);

      Lo_Hi_Scaled : constant Unsigned_64 :=
        Interfaces.Shift_Left (Mid_Lo, 32);
      Lo   : constant Unsigned_64 := P00_Lo or Lo_Hi_Scaled;

      Hi_L1 : constant Unsigned_64 := P11 + P01_Hi;
      Hi_L2 : constant Unsigned_64 := Hi_L1 + P10_Hi;
      Hi_Lo : constant Unsigned_64 := Hi_L2 + Mid_Hi;

      Hi_Cross1 : constant Unsigned_64 := A.Lo * B.Hi;
      Hi_Cross2 : constant Unsigned_64 := A.Hi * B.Lo;
      Hi_1      : constant Unsigned_64 := Hi_Lo + Hi_Cross1;
      Hi        : constant Unsigned_64 := Hi_1 + Hi_Cross2;
   begin
      pragma Assert (A_Hi < Pow2_32_U64 and A_Lo < Pow2_32_U64);
      pragma Assert (B_Hi < Pow2_32_U64 and B_Lo < Pow2_32_U64);
      pragma Assert (Mid_Lo < Pow2_32_U64);
      pragma Assert (Mid_A <= 2 * (Pow2_32_U64 - 1));
      pragma Assert (Mid1 <= 3 * (Pow2_32_U64 - 1));
      pragma Assert (Lo_Hi_Scaled = Mid_Lo * Pow2_32_U64);
      pragma Assert (Lo = Lo_Hi_Scaled + P00_Lo);
      pragma Assert (Hi_Lo <= 16#FFFF_FFFF_FFFF_FFFF#);

      Lemma_U64_Lt (A_Hi, Pow2_32_U64);
      Lemma_U64_Lt (A_Lo, Pow2_32_U64);
      Lemma_U64_Lt (B_Hi, Pow2_32_U64);
      Lemma_U64_Lt (B_Lo, Pow2_32_U64);
      Lemma_U64_Lt (Mid_Lo, Pow2_32_U64);
      pragma Assert (To_B (Pow2_32_U64) = Pow2_32);
      pragma Assert (Pow2_32 * Pow2_32 = Ghost_Math.Pow2_64);

      Lemma_U64_Split32 (A.Lo);
      Lemma_U64_Split32 (B.Lo);
      Lemma_U64_Split32 (P00);
      Lemma_U64_Split32 (P01);
      Lemma_U64_Split32 (P10);
      Lemma_U64_Split32 (Mid1);

      Lemma_U64_Mul (A_Lo, B_Lo);
      Lemma_U64_Mul (A_Lo, B_Hi);
      Lemma_U64_Mul (A_Hi, B_Lo);
      Lemma_U64_Mul (A_Hi, B_Hi);
      Lemma_U64_Mul (Mid_Lo, Pow2_32_U64);

      Lemma_U64_Add (P00_Hi, P01_Lo);
      Lemma_U64_Add (Mid_A, P10_Lo);
      Lemma_U64_Add (Lo_Hi_Scaled, P00_Lo);
      Lemma_U64_Add (P11, P01_Hi);
      Lemma_U64_Add (Hi_L1, P10_Hi);
      Lemma_U64_Add (Hi_L2, Mid_Hi);

      Lemma_Mul64_Words
        (A_Lo, A_Hi, B_Lo, B_Hi,
         P00, P01, P10, P11,
         Mid_Lo, Mid_Hi,
         P00_Lo, P00_Hi, P01_Lo, P01_Hi, P10_Lo, P10_Hi,
         A.Lo, B.Lo, Hi_Lo, Lo);

      Lemma_U64_Mul_Mod (A.Lo, B.Hi);
      Lemma_U64_Mul_Mod (A.Hi, B.Lo);
      Lemma_U64_Add_Mod (Hi_Lo, Hi_Cross1);
      Lemma_U64_Add_Mod (Hi_1, Hi_Cross2);
      Lemma_Add_Mod_3
        (To_B (Hi_Lo), To_B (Hi_Cross1), To_B (Hi_Cross2),
         To_B (Hi_1), To_B (Hi));
      declare
         Res : constant Uint128 := (Hi => Hi, Lo => Lo);
      begin
         pragma Assert
           (To_Big (Res) = To_B (Hi) * Ghost_Math.Pow2_64 + To_B (Lo));
         Lemma_Mul128_Mod
           (A, B, Res,
            To_B (Hi_Lo), To_B (Lo), To_B (Hi_Cross1), To_B (Hi_Cross2),
            To_B (Hi));
         return Res;
      end;
   end "*";

   function "and" (A, B : Uint128) return Uint128 is
   begin
      pragma Assert ((A.Hi and B.Hi) <= A.Hi and then (A.Hi and B.Hi) <= B.Hi);
      pragma Assert ((A.Lo and B.Lo) <= A.Lo and then (A.Lo and B.Lo) <= B.Lo);
      if B = Mask64 then
         pragma Assert ((A.Hi and B.Hi) = 0);
         pragma Assert ((A.Lo and B.Lo) = A.Lo);
      end if;
      return (Hi => A.Hi and B.Hi, Lo => A.Lo and B.Lo);
   end "and";

   function "<=" (A, B : Uint128) return Boolean is
   begin
      return A.Hi < B.Hi or else (A.Hi = B.Hi and then A.Lo <= B.Lo);
   end "<=";

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128 is
   begin
      if Amount = 0 then
         return X;
      elsif Amount < 64 then
         declare
            D_Sh     : constant Unsigned_64 :=
              Interfaces.Shift_Left (Unsigned_64'(1), Amount) with Ghost;
            C_Sh     : constant Unsigned_64 :=
              Interfaces.Shift_Left (Unsigned_64'(1), 64 - Amount) with Ghost;
            Lo_Part  : constant Unsigned_64 :=
              Interfaces.Shift_Right (X.Lo, Amount);
            Hi_Part  : constant Unsigned_64 :=
              Interfaces.Shift_Left (X.Hi, 64 - Amount);
            Hi_Out   : constant Unsigned_64 :=
              Interfaces.Shift_Right (X.Hi, Amount);
            Lo_Out   : constant Unsigned_64 := Lo_Part or Hi_Part;
            Hi_Rem   : constant Unsigned_64 := X.Hi and (D_Sh - 1) with Ghost;
            Lo_Rem   : constant Unsigned_64 := X.Lo and (D_Sh - 1) with Ghost;
            Hi_Div_P : constant Unsigned_64 := Hi_Out * D_Sh with Ghost;
            Lo_Div_P : constant Unsigned_64 := Lo_Part * D_Sh with Ghost;
         begin
            Lemma_Pow2_Split (Amount);
            Lemma_Pow2_Concrete (Amount);

            pragma Assert (Hi_Out < C_Sh);
            pragma Assert (Hi_Rem < D_Sh);
            pragma Assert (Lo_Rem < D_Sh);
            pragma Assert (Lo_Part < C_Sh);
            Lemma_U64_Lt (Hi_Out, C_Sh);
            Lemma_U64_Lt (Hi_Rem, D_Sh);
            Lemma_U64_Lt (Lo_Part, C_Sh);
            pragma Assert (To_B (Hi_Out) * To_B (D_Sh) < Ghost_Math.Pow2_64);
            pragma Assert (To_B (Hi_Rem) * To_B (C_Sh) < Ghost_Math.Pow2_64);
            pragma Assert (To_B (Lo_Part) * To_B (D_Sh) < Ghost_Math.Pow2_64);
            pragma Assert (Hi_Div_P <= Unsigned_64'Last - Hi_Rem);
            pragma Assert (Lo_Div_P <= Unsigned_64'Last - Lo_Rem);
            pragma Assert (X.Hi = Hi_Div_P + Hi_Rem);
            pragma Assert (X.Lo = Lo_Div_P + Lo_Rem);
            pragma Assert (Hi_Part = Hi_Rem * C_Sh);
            pragma Assert ((Lo_Part and Hi_Part) = 0);
            pragma Assert (Lo_Out = Hi_Part + Lo_Part);

            Lemma_U64_Mul (Hi_Out, D_Sh);
            Lemma_U64_Mul (Hi_Rem, C_Sh);
            Lemma_U64_Mul (Lo_Part, D_Sh);
            Lemma_U64_Add (Hi_Div_P, Hi_Rem);
            Lemma_U64_Add (Lo_Div_P, Lo_Rem);
            Lemma_U64_Add (Hi_Part, Lo_Part);

            pragma Assert
              (To_B (Hi_Part) * To_B (D_Sh) =
                 To_B (Hi_Rem) * Ghost_Math.Pow2_64);
            pragma Assert
              (To_B (X.Hi) * Ghost_Math.Pow2_64 =
                 To_B (Hi_Out) * Ghost_Math.Pow2_64 * To_B (D_Sh)
                 + To_B (Hi_Part) * To_B (D_Sh));
            pragma Assert
              (To_Big (X) =
                 (To_B (Hi_Out) * Ghost_Math.Pow2_64 + To_B (Lo_Out))
                 * To_B (D_Sh)
                 + To_B (Lo_Rem));

            Lemma_Div_Unique
              (To_Big (X),
               To_B (D_Sh),
               To_B (Hi_Out) * Ghost_Math.Pow2_64 + To_B (Lo_Out),
               To_B (Lo_Rem));
            declare
               Res : constant Uint128 := (Hi => Hi_Out, Lo => Lo_Out);
            begin
               pragma Assert
                 (To_Big (Res) =
                    To_B (Hi_Out) * Ghost_Math.Pow2_64 + To_B (Lo_Out));
               pragma Assert
                 (To_Big (Res) = To_Big (X) / Ghost_Math.Pow2 (Amount));
               pragma Assert
                 (if To_Big (X) < Ghost_Math.Pow2_64 * Ghost_Math.Pow2 (Amount)
                  then To_Big (Res) < Ghost_Math.Pow2_64);
               return Res;
            end;
         end;
      elsif Amount = 64 then
         Lemma_Div_Unique
           (To_Big (X), Ghost_Math.Pow2_64, To_B (X.Hi), To_B (X.Lo));
         declare
            Res : constant Uint128 := (Hi => 0, Lo => X.Hi);
         begin
            pragma Assert (To_B (0) = To_Big_Integer (0));
            pragma Assert (To_Big (Res) = To_B (X.Hi));
            pragma Assert (Ghost_Math.Pow2 (Amount) = Ghost_Math.Pow2_64);
            pragma Assert (To_Big (Res) = To_Big (X) / Ghost_Math.Pow2 (Amount));
            return Res;
         end;
      elsif Amount < 128 then
         declare
            K      : constant Positive := Amount - 64 with Ghost;
            D_K    : constant Unsigned_64 :=
              Interfaces.Shift_Left (Unsigned_64'(1), Amount - 64) with Ghost;
            Hi_Out : constant Unsigned_64 :=
              Interfaces.Shift_Right (X.Hi, Amount - 64);
            Hi_Rem : constant Unsigned_64 := X.Hi and (D_K - 1) with Ghost;
            Hi_P   : constant Unsigned_64 := Hi_Out * D_K with Ghost;
         begin
            pragma Assert (Hi_Rem < D_K);
            pragma Assert (Hi_P <= Unsigned_64'Last - Hi_Rem);
            pragma Assert (X.Hi = Hi_P + Hi_Rem);
            Lemma_Pow2_Concrete (K);
            declare
               C_K : constant Unsigned_64 :=
                 Interfaces.Shift_Left (Unsigned_64'(1), 64 - K) with Ghost;
            begin
               Lemma_Pow2_Split (K);
               pragma Assert (Hi_Out < C_K);
               Lemma_U64_Lt (Hi_Out, C_K);
               pragma Assert (To_B (Hi_Out) * To_B (D_K) < Ghost_Math.Pow2_64);
            end;
            Lemma_U64_Mul (Hi_Out, D_K);
            Lemma_U64_Add (Hi_P, Hi_Rem);
            pragma Assert
              (To_B (X.Hi) * Ghost_Math.Pow2_64 =
                 To_B (Hi_Out) * (Ghost_Math.Pow2_64 * To_B (D_K))
                 + To_B (Hi_Rem) * Ghost_Math.Pow2_64);
            Lemma_Div_Unique
              (To_Big (X),
               Ghost_Math.Pow2_64 * To_B (D_K),
               To_B (Hi_Out),
               To_B (Hi_Rem) * Ghost_Math.Pow2_64 + To_B (X.Lo));
            declare
               Res : constant Uint128 := (Hi => 0, Lo => Hi_Out);
            begin
               pragma Assert (To_B (0) = To_Big_Integer (0));
               pragma Assert
                 (Ghost_Math.Pow2 (Amount) = Ghost_Math.Pow2_64 * To_B (D_K));
               pragma Assert (To_Big (Res) = To_B (Hi_Out));
               pragma Assert (To_Big (Res) = To_Big (X) / Ghost_Math.Pow2 (Amount));
               return Res;
            end;
         end;
      else
         pragma Assert (To_B (0) = To_Big_Integer (0));
         pragma Assert (To_Big (Zero) = To_Big_Integer (0));
         return Zero;
      end if;
   end Shift_Right;

   procedure Lemma_Shift_Right_Bound
     (X      : Uint128;
      Hi, Lo : Unsigned_64;
      Amount : Positive)
   is
      D_Sh   : constant Unsigned_64 :=
        Interfaces.Shift_Left (Unsigned_64'(1), Amount);
      C_Sh   : constant Unsigned_64 :=
        Interfaces.Shift_Left (Unsigned_64'(1), 64 - Amount);
      Q_Hi   : constant Unsigned_64 := Interfaces.Shift_Left (Hi, 64 - Amount);
      Q_Lo   : constant Unsigned_64 := Interfaces.Shift_Right (Lo, Amount);
      Q_Max  : constant Unsigned_64 := Q_Hi + Q_Lo;
      Rem_Lo : constant Unsigned_64 := Lo and (D_Sh - 1);
      Lo_P   : constant Unsigned_64 := Q_Lo * D_Sh;
      B_X    : constant Uint128 := Make (Hi, Lo);
      Res    : constant Uint128 := Shift_Right (X, Amount);
      Q_Res  : constant Unsigned_64 := To_U64 (Res);
   begin
      Lemma_Pow2_Split (Amount);
      Lemma_Pow2_Concrete (Amount);
      pragma Assert
        (Q_Lo <= Interfaces.Shift_Right (Unsigned_64'Last, Amount));
      pragma Assert (Q_Lo < C_Sh);
      Lemma_U64_Lt (Hi, D_Sh);
      pragma Assert (To_B (Hi) * To_B (C_Sh) < Ghost_Math.Pow2_64);
      Lemma_U64_Mul (Hi, C_Sh);
      pragma Assert (Q_Hi = Hi * C_Sh);
      pragma Assert (To_B (Q_Hi) * To_B (D_Sh) = To_B (Hi) * Ghost_Math.Pow2_64);
      pragma Assert (Rem_Lo < D_Sh);
      Lemma_U64_Lt (Q_Lo, C_Sh);
      Lemma_U64_Mul (Q_Lo, D_Sh);
      Lemma_U64_Add (Lo_P, Rem_Lo);
      pragma Assert (Lo = Lo_P + Rem_Lo);
      pragma Assert (Q_Hi <= Unsigned_64'Last - Q_Lo);
      Lemma_U64_Add (Q_Hi, Q_Lo);
      pragma Assert
        (To_Big (B_X) = To_B (Q_Max) * To_B (D_Sh) + To_B (Rem_Lo));
      pragma Assert (To_Big (B_X) < Ghost_Math.Pow2_64 * To_B (D_Sh));
      pragma Assert (To_Big (X) <= To_Big (B_X));
      pragma Assert (To_Big (Res) = To_Big (X) / To_B (D_Sh));
      Lemma_Div_Unique
        (To_Big (B_X), To_B (D_Sh), To_B (Q_Max), To_B (Rem_Lo));
      pragma Assert (To_Big (X) < (To_B (Q_Max) + 1) * To_B (D_Sh));
      pragma Assert (To_Big (Res) * To_B (D_Sh) <= To_Big (X));
      pragma Assert (To_Big (Res) <= To_B (Q_Max));
      pragma Assert (To_Big (Res) < Ghost_Math.Pow2_64);
      pragma Assert (To_B (Unsigned_64'Last) = Ghost_Math.Pow2_64 - 1);
      pragma Assert (Res <= To_U128 (Unsigned_64'Last));
      if Q_Res > Q_Max then
         Lemma_U64_Lt (Q_Max, Q_Res);
         pragma Assert (False);
      end if;
   end Lemma_Shift_Right_Bound;

end SPARKTLSCrypto.U128;
