--  SPARKTLS ECDSA P-384 Signature Verification and Signing (body)
--
--  All group-order arithmetic mod n uses SPARKTLSCrypto.Fiat_P384_Scalar
--  (Coq-verified 6x64-bit Montgomery); all curve arithmetic uses
--  SPARKTLSCrypto.P384.Point (Fiat_P384 + 6-bit fixed-base + wNAF-5).

with Interfaces;                      use Interfaces;
with SPARKTLSCrypto.Fiat_P384_Scalar;
with SPARKTLSCrypto.P384.Field;

package body SPARKTLSCrypto.P384.ECDSA with
   SPARK_Mode => On
is
   package FS renames SPARKTLSCrypto.Fiat_P384_Scalar;
   subtype Scalar_FE is FS.FE;

   procedure Sanitize_Scalar (X : out Scalar_FE)
   with Global => null, No_Inline
   is
   begin
      X := (others => 0);
      pragma Inspection_Point (X);
   end Sanitize_Scalar;

   --  Returns True iff 48-byte big-endian Src is in [1, n - 1]
   function Scalar_In_Range (Src : Byte_Seq) return Boolean
   with Pre => Src'Length = 48
   is
      Borrow : U32 := 0;
      D      : U32;
      Or_All : Byte := 0;
   begin
      for I in reverse I32 range 0 .. 47 loop
         Or_All := Or_All or Src (Src'First + I);
         D := U32 (Src (Src'First + I)) - U32 (Field.P384_N (I)) - Borrow;
         Borrow := Shift_Right (D, 31);
      end loop;
      return Or_All /= 0 and then Borrow = 1;
   end Scalar_In_Range;

   --  Decode 48-byte big-endian integer (0 <= Src < 2^384), reduce mod n
   --  branchlessly (subtract n once if Src >= n, since 2^384 < 2*n), and
   --  convert into Fiat_P384_Scalar Montgomery form.
   procedure Bytes_To_Scalar_Mont
     (Dst : out Scalar_FE;
      Src : in  Byte_Seq)
   with Pre => Src'Length = 48
   is
      LE   : Byte_Seq (0 .. 47);
      Raw  : Scalar_FE;
      Diff : Scalar_FE;
      B    : Unsigned_64 := 0;
      Mask : Unsigned_64;
   begin
      for I in I32 range 0 .. 47 loop
         LE (I) := Src (Src'First + 47 - I);
      end loop;
      Raw := FS.From_Bytes (LE);

      --  Trial subtraction: Diff := Raw - P384_Order
      for I in 0 .. 5 loop
         declare
            D1 : constant Unsigned_64 := Raw (I) - FS.P384_Order (I);
            B1 : constant Unsigned_64 := Boolean'Pos (Raw (I) < FS.P384_Order (I));
            D2 : constant Unsigned_64 := D1 - B;
            B2 : constant Unsigned_64 := Boolean'Pos (D1 < B);
         begin
            Diff (I) := D2;
            B := B1 + B2;
         end;
      end loop;

      --  B = 0 means Raw >= n -> select Diff; B = 1 means Raw < n -> keep Raw
      Mask := 0 - (1 - B);
      for I in 0 .. 5 loop
         Raw (I) := (Mask and Diff (I)) or ((not Mask) and Raw (I));
      end loop;

      Dst := FS.To_Montgomery (Raw);

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "unused assignment");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (LE);
      Sanitize_Scalar (Raw);
      Sanitize_Scalar (Diff);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "unused assignment");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Bytes_To_Scalar_Mont;

   procedure Scalar_Mont_To_Bytes
     (Dst : out Byte_Seq;
      Src : in  Scalar_FE)
   with Pre => Dst'Length = 48
   is
      Raw : constant Scalar_FE := FS.From_Montgomery (Src);
      LE  : Byte_Seq (0 .. 47);
   begin
      Dst := (others => 0);
      FS.To_Bytes (LE, Raw);
      for I in I32 range 0 .. 47 loop
         Dst (Dst'First + I) := LE (47 - I);
      end loop;
   end Scalar_Mont_To_Bytes;

   ---------------------------------------------------------------
   --  Constant-time modular inversion mod n: D := A^(n - 2) mod n
   --
   --  n - 2 has 192 leading 1-bits followed by 24 public bytes (48 nibbles).
   --  Top 192 ones: addition chain (191S + 7M).
   --  Bottom 192 bits: 4-bit fixed window over public nibbles of n - 2
   --  (192S + 48M + 14M precomp). Zero branches or secret-indexed reads.
   ---------------------------------------------------------------

   NM2_Low24 : constant Byte_Seq (0 .. 23) :=
     (16#C7#, 16#63#, 16#4D#, 16#81#, 16#F4#, 16#37#, 16#2D#, 16#DF#,
      16#58#, 16#1A#, 16#0D#, 16#B2#, 16#48#, 16#B0#, 16#A7#, 16#7A#,
      16#EC#, 16#EC#, 16#19#, 16#6A#, 16#CC#, 16#C5#, 16#29#, 16#71#);

   procedure Scalar_Square_N (X : in out Scalar_FE; Count : Positive) is
   begin
      for I in 1 .. Count loop
         X := FS.Sqr (X);
      end loop;
   end Scalar_Square_N;

   procedure Inv_Mod_N (D : out Scalar_FE; A : in Scalar_FE) is
      type Pow_Table is array (Natural range 0 .. 15) of Scalar_FE;
      T : Pow_Table := (others => FS.FE_Zero);
      X2, X3, X6, X12, X24, X48, X96, Acc : Scalar_FE;
   begin
      --  Precompute A^0 .. A^15 in Montgomery form
      T (0) := FS.FE_One;
      T (1) := A;
      for I in 2 .. 15 loop
         T (I) := FS.Mul (T (I - 1), A);
      end loop;

      --  Top 192 bits of n - 2 are all 1s: A^(2^192 - 1)
      X2 := FS.Mul (FS.Sqr (A), A);
      X3 := FS.Mul (FS.Sqr (X2), A);

      X6 := X3;
      Scalar_Square_N (X6, 3);
      X6 := FS.Mul (X6, X3);

      X12 := X6;
      Scalar_Square_N (X12, 6);
      X12 := FS.Mul (X12, X6);

      X24 := X12;
      Scalar_Square_N (X24, 12);
      X24 := FS.Mul (X24, X12);

      X48 := X24;
      Scalar_Square_N (X48, 24);
      X48 := FS.Mul (X48, X24);

      X96 := X48;
      Scalar_Square_N (X96, 48);
      X96 := FS.Mul (X96, X48);

      Acc := X96;
      Scalar_Square_N (Acc, 96);
      Acc := FS.Mul (Acc, X96);

      --  Bottom 192 bits: public nibbles from NM2_Low24
      for I in NM2_Low24'Range loop
         declare
            Hi : constant Natural := Natural (Shift_Right (NM2_Low24 (I), 4));
            Lo : constant Natural := Natural (NM2_Low24 (I) and 16#0F#);
         begin
            Scalar_Square_N (Acc, 4);
            Acc := FS.Mul (Acc, T (Hi));
            Scalar_Square_N (Acc, 4);
            Acc := FS.Mul (Acc, T (Lo));
         end;
      end loop;

      D := Acc;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      for I in T'Range loop
         Sanitize_Scalar (T (I));
      end loop;
      Sanitize_Scalar (X2);
      Sanitize_Scalar (X3);
      Sanitize_Scalar (X6);
      Sanitize_Scalar (X12);
      Sanitize_Scalar (X24);
      Sanitize_Scalar (X48);
      Sanitize_Scalar (X96);
      Sanitize_Scalar (Acc);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Inv_Mod_N;

   ---------------------------------------------------------------
   --  ECDSA Verify
   ---------------------------------------------------------------

   function Verify
     (Hash : in Bytes_48;
      Qx   : in Byte_Seq;
      Qy   : in Byte_Seq;
      R    : in Byte_Seq;
      S    : in Byte_Seq) return Boolean
   is
      R_Mont, S_Mont, H_Mont : Scalar_FE;
      W_Mont, U1_Mont, U2_Mont : Scalar_FE;
      U1_Bytes, U2_Bytes     : Byte_Seq (0 .. 47);
      RX_Bytes               : Byte_Seq (0 .. 47);
      RX_Mont, Diff_Mont     : Scalar_FE;
      Valid_Mask             : Unsigned_64;
      NZ                     : Unsigned_64;
   begin
      if not Scalar_In_Range (R) or else not Scalar_In_Range (S) then
         return False;
      end if;

      Bytes_To_Scalar_Mont (R_Mont, R);
      Bytes_To_Scalar_Mont (S_Mont, S);
      Bytes_To_Scalar_Mont (H_Mont, Byte_Seq (Hash));

      --  w = s^(-1) mod n, u1 = hash * w mod n, u2 = r * w mod n
      Inv_Mod_N (W_Mont, S_Mont);
      U1_Mont := FS.Mul (H_Mont, W_Mont);
      U2_Mont := FS.Mul (R_Mont, W_Mont);

      Scalar_Mont_To_Bytes (U1_Bytes, U1_Mont);
      Scalar_Mont_To_Bytes (U2_Bytes, U2_Mont);

      --  Branchless w.r.t. (Qx, Qy): fold public-key & not-infinity validity
      --  into the final verdict without early return.
      Point.P384_Muladd_Verify (RX_Bytes, Valid_Mask, Qx, Qy, U1_Bytes, U2_Bytes);

      --  Compare (RX mod n) with R in Montgomery domain
      Bytes_To_Scalar_Mont (RX_Mont, RX_Bytes);
      Diff_Mont := FS.Sub (RX_Mont, R_Mont);
      FS.Nonzero (NZ, Diff_Mont);
      return (NZ or (not Valid_Mask)) = 0;
   end Verify;

   ---------------------------------------------------------------
   --  ECDSA Sign
   ---------------------------------------------------------------

   procedure Sign
     (Hash  : in     Bytes_48;
      D     : in     Byte_Seq;
      K     : in     Byte_Seq;
      Blind : in     Byte_Seq;
      R_Out :    out Byte_Seq;
      S_Out :    out Byte_Seq;
      OK    :    out Boolean)
   is
      --  PRECONDITION (caller's responsibility): K is in [1, n-1].
      --  Use SPARKTLSCrypto.RFC6979.Derive_K_P384 to obtain a valid K.
      PK_Nonce : Byte_Seq (0 .. 96);
      K_Mont, D_Mont, H_Mont : Scalar_FE := FS.FE_Zero;
      R_Mont, RD_Mont, Sum_Mont, K_Inv, S_Mont : Scalar_FE := FS.FE_Zero;
      R_NZ, S_NZ : Unsigned_64;
      R_Mask, S_Mask, Good_Mask : Unsigned_64;
      Good_Byte : Byte;
   begin
      R_Out := (others => 0);
      S_Out := (others => 0);
      OK := False;

      --  Blinded scalar + randomised coordinates via fixed-base table
      Point.P384_Mulgen_Blinded (PK_Nonce, K, Blind);

      --  Verify nonce point lies on P-384 (guards against table/compute faults)
      if Point.P384_Public_Key_Valid_Mask (PK_Nonce (1 .. 48), PK_Nonce (49 .. 96)) /= 0 then
         Bytes_To_Scalar_Mont (R_Mont, PK_Nonce (1 .. 48));
         Bytes_To_Scalar_Mont (D_Mont, D);
         Bytes_To_Scalar_Mont (H_Mont, Byte_Seq (Hash));
         Bytes_To_Scalar_Mont (K_Mont, K);

         --  s = k^(-1) * (h + r * d) mod n
         RD_Mont  := FS.Mul (R_Mont, D_Mont);
         Sum_Mont := FS.Add (RD_Mont, H_Mont);
         Inv_Mod_N (K_Inv, K_Mont);
         S_Mont   := FS.Mul (K_Inv, Sum_Mont);

         --  FIPS 186-5 6.4.1 / RFC 6979 3.2(h)(3): reject r = 0 or s = 0
         --  branchlessly (masking outputs to 0 and setting OK := False).
         FS.Nonzero (R_NZ, R_Mont);
         FS.Nonzero (S_NZ, S_Mont);
         R_Mask    := 0 - Shift_Right (R_NZ or (0 - R_NZ), 63);
         S_Mask    := 0 - Shift_Right (S_NZ or (0 - S_NZ), 63);
         Good_Mask := R_Mask and S_Mask;
         Good_Byte := Byte (Good_Mask and 16#FF#);

         Scalar_Mont_To_Bytes (R_Out, R_Mont);
         Scalar_Mont_To_Bytes (S_Out, S_Mont);
         for I in R_Out'Range loop
            R_Out (I) := R_Out (I) and Good_Byte;
            S_Out (I) := S_Out (I) and Good_Byte;
         end loop;
         OK := Good_Mask /= 0;
      end if;

      pragma Warnings (GNATprove, Off, "statement has no effect");
      pragma Warnings (GNATprove, Off, "*is set by*");
      SPARKNaCl.Sanitize (PK_Nonce);
      Sanitize_Scalar (K_Mont);
      Sanitize_Scalar (D_Mont);
      Sanitize_Scalar (K_Inv);
      Sanitize_Scalar (RD_Mont);
      Sanitize_Scalar (Sum_Mont);
      pragma Warnings (GNATprove, On, "*is set by*");
      pragma Warnings (GNATprove, On, "statement has no effect");
   end Sign;

   procedure Public_Key
     (D  : in     Byte_Seq;
      Qx :    out Byte_Seq;
      Qy :    out Byte_Seq)
   is
      PK : Byte_Seq (0 .. 96);
   begin
      Point.P384_Mulgen (PK, D);
      Qx := PK (1 .. 48);
      Qy := PK (49 .. 96);
   end Public_Key;

end SPARKTLSCrypto.P384.ECDSA;
