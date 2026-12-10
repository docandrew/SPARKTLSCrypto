--  Portable pure-Ada body for SPARKTLSCrypto.BigNat64_ADX (never selected
--  when CPU.Has_BMI2_ADX = False).

package body SPARKTLSCrypto.BigNat64_ADX with
   SPARK_Mode => On
is

   procedure Monty_Mul
     (Result : out Big_Nat;
      A, B   : in  Big_Nat;
      M      : in  Big_Nat;
      M0I    : in  Word)
   is
      pragma Unreferenced (A, B, M0I);
   begin
      Zero (Result, M.Len);
   end Monty_Mul;

   procedure Monty_Sqr
     (Result : out Big_Nat;
      A      : in  Big_Nat;
      M      : in  Big_Nat;
      M0I    : in  Word)
   is
      pragma Unreferenced (A, M0I);
   begin
      Zero (Result, M.Len);
   end Monty_Sqr;

   procedure Mont_Mul_P256
     (R    : out SPARKTLSCrypto.Fiat_P256.FE;
      A, B : in  SPARKTLSCrypto.Fiat_P256.FE)
   is
      pragma Unreferenced (A, B);
   begin
      R := (others => 0);
   end Mont_Mul_P256;

   procedure Mont_Mul_4
     (R    : out Limbs_4;
      A, B : in  Limbs_4;
      M    : in  Limbs_4;
      M0I  : in  Word)
   is
      pragma Unreferenced (A, B, M, M0I);
   begin
      R := (others => 0);
   end Mont_Mul_4;

end SPARKTLSCrypto.BigNat64_ADX;
