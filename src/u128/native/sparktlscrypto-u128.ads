with Interfaces; use Interfaces;

--  128-bit unsigned integer arithmetic using native Interfaces.Unsigned_128
--  (64-bit targets). Selected via Source_Dirs alongside src/u128/emulated
--  (32-bit targets where GNAT defines Interfaces.Unsigned_128 as 64-bit).

package SPARKTLSCrypto.U128 with
   Pure,
   SPARK_Mode => On
is
   type Uint128 is private;

   Zero   : constant Uint128;
   One    : constant Uint128;
   Mask64 : constant Uint128;

   function Make (Hi, Lo : Unsigned_64) return Uint128 with Inline;
   function To_U128 (X : Unsigned_64)   return Uint128 with Inline;
   function To_U64  (X : Uint128)       return Unsigned_64 with Inline;

   function "+"   (A, B : Uint128) return Uint128 with Inline;
   function "-"   (A, B : Uint128) return Uint128 with Inline;
   function "*"   (A, B : Uint128) return Uint128 with Inline;
   function "and" (A, B : Uint128) return Uint128 with Inline;
   function "<="  (A, B : Uint128) return Boolean with Ghost, Inline;

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128
   with Inline;

   procedure Lemma_Shift_Right_Bound
     (X      : Uint128;
      Hi, Lo : Unsigned_64;
      Amount : Positive)
   with Ghost,
        Pre  => Amount < 64
                and then Hi < Interfaces.Shift_Left (Unsigned_64'(1), Amount)
                and then X <= Make (Hi, Lo),
        Post => Shift_Right (X, Amount) <= To_U128 (Unsigned_64'Last)
                and then To_U64 (Shift_Right (X, Amount)) <=
                  Interfaces.Shift_Left (Hi, 64 - Amount)
                  + Interfaces.Shift_Right (Lo, Amount);

private

   pragma Compile_Time_Error
     (Unsigned_128'Size /= 128,
      "Native U128 requires 128-bit storage; set SPARKTLSCRYPTO_U128=emulated");

   type Uint128 is new Unsigned_128;

   Zero   : constant Uint128 := 0;
   One    : constant Uint128 := 1;
   Mask64 : constant Uint128 := 16#FFFF_FFFF_FFFF_FFFF#;

   function Make (Hi, Lo : Unsigned_64) return Uint128 is
     (Shift_Left (Uint128 (Hi), 64) or Uint128 (Lo));

   function To_U128 (X : Unsigned_64) return Uint128 is (Uint128 (X));

   function To_U64 (X : Uint128) return Unsigned_64 is
     (Unsigned_64 (X and Mask64));

   function "+" (A, B : Uint128) return Uint128 is
     (Uint128 (Unsigned_128 (A) + Unsigned_128 (B)));

   function "-" (A, B : Uint128) return Uint128 is
     (Uint128 (Unsigned_128 (A) - Unsigned_128 (B)));

   function "*" (A, B : Uint128) return Uint128 is
     (Uint128 (Unsigned_128 (A) * Unsigned_128 (B)));

   function "and" (A, B : Uint128) return Uint128 is
     (Uint128 (Unsigned_128 (A) and Unsigned_128 (B)));

   function "<=" (A, B : Uint128) return Boolean is
     (Unsigned_128 (A) <= Unsigned_128 (B));

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128 is
     (if Amount >= 128 then Zero
      else Uint128 (Interfaces.Shift_Right (Unsigned_128 (X), Amount)));

end SPARKTLSCrypto.U128;
