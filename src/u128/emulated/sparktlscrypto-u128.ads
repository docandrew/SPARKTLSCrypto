with Ada.Numerics.Big_Numbers.Big_Integers;
with Interfaces; use Interfaces;

--  Pure-Ada constant-time 128-bit unsigned arithmetic emulated via 2x64-bit
--  limbs for 32-bit targets where GNAT defines Interfaces.Unsigned_128 as 64-bit.

package SPARKTLSCrypto.U128 with
   SPARK_Mode => On
is
   use Ada.Numerics.Big_Numbers.Big_Integers;

   package Ghost_Math with Ghost is
      package U64_Conv is new
        Ada.Numerics.Big_Numbers.Big_Integers.Unsigned_Conversions
          (Unsigned_64);

      function Pow2_64 return Big_Positive is
        (18_446_744_073_709_551_616);

      function Pow2_128 return Big_Positive is
        (340_282_366_920_938_463_463_374_607_431_768_211_456);

      function Pow2 (K : Natural) return Big_Positive is
        (if K = 0 then To_Big_Integer (1)
         elsif K = 64 then Pow2_64
         elsif K < 64 then
            U64_Conv.To_Big_Integer (Interfaces.Shift_Left (Unsigned_64'(1), K))
         elsif K < 128 then
            Pow2_64 *
            U64_Conv.To_Big_Integer
              (Interfaces.Shift_Left (Unsigned_64'(1), K - 64))
         else
            Pow2_128);
   end Ghost_Math;

   type Uint128 is private;

   Zero   : constant Uint128;
   One    : constant Uint128;
   Mask64 : constant Uint128;

   function To_Big (X : Uint128) return Big_Natural
   with Ghost,
        Post => To_Big'Result < Ghost_Math.Pow2_128;

   function Make (Hi, Lo : Unsigned_64) return Uint128
   with Inline,
        Post => To_Big (Make'Result) =
                  Ghost_Math.U64_Conv.To_Big_Integer (Hi)
                  * Ghost_Math.Pow2_64
                  + Ghost_Math.U64_Conv.To_Big_Integer (Lo);

   function To_U128 (X : Unsigned_64) return Uint128
   with Inline,
        Post => To_Big (To_U128'Result) =
                  Ghost_Math.U64_Conv.To_Big_Integer (X)
                and then To_Big (To_U128'Result) < Ghost_Math.Pow2_64
                and then (if X = Unsigned_64'Last then
                             To_Big (To_U128'Result) =
                               Ghost_Math.Pow2_64 - 1);

   function To_U64 (X : Uint128) return Unsigned_64
   with Inline,
        Post => Ghost_Math.U64_Conv.To_Big_Integer (To_U64'Result) =
                  (if To_Big (X) < Ghost_Math.Pow2_64 then To_Big (X)
                   else To_Big (X) mod Ghost_Math.Pow2_64);

   function "+" (A, B : Uint128) return Uint128
   with Inline,
        Post => To_Big ("+"'Result) =
                  (if To_Big (A) + To_Big (B) < Ghost_Math.Pow2_128 then
                      To_Big (A) + To_Big (B)
                   else
                      To_Big (A) + To_Big (B) - Ghost_Math.Pow2_128);

   function "-" (A, B : Uint128) return Uint128
   with Inline,
        Post => To_Big ("-"'Result) =
                  (if To_Big (A) >= To_Big (B) then
                      To_Big (A) - To_Big (B)
                   else
                      To_Big (A) - To_Big (B) + Ghost_Math.Pow2_128);

   function "*" (A, B : Uint128) return Uint128
   with Inline,
        Post =>
          (if To_Big (A) < Ghost_Math.Pow2_64
             and then To_Big (B) < Ghost_Math.Pow2_64
           then To_Big ("*"'Result) = To_Big (A) * To_Big (B)
           else To_Big ("*"'Result) =
                  (To_Big (A) * To_Big (B)) mod Ghost_Math.Pow2_128);

   function "and" (A, B : Uint128) return Uint128
   with Inline,
        Post => To_Big ("and"'Result) <= To_Big (A)
                and then To_Big ("and"'Result) <= To_Big (B)
                and then (if B = Mask64 then
                             To_Big ("and"'Result) =
                               To_Big (A) mod Ghost_Math.Pow2_64);

   function "<=" (A, B : Uint128) return Boolean
   with Ghost,
        Inline,
        Post => "<="'Result = (To_Big (A) <= To_Big (B));

   function Shift_Right (X : Uint128; Amount : Natural) return Uint128
   with Inline,
        Post => To_Big (Shift_Right'Result) =
                  (if Amount >= 128 then To_Big_Integer (0)
                   elsif Amount = 0 then To_Big (X)
                   else To_Big (X) / Ghost_Math.Pow2 (Amount))
                and then
                  (if Amount >= 64 then
                      To_Big (Shift_Right'Result) < Ghost_Math.Pow2_64
                   elsif To_Big (X) <
                     Ghost_Math.Pow2_64 * Ghost_Math.Pow2 (Amount)
                   then
                      To_Big (Shift_Right'Result) < Ghost_Math.Pow2_64);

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

   type Uint128 is record
      Hi : Unsigned_64;
      Lo : Unsigned_64;
   end record;

   Zero   : constant Uint128 := (Hi => 0, Lo => 0);
   One    : constant Uint128 := (Hi => 0, Lo => 1);
   Mask64 : constant Uint128 := (Hi => 0, Lo => 16#FFFF_FFFF_FFFF_FFFF#);

   function To_Big (X : Uint128) return Big_Natural is
     (Ghost_Math.U64_Conv.To_Big_Integer (X.Hi) * Ghost_Math.Pow2_64
      + Ghost_Math.U64_Conv.To_Big_Integer (X.Lo));

end SPARKTLSCrypto.U128;
